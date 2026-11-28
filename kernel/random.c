/* SPDX-License-Identifier: MIT */
/*
 * Kernel random number generator.
 *
 * Output comes from ChaCha20 (RFC 8439) used with fast key erasure: each draw
 * runs one block under the current 256-bit key, keeps the first half of the
 * block as the next key, and hands out the second half. A captured key
 * therefore reveals no earlier output.
 *
 * Seeding (random_init_early, before the timer, the allocator, and printk):
 * - Timing jitter: the time CSR is read around short work loops whose
 *    length depends on earlier samples. Under QEMU it follows host time, so
 *    host scheduling noise shows up in the deltas. The cycle CSR is not used:
 *    S-mode access to it depends on firmware (mcounteren.CY), and a denied
 *    read here, before the trap vector is set, would hang the boot. The
 *    number of distinct deltas is kept as a rough quality figure; it is not an
 *    entropy estimate.
 * - The device tree blob. QEMU virt puts 32 fresh host-random bytes in
 *    /chosen/rng-seed on every boot, so on QEMU this is the main source.
 * Both feed a sponge built on the ChaCha permutation (256-bit rate, 256-bit
 * capacity) whose output is the first key.
 *
 * The seed cannot be checked before printk works, so the "random" init task
 * reports later what the boot seed used, warns if it looks weak, and stirs in a
 * second round of jitter. The stack canary is drawn before that report and
 * keeps the boot-seed value.
 *
 * Stirring: random_add_event() runs from irq_dispatch() and from the packet
 * receive path. It mixes the time CSR with a tag and adds the result to a
 * per-hart accumulator with a relaxed atomic add, so it takes no lock. Each
 * draw swaps the accumulators to zero and XORs them into the key before the
 * block, so the values only ever reach the output through ChaCha20.
 *
 * Locking: rng_lock is a leaf lock. It is held, with interrupts off, for one
 * block and never wraps another lock acquisition, so it is innermost and left
 * untracked by lockdep (LOCK_LEVEL_NONE), like the per-task PI lock. Bulk
 * requests draw a private subkey under the lock and expand it after the lock is
 * dropped, so a large /dev/random read does not extend the time spent with
 * interrupts off.
 */

#include <fdt.h>
#include <mazu/base.h>
#include <mazu/byte.h>
#include <mazu/init.h>
#include <mazu/initgraph.h>
#include <mazu/pcpu.h>
#include <mazu/print.h>
#include <mazu/random.h>
#include <mazu/spinlock.h>
#include <mazu/string.h>

#define RNG_BOOT_JITTER_SAMPLES 256
#define RNG_LATE_JITTER_SAMPLES 512
#define RNG_WEAK_JITTER_CHANGES 64
#define RNG_FDT_MAX_SIZE (64 * 1024)
#define RNG_FDT_MAGIC 0xd00dfeedU

/* "expand 32-byte k" */
static const u32 chacha_sigma[4] = {0x61707865, 0x3320646e, 0x79622d32,
                                    0x6b206574};

static spinlock_t rng_lock = SPINLOCK_INITIALIZER;
static u32 rng_key[8]; /* protected by rng_lock */
static u64 rng_draws;  /* protected by rng_lock; nonce for each draw */
/* Per-hart accumulators, atomic access. One cache line each: every IRQ and
 * packet adds to its hart's slot, and a shared line would bounce between harts.
 */
static struct {
    u64 v;
} __aligned(64) rng_pool[MAX_CPUS];

static u64 rng_hash_key[2];
static bool rng_hash_key_ready;

/* What the boot seed used, reported by the late init task. */
static u32 rng_boot_jitter_changes;
static u32 rng_boot_fdt_len;
static bool rng_boot_fdt_seed;

/* ChaCha20 core */

static inline u32 rotl32(u32 v, u32 n)
{
    return (v << n) | (v >> (32 - n));
}

/* ChaCha quarter round on x[a], x[b], x[c], x[d] (RFC 8439 section 2.1). */
static inline void chacha_qr(u32 x[16], u32 a, u32 b, u32 c, u32 d)
{
    x[a] += x[b];
    x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] += x[d];
    x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] += x[b];
    x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] += x[d];
    x[b] = rotl32(x[b] ^ x[c], 7);
}

/* The 20-round ChaCha permutation, in place, without the final addition. */
static void chacha_permute(u32 x[16])
{
    for (i32 i = 0; i < 10; i++) {
        chacha_qr(x, 0, 4, 8, 12);
        chacha_qr(x, 1, 5, 9, 13);
        chacha_qr(x, 2, 6, 10, 14);
        chacha_qr(x, 3, 7, 11, 15);
        chacha_qr(x, 0, 5, 10, 15);
        chacha_qr(x, 1, 6, 11, 12);
        chacha_qr(x, 2, 7, 8, 13);
        chacha_qr(x, 3, 4, 9, 14);
    }
}

/* Clear secret material in a way the compiler cannot drop as a dead store. */
static void rng_wipe(void *p, sz n)
{
    memset(p, 0, n);
    __asm__ volatile("" : : "r"(p) : "memory");
}

/* One ChaCha20 block: key words, 32-bit block counter, 96-bit nonce. */
static void chacha20_block(const u32 key[8],
                           u32 counter,
                           const u32 nonce[3],
                           u32 out[16])
{
    u32 in[16];
    for (i32 i = 0; i < 4; i++)
        in[i] = chacha_sigma[i];
    for (i32 i = 0; i < 8; i++)
        in[4 + i] = key[i];
    in[12] = counter;
    in[13] = nonce[0];
    in[14] = nonce[1];
    in[15] = nonce[2];

    for (i32 i = 0; i < 16; i++)
        out[i] = in[i];
    chacha_permute(out);
    for (i32 i = 0; i < 16; i++)
        out[i] += in[i];
    rng_wipe(in, sizeof(in));
}

/* Seeding sponge */

struct rng_sponge {
    u32 s[16];
    u32 n; /* words absorbed into the current rate block */
};

static void sponge_init(struct rng_sponge *sp)
{
    for (i32 i = 0; i < 8; i++)
        sp->s[i] = 0;
    for (i32 i = 0; i < 4; i++)
        sp->s[8 + i] = chacha_sigma[i];
    for (i32 i = 12; i < 16; i++)
        sp->s[i] = 0;
    sp->n = 0;
}

static void sponge_absorb(struct rng_sponge *sp, u32 w)
{
    sp->s[sp->n++] ^= w;
    if (sp->n == 8) {
        chacha_permute(sp->s);
        sp->n = 0;
    }
}

static void sponge_absorb_u64(struct rng_sponge *sp, u64 v)
{
    sponge_absorb(sp, (u32) v);
    sponge_absorb(sp, (u32) (v >> 32));
}

/* Pad, permute, and output 8 words. Leaves the sponge wiped. */
static void sponge_squeeze(struct rng_sponge *sp, u32 out[8])
{
    sp->s[sp->n] ^= 0x80;
    sp->s[15] ^= 1; /* domain separation from the absorb permutations */
    chacha_permute(sp->s);
    for (i32 i = 0; i < 8; i++)
        out[i] = sp->s[i];
    rng_wipe(sp, sizeof(*sp));
}

/* Entropy sources */

static inline u64 rng_read_time(void)
{
    u64 t;
    __asm__ volatile("csrr %0, time" : "=r"(t));
    return t;
}

/* Time short work loops and absorb the deltas.
 *
 * Returns how many samples differed from the previous one.
 */
static u32 rng_gather_jitter(struct rng_sponge *sp, u32 samples)
{
    u64 acc = 0x9E3779B97F4A7C15ULL;
    u64 prev = 0;
    u32 changes = 0;

    for (u32 i = 0; i < samples; i++) {
        u64 t0 = rng_read_time();
        u32 spins = 32 + (u32) (acc & 63);
        for (u32 j = 0; j < spins; j++) {
            acc = acc * 6364136223846793005ULL + j;
            __asm__ volatile("" : "+r"(acc));
        }
        u64 dt = rng_read_time() - t0;

        sponge_absorb(sp, (u32) dt);
        sponge_absorb(sp, (u32) t0);

        if (dt != prev)
            changes++;
        prev = dt;
        acc ^= dt ^ (t0 << 32);
    }
    return changes;
}

#define RNG_FDT_MIN_SEED 16U

/* Absorb the device tree blob and note whether it carries an rng-seed. A blob
 * over RNG_FDT_MAX_SIZE is absorbed only up to the cap, and a seed past the cap
 * is not counted. The seed value is wiped from the blob once absorbed, so a
 * later read of the DTB cannot recover the boot key.
 */
static void rng_absorb_fdt(struct rng_sponge *sp)
{
    u8 *fdt = (u8 *) (uptr) _fdt_addr;
    if (!fdt || fdt32(fdt) != RNG_FDT_MAGIC)
        return;
    u32 len = fdt32(fdt + 4);
    if (len > RNG_FDT_MAX_SIZE)
        len = RNG_FDT_MAX_SIZE;
    if (len < 40) /* shorter than the v17 header */
        return;

    u32 w = 0;
    for (u32 i = 0; i < len; i++) {
        w = (w << 8) | fdt[i];
        if ((i & 3) == 3)
            sponge_absorb(sp, w);
    }
    sponge_absorb(sp, w);
    sponge_absorb(sp, len);
    rng_boot_fdt_len = len;
    struct byte_array seed = fdt_find_rng_seed(fdt, len, RNG_FDT_MIN_SEED);
    rng_boot_fdt_seed = seed.len > 0;
    if (rng_boot_fdt_seed)
        rng_wipe(seed.dat, seed.len);
}

void random_init_early(void)
{
    struct rng_sponge sp;
    sponge_init(&sp);
    rng_absorb_fdt(&sp);
    rng_boot_jitter_changes = rng_gather_jitter(&sp, RNG_BOOT_JITTER_SAMPLES);
    sponge_absorb_u64(&sp, rng_read_time());

    u64 flags = spin_lock_irqsave(&rng_lock);
    sponge_squeeze(&sp, rng_key);
    spin_unlock_irqrestore(&rng_lock, flags);
}

/* Generator */

/* Fold the stir accumulators into the key, run one block, keep half as the next
 * key, and return the other half in 'out'.
 */
static void rng_draw_locked(u32 out[8])
{
    for (u32 c = 0; c < MAX_CPUS; c++) {
        u64 p = __atomic_exchange_n(&rng_pool[c].v, 0, __ATOMIC_RELAXED);
        rng_key[(2 * c) % 8] ^= (u32) p;
        rng_key[(2 * c + 1) % 8] ^= (u32) (p >> 32);
    }

    u32 nonce[3] = {(u32) rng_draws, (u32) (rng_draws >> 32),
                    (u32) rng_read_time()};
    rng_draws++;

    u32 blk[16];
    chacha20_block(rng_key, 0, nonce, blk);
    for (i32 i = 0; i < 8; i++) {
        rng_key[i] = blk[i];
        out[i] = blk[8 + i];
    }
    rng_wipe(blk, sizeof(blk));
}

void random_bytes(struct byte_array out)
{
    u32 sub[8];
    u64 flags = spin_lock_irqsave(&rng_lock);
    rng_draw_locked(sub);
    spin_unlock_irqrestore(&rng_lock, flags);

    if (out.len <= (sz) sizeof(sub)) {
        memcpy(out.dat, sub, (sz) out.len);
        rng_wipe(sub, sizeof(sub));
        return;
    }

    /* Expand the private subkey outside the lock. */
    static const u32 zero_nonce[3] = {0, 0, 0};
    u32 blk[16];
    u32 counter = 0;
    for (sz off = 0; off < out.len; off += (sz) sizeof(blk)) {
        chacha20_block(sub, counter++, zero_nonce, blk);
        sz n = out.len - off;
        if (n > (sz) sizeof(blk))
            n = (sz) sizeof(blk);
        memcpy(out.dat + off, blk, n);
    }
    rng_wipe(blk, sizeof(blk));
    rng_wipe(sub, sizeof(sub));
}

u64 random_u64(void)
{
    u64 v;
    random_bytes(byte_array_new(&v, sizeof(v)));
    return v;
}

void random_add_event(u64 tag)
{
    u64 t = rng_read_time();
    u64 x = t ^ (tag * 0x9E3779B97F4A7C15ULL);
    x ^= x >> 31;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 29;

    u32 cpu = get_cpuid();
    if (cpu < MAX_CPUS)
        __atomic_fetch_add(&rng_pool[cpu].v, x, __ATOMIC_RELAXED);
}

/* SipHash-2-4 */

static inline u64 rotl64(u64 v, u32 n)
{
    return (v << n) | (v >> (64 - n));
}

/* One SipHash round over the state v[0..3]. */
static inline void sipround(u64 v[4])
{
    v[0] += v[1];
    v[1] = rotl64(v[1], 13);
    v[1] ^= v[0];
    v[0] = rotl64(v[0], 32);
    v[2] += v[3];
    v[3] = rotl64(v[3], 16);
    v[3] ^= v[2];
    v[0] += v[3];
    v[3] = rotl64(v[3], 21);
    v[3] ^= v[0];
    v[2] += v[1];
    v[1] = rotl64(v[1], 17);
    v[1] ^= v[2];
    v[2] = rotl64(v[2], 32);
}

static u64 siphash24(const u64 key[2], struct byte_view data)
{
    u64 v[4] = {
        0x736f6d6570736575ULL ^ key[0],
        0x646f72616e646f6dULL ^ key[1],
        0x6c7967656e657261ULL ^ key[0],
        0x7465646279746573ULL ^ key[1],
    };

    const u8 *p = data.dat;
    sz len = data.len;
    sz full = len - len % 8;
    for (sz i = 0; i < full; i += 8) {
        u64 m = 0;
        for (i32 b = 7; b >= 0; b--)
            m = (m << 8) | p[i + (sz) b];
        v[3] ^= m;
        sipround(v);
        sipround(v);
        v[0] ^= m;
    }

    u64 m = (u64) (len % 256) << 56;
    for (sz i = full; i < len; i++)
        m |= (u64) p[i] << (8 * (u32) (i - full));
    v[3] ^= m;
    sipround(v);
    sipround(v);
    v[0] ^= m;

    v[2] ^= 0xff;
    for (i32 i = 0; i < 4; i++)
        sipround(v);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}

u64 random_keyed_hash(struct byte_view data)
{
    /* Draw the key on first use, so a caller that runs after the late reseed
     * also gets its jitter. Callers never see two keys.
     */
    if (!__atomic_load_n(&rng_hash_key_ready, __ATOMIC_ACQUIRE)) {
        u64 flags = spin_lock_irqsave(&rng_lock);
        if (!rng_hash_key_ready) {
            u32 w[8];
            rng_draw_locked(w);
            memcpy(rng_hash_key, w, sizeof(rng_hash_key));
            rng_wipe(w, sizeof(w));
            __atomic_store_n(&rng_hash_key_ready, true, __ATOMIC_RELEASE);
        }
        spin_unlock_irqrestore(&rng_lock, flags);
    }
    return siphash24(rng_hash_key, data);
}

/* Late reseed and report */

static void random_init_hook(u32 lifecycle_flag __unused)
{
    struct rng_sponge sp;
    sponge_init(&sp);
    u32 changes = rng_gather_jitter(&sp, RNG_LATE_JITTER_SAMPLES);
    u32 fresh[8];
    sponge_squeeze(&sp, fresh);

    u64 flags = spin_lock_irqsave(&rng_lock);
    for (i32 i = 0; i < 8; i++)
        rng_key[i] ^= fresh[i];
    spin_unlock_irqrestore(&rng_lock, flags);
    rng_wipe(fresh, sizeof(fresh));

    pr_info(STR("random: boot seed: fdt=%u bytes rng-seed=%s jitter=%u/%u; "
                "reseed jitter=%u/%u\n"),
            rng_boot_fdt_len, rng_boot_fdt_seed ? STR("yes") : STR("no"),
            rng_boot_jitter_changes, (u32) RNG_BOOT_JITTER_SAMPLES, changes,
            (u32) RNG_LATE_JITTER_SAMPLES);
    if (!rng_boot_fdt_seed && rng_boot_jitter_changes < RNG_WEAK_JITTER_CHANGES)
        pr_warn(
            STR("random: weak boot seed: no rng-seed in the device tree "
                "and little timing jitter; the stack canary and early "
                "output may be guessable\n"));
}
INIT_TASK("random",
          random_init_hook,
          INIT_REQUIRES_NONE,
          INIT_ENTAILS_NONE,
          INIT_FLAG_PRIMARY);

#if CONFIG_SEMIHOSTING
#include __INC_TEST(random)
#endif
