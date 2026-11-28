/* SPDX-License-Identifier: MIT */
/* Self-tests for the kernel random number generator (kernel/random.c). */

#include <mazu/selftest.h>
#include "tests-common.h"

/* Rank over GF(2) of 'n' 64-bit vectors (destroys the input). */
static u32 random_test_gf2_rank(u64 *v, u32 n)
{
    u32 rank = 0;
    for (i32 bit = 63; bit >= 0 && rank < n; bit--) {
        u64 mask = 1ULL << bit;
        u32 pivot = rank;
        while (pivot < n && !(v[pivot] & mask))
            pivot++;
        if (pivot == n)
            continue;
        u64 tmp = v[pivot];
        v[pivot] = v[rank];
        v[rank] = tmp;
        for (u32 i = 0; i < n; i++) {
            if (i != rank && (v[i] & mask))
                v[i] ^= v[rank];
        }
        rank++;
    }
    return rank;
}

/* Back-to-back outputs must not be affine in rdtime. Any generator of the form
 * out = L(time) ^ c with L linear over GF(2), such as an xorshift of the time
 * CSR, maps a burst of calls into an affine subspace whose dimension is at most
 * the number of time bits that change during the burst (about a dozen here).
 * 127 differences of a real generator span all 64 dimensions except with
 * probability below 2^-60.
 */
static i32 selftest_random_not_affine_in_time(void)
{
    enum { N = 128 };
    u64 out[N];
    for (u32 i = 0; i < N; i++)
        out[i] = random_u64();

    u64 diff[N - 1];
    for (u32 i = 1; i < N; i++)
        diff[i - 1] = out[i] ^ out[0];
    u32 rank = random_test_gf2_rank(diff, N - 1);
    SELFTEST_ASSERT(rank >= 60, 1);

    for (u32 i = 1; i < N; i++)
        SELFTEST_ASSERT(out[i] != out[i - 1], 2);
    return 0;
}
DEFINE_SELFTEST(random_not_affine_in_time, selftest_random_not_affine_in_time);

/* RFC 8439 section 2.3.2 block function test vector. */
static i32 selftest_random_chacha20_vector(void)
{
    u32 key[8];
    for (u32 i = 0; i < 8; i++) {
        u32 b = 4 * i;
        key[i] = b | ((b + 1) << 8) | ((b + 2) << 16) | ((b + 3) << 24);
    }
    const u32 nonce[3] = {0x09000000, 0x4a000000, 0x00000000};
    static const u32 expect[16] = {
        0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3, 0xc7f4d1c7, 0x0368c033,
        0x9aaa2204, 0x4e6cd4c3, 0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9,
        0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2,
    };
    u32 out[16];
    chacha20_block(key, 1, nonce, out);
    for (u32 i = 0; i < 16; i++)
        SELFTEST_ASSERT(out[i] == expect[i], 3);
    return 0;
}
DEFINE_SELFTEST(random_chacha20_vector, selftest_random_chacha20_vector);

/* SipHash-2-4 reference vectors: key 00..0f, messages 00..(len-1). */
static i32 selftest_random_siphash_vector(void)
{
    u8 kb[16];
    u8 msg[15];
    for (u32 i = 0; i < 16; i++)
        kb[i] = (u8) i;
    for (u32 i = 0; i < 15; i++)
        msg[i] = (u8) i;
    u64 key[2];
    memcpy(key, kb, sizeof(key));

    SELFTEST_ASSERT(
        siphash24(key, byte_view_new(msg, 0)) == 0x726fdb47dd0e0e31ULL, 4);
    SELFTEST_ASSERT(
        siphash24(key, byte_view_new(msg, 8)) == 0x93f5f5799a932462ULL, 5);
    SELFTEST_ASSERT(
        siphash24(key, byte_view_new(msg, 15)) == 0xa129ca6149be45e5ULL, 6);
    return 0;
}
DEFINE_SELFTEST(random_siphash_vector, selftest_random_siphash_vector);

/* Short and bulk requests fill every byte, and calls do not repeat. */
static i32 selftest_random_bytes_fill(void)
{
    u8 a[200];
    u8 b[200];
    for (u32 len = 1; len <= sizeof(a); len += 33) {
        memset(a, 0, sizeof(a));
        memset(b, 0, sizeof(b));
        random_bytes(byte_array_new(a, len));
        random_bytes(byte_array_new(b, len));
        /* Nothing past 'len' is written. */
        for (u32 i = len; i < sizeof(a); i++)
            SELFTEST_ASSERT(a[i] == 0, 7);
        u32 same = 0;
        for (u32 i = 0; i < len; i++)
            same += a[i] == b[i];
        /* Expect about len/256 equal bytes. */
        SELFTEST_ASSERT(same <= len / 16 + 2, 8);
    }

    /* A bulk request has no all-zero 64-byte block. */
    random_bytes(byte_array_new(a, sizeof(a)));
    for (u32 blk = 0; blk + 64 <= sizeof(a); blk += 64) {
        u32 zeros = 0;
        for (u32 i = 0; i < 64; i++)
            zeros += a[blk + i] == 0;
        SELFTEST_ASSERT(zeros < 16, 9);
    }
    return 0;
}
DEFINE_SELFTEST(random_bytes_fill, selftest_random_bytes_fill);

/* Stirred events change the output stream without breaking it, and the keyed
 * hash is a function of its input.
 */
static i32 selftest_random_stir_and_hash(void)
{
    for (u32 i = 0; i < 16; i++)
        random_add_event(i);
    u64 x = random_u64();
    u64 y = random_u64();
    SELFTEST_ASSERT(x != y, 10);

    u8 m1[12] = {10, 0, 2, 15, 0, 80, 10, 0, 2, 2, 0x9c, 0x40};
    u8 m2[12] = {10, 0, 2, 15, 0, 80, 10, 0, 2, 2, 0x9c, 0x41};
    u64 h1 = random_keyed_hash(byte_view_new(m1, sizeof(m1)));
    SELFTEST_ASSERT(h1 == random_keyed_hash(byte_view_new(m1, sizeof(m1))), 11);
    SELFTEST_ASSERT(h1 != random_keyed_hash(byte_view_new(m2, sizeof(m2))), 12);
    return 0;
}
DEFINE_SELFTEST(random_stir_and_hash, selftest_random_stir_and_hash);

static void random_test_put_be32(u8 *p, u32 v)
{
    p[0] = (u8) (v >> 24);
    p[1] = (u8) (v >> 16);
    p[2] = (u8) (v >> 8);
    p[3] = (u8) v;
}

/* Build a minimal blob: a root node with one property, then the strings. */
static u32 random_test_build_fdt(u8 *blob, struct str name, u32 plen)
{
    memset(blob, 0, 160);
    u32 pos = 40; /* structure block follows the header */
    random_test_put_be32(blob + pos, FDT_BEGIN_NODE);
    pos += 8; /* empty root name: NUL plus padding */
    random_test_put_be32(blob + pos, FDT_PROP);
    random_test_put_be32(blob + pos + 4, plen);
    random_test_put_be32(blob + pos + 8, 0);
    pos += 12 + ((plen + 3) & ~3U);
    random_test_put_be32(blob + pos, FDT_END_NODE);
    random_test_put_be32(blob + pos + 4, FDT_END);
    pos += 8;
    u32 strings = pos;
    for (sz i = 0; i < name.len; i++)
        blob[pos++] = (u8) name.dat[i];
    blob[pos++] = 0;

    random_test_put_be32(blob, RNG_FDT_MAGIC);
    random_test_put_be32(blob + 4, pos);
    random_test_put_be32(blob + 8, 40);
    random_test_put_be32(blob + 12, strings);
    random_test_put_be32(blob + 36, strings - 40); /* size_dt_struct */
    return pos;
}

/* The seed check needs a real rng-seed property with a full-length value. */
static i32 selftest_random_fdt_seed_walk(void)
{
    u8 blob[160];
    u32 len = random_test_build_fdt(blob, STR("rng-seed"), 32);
    struct byte_array seed = fdt_find_rng_seed(blob, len, RNG_FDT_MIN_SEED);
    SELFTEST_ASSERT(seed.len == 32 && seed.dat == blob + 60, 13);

    len = random_test_build_fdt(blob, STR("rng-seed"), 8);
    SELFTEST_ASSERT(fdt_find_rng_seed(blob, len, RNG_FDT_MIN_SEED).len == 0,
                    14);

    len = random_test_build_fdt(blob, STR("rng-seedx"), 32);
    SELFTEST_ASSERT(fdt_find_rng_seed(blob, len, RNG_FDT_MIN_SEED).len == 0,
                    15);

    /* The value runs past the end of a truncated blob. */
    random_test_build_fdt(blob, STR("rng-seed"), 32);
    SELFTEST_ASSERT(
        fdt_find_rng_seed(blob, 40 + 8 + 12 + 16, RNG_FDT_MIN_SEED).len == 0,
        16);

    /* A property past the end of the structure block (here the block covers
     * only the root node's header) is not part of the tree.
     */
    len = random_test_build_fdt(blob, STR("rng-seed"), 32);
    random_test_put_be32(blob + 36, 8);
    SELFTEST_ASSERT(fdt_find_rng_seed(blob, len, RNG_FDT_MIN_SEED).len == 0,
                    17);

    /* A prefix of a larger blob, whose structure block runs past the bytes
     * passed in, still yields a seed that lies within the prefix.
     */
    len = random_test_build_fdt(blob, STR("rng-seed"), 32);
    random_test_put_be32(blob + 36, 4096);
    struct byte_array pre = fdt_find_rng_seed(blob, len, RNG_FDT_MIN_SEED);
    SELFTEST_ASSERT(pre.len == 32 && pre.dat == blob + 60, 18);
    return 0;
}
DEFINE_SELFTEST(random_fdt_seed_walk, selftest_random_fdt_seed_walk);
