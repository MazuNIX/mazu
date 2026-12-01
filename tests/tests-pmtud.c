/* SPDX-License-Identifier: MIT */
#include <mazu/net/ip.h>
#include <mazu/selftest.h>

/* The tests reset, age, and restore live cache entries. Each write goes through
 * pmtu_lock and the entry's seqcount, like the production writers, so the
 * counter keeps counting and a lockless reader sees an entry whole.
 */
static void pmtu_test_ent_set(sz i, const struct pmtu_entry *v)
{
    u64 flags = spin_lock_irqsave(&pmtu_lock);
    struct pmtu_entry *e = &pmtu_cache[i];
    if (v->valid) {
        pmtu_entry_set(e, v->dest, v->pmtu, v->updated_ms);
    } else {
        seqcount_write_begin(&e->seq);
        __atomic_store_n(&e->valid, false, __ATOMIC_RELAXED);
        seqcount_write_end(&e->seq);
    }
    spin_unlock_irqrestore(&pmtu_lock, flags);
}

/* Test: PMTU cache insert, lookup, and update. */
static i32 test_pmtu_cache_basic(void)
{
    struct ipv4_addr dest = ipv4_addr_new(10, 0, 2, 15);

    /* Save cache state and clear it. */
    struct pmtu_entry saved[PMTU_CACHE_SIZE];
    for (sz i = 0; i < PMTU_CACHE_SIZE; i++)
        saved[i] = pmtu_cache[i];
    for (sz i = 0; i < PMTU_CACHE_SIZE; i++)
        pmtu_test_ent_set(i, &(struct pmtu_entry) {0});

    i32 rc = 0;

    u16 mtu = pmtu_update(dest, 1400);
    if (mtu != 1400) {
        rc = 1;
        goto out;
    }

    u16 cached = pmtu_lookup(dest);
    if (cached != 1400) {
        rc = 2;
        goto out;
    }

    mtu = pmtu_update(dest, 576);
    if (mtu != 576) {
        rc = 3;
        goto out;
    }

    cached = pmtu_lookup(dest);
    if (cached != 576) {
        rc = 4;
        goto out;
    }

    struct ipv4_addr unknown = ipv4_addr_new(172, 16, 0, 1);
    if (pmtu_lookup(unknown) != 0) {
        rc = 5;
        goto out;
    }

    mtu = pmtu_update(dest, 100);
    if (mtu != 576) {
        rc = 6;
        goto out;
    }

out:
    for (sz i = 0; i < PMTU_CACHE_SIZE; i++)
        pmtu_test_ent_set(i, &saved[i]);

    return rc;
}
DEFINE_SELFTEST(pmtu_cache_basic, test_pmtu_cache_basic);

/* Test: expired PMTU entries are treated as cache misses on the lockless read
 * path and can be refreshed by the update path.
 */
static i32 test_pmtu_cache_expiry_snapshot(void)
{
    struct ipv4_addr dest = ipv4_addr_new(10, 0, 2, 16);
    u64 now = time_current_ms().ms;

    struct pmtu_entry saved[PMTU_CACHE_SIZE];
    for (sz i = 0; i < PMTU_CACHE_SIZE; i++)
        saved[i] = pmtu_cache[i];
    for (sz i = 0; i < PMTU_CACHE_SIZE; i++)
        pmtu_test_ent_set(i, &(struct pmtu_entry) {0});

    i32 rc = 0;

    pmtu_test_ent_set(
        0, &(struct pmtu_entry) {
               .dest = dest, .pmtu = 1400, .valid = true, .updated_ms = now});
    if (pmtu_lookup(dest) != 1400) {
        rc = 1;
        goto out;
    }

    struct pmtu_entry aged = pmtu_cache[0];
    aged.updated_ms = now - PMTU_CACHE_AGE_MS;
    pmtu_test_ent_set(0, &aged);
    if (pmtu_lookup(dest) != 0) {
        rc = 2;
        goto out;
    }

    if (pmtu_update(dest, 1200) != 1200) {
        rc = 3;
        goto out;
    }
    if (pmtu_lookup(dest) != 1200) {
        rc = 4;
        goto out;
    }

    /* A stamp later than the caller's clock is a fresh entry: a lookup still
     * returns it, and an update must not raise it.
     */
    pmtu_test_ent_set(
        0, &(struct pmtu_entry) {.dest = dest,
                                 .pmtu = 1200,
                                 .valid = true,
                                 .updated_ms = time_current_ms().ms + 60000});
    if (pmtu_lookup(dest) != 1200) {
        rc = 5;
        goto out;
    }
    if (pmtu_update(dest, 1400) != 1200) {
        rc = 6;
        goto out;
    }

out:
    for (sz i = 0; i < PMTU_CACHE_SIZE; i++)
        pmtu_test_ent_set(i, &saved[i]);

    return rc;
}
DEFINE_SELFTEST(pmtu_cache_expiry_snapshot, test_pmtu_cache_expiry_snapshot);

/* Test: DF bit constant value. */
static i32 test_pmtu_df_bit(void)
{
    /* DF bit is bit 14 in the fragment_offset field (RFC 791). */
    if (IPV4_FLAG_DF != 0x4000)
        return 1;
    return 0;
}
DEFINE_SELFTEST(pmtu_df_bit, test_pmtu_df_bit);
