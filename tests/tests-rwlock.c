/* SPDX-License-Identifier: MIT */
/*
 * Reader-writer lock self-tests.
 *
 * Test 1: concurrent readers proceed simultaneously. Test 2: writer blocks new
 * readers. Test 3: writer-preference: queued writer served before new reader.
 * Test 4: destroy while held returns EBUSY.
 */

#include <kernel/sync/rwlock.h>
#include <mazu/ipi.h>
#include <mazu/sched.h>
#include "tests-common.h"

/* Test-only helpers, kept out of the kernel proper. */

static void rwlock_rdlock(struct rwlock *rw)
{
    i32 rc = rwlock_rdlock_interruptible(rw);
    ALWAYS_ASSERT(rc == 0);
}

static void rwlock_wrlock(struct rwlock *rw)
{
    i32 rc = rwlock_wrlock_interruptible(rw);
    ALWAYS_ASSERT(rc == 0);
}

/* Test 1: two readers can hold concurrently. */
static struct rwlock test_rw;
static volatile i32 rw_readers_active;
static volatile i32 rw_readers_max;
static volatile i32 rw_reader_done;

static void rw_reader_task(void *ctx __unused)
{
    rwlock_rdlock(&test_rw);
    i32 cur = __atomic_add_fetch(&rw_readers_active, 1, __ATOMIC_ACQ_REL);

    /* Track max concurrent readers. */
    i32 prev_max = __atomic_load_n(&rw_readers_max, __ATOMIC_ACQUIRE);
    while (cur > prev_max) {
        if (__atomic_compare_exchange_n(&rw_readers_max, &prev_max, cur, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            break;
    }

    sleep_ms(time_ms_new(30));
    __atomic_fetch_sub(&rw_readers_active, 1, __ATOMIC_ACQ_REL);
    rwlock_unlock(&test_rw);
    __atomic_fetch_add(&rw_reader_done, 1, __ATOMIC_ACQ_REL);
}

static i32 test_rwlock_concurrent_readers(void)
{
    rwlock_init(&test_rw);
    __atomic_store_n(&rw_readers_active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&rw_readers_max, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&rw_reader_done, 0, __ATOMIC_RELEASE);

    struct result r1 = sched_create_task(rw_reader_task, NULL);
    SELFTEST_ASSERT(!r1.is_error, 1);
    struct result r2 = sched_create_task(rw_reader_task, NULL);
    SELFTEST_ASSERT(!r2.is_error, 2);

    SELFTEST_ASSERT(!selftest_poll_count(&rw_reader_done, 2, 30, 50), 3);

    /* Both readers should have been active concurrently. */
    SELFTEST_ASSERT(__atomic_load_n(&rw_readers_max, __ATOMIC_ACQUIRE) >= 2, 4);
    return 0;
}
DEFINE_SELFTEST(rwlock_concurrent_readers, test_rwlock_concurrent_readers);

/* Test 2: writer blocks readers. */
static struct rwlock wr_rw;
static volatile bool wr_writer_held;
static volatile bool wr_reader_entered;
static volatile bool wr_reader_done_flag;

static void wr_reader(void *ctx __unused)
{
    rwlock_rdlock(&wr_rw);
    __atomic_store_n(&wr_reader_entered, true, __ATOMIC_RELEASE);
    rwlock_unlock(&wr_rw);
    __atomic_store_n(&wr_reader_done_flag, true, __ATOMIC_RELEASE);
}

static i32 test_rwlock_writer_blocks(void)
{
    rwlock_init(&wr_rw);
    __atomic_store_n(&wr_writer_held, false, __ATOMIC_RELEASE);
    __atomic_store_n(&wr_reader_entered, false, __ATOMIC_RELEASE);
    __atomic_store_n(&wr_reader_done_flag, false, __ATOMIC_RELEASE);

    /* Take write lock. */
    rwlock_wrlock(&wr_rw);

    /* Spawn a reader — it should block. */
    struct result r = sched_create_task(wr_reader, NULL);
    SELFTEST_ASSERT(!r.is_error, 1);
    SELFTEST_KICK_AND_YIELD(50);

    /* Reader should not have entered. */
    SELFTEST_ASSERT(!__atomic_load_n(&wr_reader_entered, __ATOMIC_ACQUIRE), 2);

    /* Release writer. */
    rwlock_unlock(&wr_rw);

    /* Reader should now complete. */
    SELFTEST_ASSERT(!selftest_poll_flag(&wr_reader_done_flag, 20, 50), 3);
    SELFTEST_ASSERT(__atomic_load_n(&wr_reader_entered, __ATOMIC_ACQUIRE), 4);

    return 0;
}
DEFINE_SELFTEST(rwlock_writer_blocks, test_rwlock_writer_blocks);

/* Test 3: destroy while held returns EBUSY. */
static i32 test_rwlock_destroy_busy(void)
{
    struct rwlock rw;
    rwlock_init(&rw);
    rwlock_rdlock(&rw);

    i32 rc = rwlock_destroy(&rw);
    SELFTEST_ASSERT(rc == -(i32) EBUSY, 1);

    rwlock_unlock(&rw);
    rc = rwlock_destroy(&rw);
    SELFTEST_ASSERT(rc == 0, 2);
    return 0;
}
DEFINE_SELFTEST(rwlock_destroy_busy, test_rwlock_destroy_busy);

/* An rwlock waiter woken without the lock must block again, and one whose wait
 * sched_cancel_blocked tore down must return. A kernel task stands in for a
 * thread with cancellation disabled.
 */
static struct rwlock reblock_rw;

/* Parked: blocked, its cleanup installed, and switched off its hart. The three
 * fields change separately, so the check must hold twice, 2 ms apart.
 */
static bool reblock_parked_once(struct sched_task *td, enum td_state blocked)
{
    return __atomic_load_n(&td->state, __ATOMIC_ACQUIRE) == blocked &&
           __atomic_load_n(&td->td_block_cleanup, __ATOMIC_ACQUIRE) &&
           !__atomic_load_n(&td->td_on_cpu, __ATOMIC_ACQUIRE);
}

static bool reblock_parked(struct sched_task *td, enum td_state blocked)
{
    if (!reblock_parked_once(td, blocked))
        return false;
    sleep_ms(time_ms_new(2));
    return reblock_parked_once(td, blocked);
}

/* After a spurious wake the waiter must run, block again, and stay blocked. */
static i32 reblock_expect_reblock(struct sched_task *td,
                                  enum td_state blocked,
                                  volatile bool *done)
{
    i32 i = 0;
    while (!reblock_parked(td, blocked)) {
        if (++i > 200 || __atomic_load_n(done, __ATOMIC_ACQUIRE))
            return 1;
        sleep_ms(time_ms_new(1));
    }
    sleep_ms(time_ms_new(20));
    return (__atomic_load_n(done, __ATOMIC_ACQUIRE) ||
            !reblock_parked(td, blocked))
               ? 2
               : 0;
}

static struct sched_task *volatile reblock_rw_task;
static volatile i32 reblock_rw_rc;
static volatile bool reblock_rw_done;

static void reblock_rw_reader(void *ctx __unused)
{
    __atomic_store_n(&reblock_rw_task, get_curthread(), __ATOMIC_RELEASE);
    reblock_rw_rc = rwlock_timedrdlock(&reblock_rw, time_ms_new(2000));
    if (reblock_rw_rc == 0)
        rwlock_unlock(&reblock_rw);
    __atomic_store_n(&reblock_rw_done, true, __ATOMIC_RELEASE);
}

static i32 reblock_rw_start(void)
{
    __atomic_store_n(&reblock_rw_task, NULL, __ATOMIC_RELAXED);
    __atomic_store_n(&reblock_rw_done, false, __ATOMIC_RELAXED);
    if (sched_create_task(reblock_rw_reader, NULL).is_error)
        return 1;
    for (i32 i = 0; i < 200; i++) {
        struct sched_task *td =
            __atomic_load_n(&reblock_rw_task, __ATOMIC_ACQUIRE);
        if (td && reblock_parked(td, TD_STATE_BLOCKED))
            return 0;
        sleep_ms(time_ms_new(5));
    }
    return 2;
}

static i32 test_rwlock_wait_reblocks(void)
{
    rwlock_init(&reblock_rw);
    rwlock_wrlock(&reblock_rw);

    /* Cancel with cancellation disabled: the reader stays queued and blocked,
     * then takes the lock once the writer lets go.
     */
    SELFTEST_ASSERT(reblock_rw_start() == 0, 1);
    sched_cancel_blocked(reblock_rw_task);
    SELFTEST_ASSERT(reblock_expect_reblock(reblock_rw_task, TD_STATE_BLOCKED,
                                           &reblock_rw_done) == 0,
                    2);
    rwlock_unlock(&reblock_rw);
    SELFTEST_ASSERT(!selftest_poll_flag(&reblock_rw_done, 40, 5), 3);
    SELFTEST_ASSERT(reblock_rw_rc == 0, 9);

    rwlock_wrlock(&reblock_rw);
    SELFTEST_ASSERT(reblock_rw_start() == 0, 4);
    sched_wake_ready(reblock_rw_task);
    SELFTEST_ASSERT(reblock_expect_reblock(reblock_rw_task, TD_STATE_BLOCKED,
                                           &reblock_rw_done) == 0,
                    5);
    rwlock_unlock(&reblock_rw);
    SELFTEST_ASSERT(!selftest_poll_flag(&reblock_rw_done, 40, 5), 7);
    SELFTEST_ASSERT(reblock_rw_rc == 0, 8);
    return 0;
}
DEFINE_SELFTEST(rwlock_wait_reblocks, test_rwlock_wait_reblocks);
