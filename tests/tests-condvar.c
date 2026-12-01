/* SPDX-License-Identifier: MIT */
/*
 * Condition variable self-tests.
 *
 * Test 1: basic signal/wait handshake, then the same under frequent timer
 * interrupts. Test 2: broadcast wakes all waiters. Test 3: timed wait returns
 * ETIMEDOUT on expiry.
 */

#include <kernel/sync/condvar.h>
#include "tests-common.h"

/* Test 1: one producer signals, one consumer waits. */
static struct condvar cv_test_cv;
static struct pi_mutex cv_test_mtx;
static volatile bool cv_test_flag;

static void cv_test_producer(void *ctx __unused)
{
    sleep_ms(time_ms_new(50));

    pi_mutex_lock(&cv_test_mtx);
    cv_test_flag = true;
    condvar_signal(&cv_test_cv);
    pi_mutex_unlock(&cv_test_mtx);
}

static i32 test_condvar_basic(void)
{
    condvar_init(&cv_test_cv);
    pi_mutex_init(&cv_test_mtx);
    cv_test_flag = false;

    struct result r = sched_create_task(cv_test_producer, NULL);
    SELFTEST_ASSERT(!r.is_error, 1);

    pi_mutex_lock(&cv_test_mtx);
    while (!cv_test_flag)
        condvar_wait(&cv_test_cv, &cv_test_mtx);
    pi_mutex_unlock(&cv_test_mtx);

    SELFTEST_ASSERT(cv_test_flag, 2);
    return 0;
}
DEFINE_SELFTEST(condvar_basic, test_condvar_basic);

/* An interrupt that lands while a waiter is queued but still holds the mutex
 * must not switch it out for good: the signaller needs that mutex. Timer
 * interrupts every 20 us on the waiter's hart hit that window. They stop after
 * a second, because an emulator slow enough to spend all of those 20 us
 * handling the interrupt would otherwise never run the tasks again.
 */
#define CV_PREEMPT_ROUNDS 2000
#define CV_PREEMPT_TICK_MS 1000
static struct condvar cv_preempt_cv;
static struct pi_mutex cv_preempt_mtx;
static struct callout cv_preempt_tick;
static u64 cv_preempt_tick_end;
static volatile bool cv_preempt_flag;
static volatile bool cv_preempt_stop;
static volatile i32 cv_preempt_rounds;
static volatile i32 cv_preempt_done;

static void cv_preempt_tick_fn(void *arg __unused)
{
    if (!__atomic_load_n(&cv_preempt_stop, __ATOMIC_ACQUIRE) &&
        time_rdtime() < cv_preempt_tick_end)
        callout_set_ticks(&cv_preempt_tick, time_ms_to_ticks(1) / 50,
                          cv_preempt_tick_fn, NULL);
}

static void cv_preempt_waiter(void *ctx __unused)
{
    cv_preempt_tick_fn(NULL); /* arm on this hart */
    while (!__atomic_load_n(&cv_preempt_stop, __ATOMIC_ACQUIRE)) {
        pi_mutex_lock(&cv_preempt_mtx);
        while (!cv_preempt_flag &&
               !__atomic_load_n(&cv_preempt_stop, __ATOMIC_ACQUIRE))
            condvar_wait(&cv_preempt_cv, &cv_preempt_mtx);
        cv_preempt_flag = false;
        pi_mutex_unlock(&cv_preempt_mtx);
    }
    __atomic_fetch_add(&cv_preempt_done, 1, __ATOMIC_RELEASE);
}

static void cv_preempt_signaller(void *ctx __unused)
{
    while (!__atomic_load_n(&cv_preempt_stop, __ATOMIC_ACQUIRE)) {
        pi_mutex_lock(&cv_preempt_mtx);
        bool pending = cv_preempt_flag;
        if (!pending) {
            cv_preempt_flag = true;
            cv_preempt_rounds++;
            condvar_signal(&cv_preempt_cv);
        }
        if (cv_preempt_rounds >= CV_PREEMPT_ROUNDS)
            __atomic_store_n(&cv_preempt_stop, true, __ATOMIC_RELEASE);
        pi_mutex_unlock(&cv_preempt_mtx);

        /* Yield to the waiter. If it has not consumed the last signal, sleep: a
         * waiter that lost it would otherwise leave this loop spinning and
         * starve the idle-priority test task, which has to report the failure.
         */
        sleep_ms(time_ms_new(pending ? 1 : 0));
    }
    condvar_broadcast(&cv_preempt_cv);
    __atomic_fetch_add(&cv_preempt_done, 1, __ATOMIC_RELEASE);
}

static i32 test_condvar_wait_survives_preemption(void)
{
    condvar_init(&cv_preempt_cv);
    pi_mutex_init(&cv_preempt_mtx);
    callout_init(&cv_preempt_tick);
    cv_preempt_flag = false;
    cv_preempt_stop = false;
    cv_preempt_rounds = 0;
    cv_preempt_done = 0;
    cv_preempt_tick_end = time_rdtime() + time_ms_to_ticks(CV_PREEMPT_TICK_MS);

    struct result w =
        sched_create_task_pinned(cv_preempt_waiter, NULL, SCHED_PRIO_NORMAL, 0);
    struct result g = sched_create_task_pinned(cv_preempt_signaller, NULL,
                                               SCHED_PRIO_NORMAL, 0);
    bool started = !w.is_error && !g.is_error;

    i32 timed_out =
        started && selftest_poll_count(&cv_preempt_done, 2, 500, 10);

    /* End whatever started and free a stranded waiter, so a failure does not
     * stop later tests.
     */
    __atomic_store_n(&cv_preempt_stop, true, __ATOMIC_RELEASE);
    if (!started || timed_out)
        condvar_broadcast(&cv_preempt_cv);
    callout_cancel_sync(&cv_preempt_tick);
    SELFTEST_ASSERT(started, 1);
    SELFTEST_ASSERT(!timed_out, 2);
    return 0;
}
DEFINE_SELFTEST(condvar_wait_survives_preemption,
                test_condvar_wait_survives_preemption);

/* Test 2: broadcast wakes two waiters. */
static struct condvar cv_bcast_cv;
static struct pi_mutex cv_bcast_mtx;
static volatile bool cv_bcast_flag;
static volatile i32 cv_bcast_count;
static volatile i32 cv_bcast_ready;

static void cv_bcast_waiter(void *ctx __unused)
{
    pi_mutex_lock(&cv_bcast_mtx);
    __atomic_fetch_add(&cv_bcast_ready, 1, __ATOMIC_RELAXED);
    while (!cv_bcast_flag)
        condvar_wait(&cv_bcast_cv, &cv_bcast_mtx);
    pi_mutex_unlock(&cv_bcast_mtx);
    __atomic_fetch_add(&cv_bcast_count, 1, __ATOMIC_RELAXED);
}

static i32 test_condvar_broadcast(void)
{
    condvar_init(&cv_bcast_cv);
    pi_mutex_init(&cv_bcast_mtx);
    cv_bcast_flag = false;
    cv_bcast_count = 0;
    cv_bcast_ready = 0;

    struct result r;
    r = sched_create_task(cv_bcast_waiter, NULL);
    SELFTEST_ASSERT(!r.is_error, 1);
    r = sched_create_task(cv_bcast_waiter, NULL);
    SELFTEST_ASSERT(!r.is_error, 2);

    /* Wait until both waiters have entered condvar_wait. */
    SELFTEST_ASSERT(!selftest_poll_count(&(cv_bcast_ready), 2, 60, 50), 3);
    SELFTEST_KICK_AND_YIELD(20);

    pi_mutex_lock(&cv_bcast_mtx);
    cv_bcast_flag = true;
    condvar_broadcast(&cv_bcast_cv);
    pi_mutex_unlock(&cv_bcast_mtx);

    SELFTEST_ASSERT(!selftest_poll_count(&(cv_bcast_count), 2, 60, 50), 4);
    SELFTEST_ASSERT(cv_bcast_count == 2, 5);
    return 0;
}
DEFINE_SELFTEST(condvar_broadcast, test_condvar_broadcast);

/* Test 3: timed wait expires and returns ETIMEDOUT. */
static struct condvar cv_tmo_cv;
static struct pi_mutex cv_tmo_mtx;

static i32 test_condvar_timeout(void)
{
    condvar_init(&cv_tmo_cv);
    pi_mutex_init(&cv_tmo_mtx);

    pi_mutex_lock(&cv_tmo_mtx);
    i32 rc = condvar_wait_timeout(&cv_tmo_cv, &cv_tmo_mtx, time_ms_new(100));
    pi_mutex_unlock(&cv_tmo_mtx);

    SELFTEST_ASSERT(rc == -(i32) ETIMEDOUT, 1);
    return 0;
}
DEFINE_SELFTEST(condvar_timeout, test_condvar_timeout);
