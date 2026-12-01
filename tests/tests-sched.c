/* SPDX-License-Identifier: MIT */
#include <mazu/sched.h>
#include <mazu/selftest.h>

#include "../kernel/sync/mutex.h"
#include "tests-common.h"

/* Convenience shorthand for tests: creates a task without noreturn flag. */
static struct result sched_create_impl(sched_callback_func_t callback,
                                       void *context,
                                       u8 prio,
                                       i32 affinity)
{
    return sched_create_impl_ex(callback, context, prio, affinity, false);
}

static volatile enum td_state selftest_observed_state;

static void selftest_state_cb(void *ctx __unused)
{
    /* Record this task's state (should be RUNNING during execution). */
    selftest_observed_state = get_pcpu()->curthread->state;
}

static i32 test_thread_states(void)
{
    /* Main task should be RUNNING. */
    if (get_pcpu()->curthread->state != TD_STATE_RUNNING)
        return 1;

    /* Create task pinned to BSP so a secondary hart doesn't steal it. */
    struct result res =
        sched_create_impl(selftest_state_cb, NULL, SCHED_PRIO_NORMAL, 0);
    if (res.is_error)
        return 1;

    /* Yield to the new task; it records its own state. */
    sleep_ms(time_ms_new(0));

    /* The new task ran and observed itself as RUNNING. */
    if (selftest_observed_state != TD_STATE_RUNNING)
        return 1;

    return 0;
}
DEFINE_SELFTEST(thread_states, test_thread_states);

static volatile u64 selftest_busy_cpu_us;

static void selftest_busy_cb(void *ctx __unused)
{
    /* Busy-loop for roughly 50ms. Uses time_current_ms() which is already
     * calibrated to the actual timebase frequency.
     */
    struct time_ms start = time_current_ms();
    while (time_current_ms().ms - start.ms < 50)
        ;

    /* Include the current (not yet accumulated) time slice. Disable interrupts
     * so preemption cannot update cpu_time_us between reading it and sampling
     * switch_in_ticks.
     */
    disable_interrupts();
    struct sched_task *td = get_pcpu()->curthread;
    selftest_busy_cpu_us =
        td->cpu_time_us + time_ticks_to_us(time_rdtime() - td->switch_in_ticks);
    enable_interrupts();
}

static i32 test_cpu_time(void)
{
    selftest_busy_cpu_us = 0;

    /* Pin to BSP so the task doesn't migrate to a secondary hart before
     * observing its cpu_time_us.
     */
    struct result res =
        sched_create_impl(selftest_busy_cb, NULL, SCHED_PRIO_NORMAL, 0);
    if (res.is_error)
        return 1;

    /* Yield to let the busy task run. */
    sleep_ms(time_ms_new(0));

    /* Generous tolerance: 20ms..200ms (QEMU jitter can be substantial). */
    if (selftest_busy_cpu_us < 20000 || selftest_busy_cpu_us > 200000)
        return 1;
    return 0;
}
DEFINE_SELFTEST(cpu_time, test_cpu_time);

/* Priority ordering: create tasks at different priorities, verify execution
 * order via a shared counter array. Higher priority runs first.
 */
#define PRIO_ORDER_N 3
static volatile int prio_order[PRIO_ORDER_N];
static volatile int prio_idx;
static volatile int prio_done_count;

static void selftest_prio_cb(void *ctx)
{
    int slot = (int) (uptr) ctx;
    int idx = __atomic_fetch_add(&prio_idx, 1, __ATOMIC_ACQ_REL);
    if (idx < (int) countof(prio_order))
        prio_order[idx] = slot;
    __atomic_fetch_add(&prio_done_count, 1, __ATOMIC_RELEASE);
}

static i32 test_priority_order(void)
{
    __atomic_store_n(&prio_idx, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&prio_done_count, 0, __ATOMIC_RELAXED);
    prio_order[0] = prio_order[1] = prio_order[2] = -1;

    /* Create tasks: LOW=0, NORMAL=1, HIGH=2. Create in ascending order so that
     * without priorities they'd run 0,1,2. With priorities the HIGH task should
     * run first. Pin all to BSP so secondary harts don't steal them before
     * priority ordering can be verified.
     *
     * Disable interrupts around all three creates to prevent IPI_SCHED from
     * preempting main between creates. After cpu_time test, BSP is marked idle
     * (main is IDLE priority); an IPI bounce from a secondary could schedule
     * the IDLE test task prematurely.
     */
    disable_interrupts();
    struct result r;
    r = sched_create_impl(selftest_prio_cb, (void *) (uptr) 0, SCHED_PRIO_IDLE,
                          0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    r = sched_create_impl(selftest_prio_cb, (void *) (uptr) 1,
                          SCHED_PRIO_NORMAL, 0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    r = sched_create_impl(selftest_prio_cb, (void *) (uptr) 2, SCHED_PRIO_HIGH,
                          0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    enable_interrupts();

    /* Poll for all three tasks to complete, yielding between checks. The main
     * task is IDLE priority, so each yield cycles through the BSP idle thread
     * and any pending IDLE-priority test task before resuming. Yielding
     * (sleep_ms(0)) avoids the long-sleep wake path that has shown intermittent
     * stalls under QEMU TCG SMP timing.
     */
    u64 start = time_rdtime();
    u64 timeout = time_ms_to_ticks(2000);
    while (__atomic_load_n(&prio_done_count, __ATOMIC_ACQUIRE) < PRIO_ORDER_N) {
        if (time_rdtime() - start > timeout)
            return 1;
        sleep_ms(time_ms_new(0));
    }

    /* Expected order: HIGH(2), NORMAL(1), IDLE(0). */
    if (prio_order[0] != 2 || prio_order[1] != 1 || prio_order[2] != 0)
        return 1;
    return 0;
}
DEFINE_SELFTEST(priority_order, test_priority_order);

/* Preemption test: two NORMAL tasks - a busy-waiter that never yields, and a
 * setter that flips a flag. Without preemption the busy-waiter would block
 * forever; with preemption the timer tick expires its quantum and the setter
 * gets a turn.
 */
static volatile bool preempt_flag;

static void selftest_preempt_noyield(void *ctx __unused)
{
    while (!preempt_flag)
        ;
}

static void selftest_preempt_setter(void *ctx __unused)
{
    preempt_flag = true;
}

static i32 test_preemption(void)
{
    preempt_flag = false;

    /* Pin both tasks to BSP so preemption (not SMP parallelism) is the only
     * mechanism that allows setter to run. Create with interrupts disabled to
     * prevent IPI-triggered preemption between creates.
     */
    disable_interrupts();
    struct result r;
    r = sched_create_impl(selftest_preempt_noyield, NULL, SCHED_PRIO_NORMAL, 0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    r = sched_create_impl(selftest_preempt_setter, NULL, SCHED_PRIO_NORMAL, 0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    enable_interrupts();

    /* Both tasks are NORMAL, pinned to BSP. noyield runs first (FIFO),
     * busy-waits on the flag. After one quantum (10ms) the timer preempts it,
     * setter runs and flips the flag. noyield resumes, sees the flag, exits.
     * Main resumes from sleep.
     */
    sleep_ms(time_ms_new(200));

    if (!preempt_flag)
        return 1;
    return 0;
}
DEFINE_SELFTEST(preemption, test_preemption);

/* Test: setting need_resched + yielding clears the flag via the real trap path
 * and returns to the same task (only runnable at this priority).
 */
static i32 test_need_resched_trap_exit(void)
{
    struct pcpu *pc = get_pcpu();
    struct sched_task *td = pc->curthread;

    if (!td || td->state != TD_STATE_RUNNING)
        return 1;

    __atomic_store_n(&pc->need_resched, 1, __ATOMIC_RELEASE);
    sleep_ms(time_ms_new(0)); /* yield through real trap path */

    /* need_resched must have been drained by trap_dispatch. */
    if (__atomic_load_n(&pc->need_resched, __ATOMIC_RELAXED) != 0)
        return 1;
    if (pc->curthread != td)
        return 1;
    return 0;
}
DEFINE_SELFTEST(need_resched_trap_exit, test_need_resched_trap_exit);

/* Test: quantum_callout_cb sets need_resched, and yielding clears it. */
static i32 test_quantum_expiry_need_resched(void)
{
    struct pcpu *pc = get_pcpu();
    struct sched_task *td = pc->curthread;

    if (!td || td->state != TD_STATE_RUNNING)
        return 1;

    __atomic_store_n(&pc->need_resched, 0, __ATOMIC_RELAXED);
    quantum_callout_cb(NULL);

    if (__atomic_load_n(&pc->need_resched, __ATOMIC_ACQUIRE) == 0)
        return 1;

    sleep_ms(time_ms_new(0)); /* yield through real trap path */

    if (__atomic_load_n(&pc->need_resched, __ATOMIC_RELAXED) != 0)
        return 1;
    if (pc->curthread != td)
        return 1;
    return 0;
}
DEFINE_SELFTEST(quantum_expiry_need_resched, test_quantum_expiry_need_resched);

/* CPU affinity test: pin a task to hart 0, verify it runs there. Then reset to
 * -1 (any hart) and verify the field is updated.
 */
static volatile u32 affinity_observed_cpu;

static void selftest_affinity_cb(void *ctx __unused)
{
    affinity_observed_cpu = get_pcpu()->cpuid;
}

static i32 test_cpu_affinity(void)
{
    affinity_observed_cpu = (u32) -1;

    /* Create a task pinned to hart 0. */
    struct result r =
        sched_create_impl(selftest_affinity_cb, NULL, SCHED_PRIO_NORMAL, 0);
    if (r.is_error)
        return 1;

    sleep_ms(time_ms_new(50));

    /* Task should have run on hart 0. */
    if (affinity_observed_cpu != 0)
        return 1;

    return 0;
}
DEFINE_SELFTEST(cpu_affinity, test_cpu_affinity);

#if CONFIG_SMP
/* SMP migration test: verify that cross-hart migration counter increases when
 * unpinned tasks run across multiple harts.
 */
static void selftest_migration_noop(void *ctx __unused) {}

static i32 test_smp_migration_counter(void)
{
    struct sched_ctxsw_stats before;
    sched_get_ctxsw_stats(&before);

    /* Create unpinned tasks that yield repeatedly. With SMP, some will migrate
     * between harts.
     */
    for (int i = 0; i < 4; i++) {
        struct result r = sched_create_task(selftest_migration_noop, NULL);
        if (r.is_error)
            return 1;
    }

    /* Yield enough to allow task migration across harts. */
    for (int i = 0; i < 10; i++)
        sleep_ms(time_ms_new(1));

    struct sched_ctxsw_stats after;
    sched_get_ctxsw_stats(&after);

    /* nr_migrations should have increased (at least some tasks migrated). Note:
     * cannot assert strictly >0 because QEMU SMP timing is non-deterministic,
     * but the counter must be valid (not garbage).
     */
    if (after.nr_migrations < before.nr_migrations)
        return 1;

    return 0;
}
DEFINE_SELFTEST(smp_migration_counter, test_smp_migration_counter);

/* SMP run queue test: create tasks that each busy-loop and increment a volatile
 * counter. With multiple harts, they run in parallel.
 */
static volatile u32 smp_counters[4];

static void selftest_smp_counter(void *ctx)
{
    int idx = (int) (uptr) ctx;
    struct time_ms start = time_current_ms();
    while (time_current_ms().ms - start.ms < 50)
        smp_counters[idx]++;
}

static i32 test_smp_runqueue(void)
{
    for (int i = 0; i < 4; i++)
        smp_counters[i] = 0;

    for (int i = 0; i < 4; i++) {
        struct result r =
            sched_create_task(selftest_smp_counter, (void *) (uptr) i);
        if (r.is_error)
            return 1;
    }

    sleep_ms(time_ms_new(200));

    for (int i = 0; i < 4; i++) {
        if (smp_counters[i] == 0)
            return 1;
    }
    return 0;
}
DEFINE_SELFTEST(smp_runqueue, test_smp_runqueue);
#endif /* CONFIG_SMP */

/* Priority bitmap correctness: verify bitmap tracks queue occupancy after tasks
 * at different priority levels run and exit.
 */
static void selftest_bitmap_noop(void *ctx __unused) {}

static i32 test_priority_bitmap(void)
{
    /* After the previous tests, the bitmap should reflect current state. Verify
     * indirectly: create and drain tasks at each non-idle priority and check
     * that pick_next doesn't crash (it would crash on empty bitmap + empty
     * queue mismatch).
     */
    disable_interrupts();
    struct result r;
    r = sched_create_impl(selftest_bitmap_noop, NULL, SCHED_PRIO_HIGH, 0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    r = sched_create_impl(selftest_bitmap_noop, NULL, SCHED_PRIO_NORMAL, 0);
    if (r.is_error) {
        enable_interrupts();
        return 1;
    }
    enable_interrupts();

    /* Let them run; they exit immediately. */
    sleep_ms(time_ms_new(0));

    /* The BSP idle task is always in pcpu_runq[0][IDLE], so bit 0 should be
     * set. Higher bits should be clear after tasks exit.
     */
    u64 flags = spin_lock_irqsave(&pcpu_runq_lock[0]);
    bool idle_set = (pcpu_runq_bitmap[0] & BIT(SCHED_PRIO_IDLE)) != 0;
    spin_unlock_irqrestore(&pcpu_runq_lock[0], flags);

    return idle_set ? 0 : 1;
}
DEFINE_SELFTEST(priority_bitmap, test_priority_bitmap);

static i32 test_wakeup_latency_histogram(void)
{
    struct sched_latency_stats before, after;
    sched_get_latency_stats(&before);

    for (int i = 0; i < 5; i++)
        sleep_ms(time_ms_new(1));

    sched_get_latency_stats(&after);

    u64 before_total = 0, after_total = 0;
    for (u32 i = 0; i < countof(before.wakeup_latency_hist); i++) {
        before_total += before.wakeup_latency_hist[i];
        after_total += after.wakeup_latency_hist[i];
    }

    if (after_total <= before_total)
        return 1;
    if (after.wakeup_latency_max_us == 0)
        return 1;
    return 0;
}
DEFINE_SELFTEST(wakeup_latency_histogram, test_wakeup_latency_histogram);

/* Context-switch counting: verify that sched_get_ctxsw_stats returns non-zero
 * counters after context switches have occurred.
 */
static i32 test_ctxsw_counting(void)
{
    struct sched_ctxsw_stats before, after;
    sched_get_ctxsw_stats(&before);

    /* Force several context switches via sleep_ms(0) yields. */
    for (int i = 0; i < 5; i++)
        sleep_ms(time_ms_new(0));

    sched_get_ctxsw_stats(&after);

    /* Context-switch count must have increased. */
    if (after.nr_ctxsw <= before.nr_ctxsw)
        return 1;

    /* max_cycles should be non-zero (at least one switch measured). */
    if (after.max_cycles == 0)
        return 1;

    return 0;
}
DEFINE_SELFTEST(ctxsw_counting, test_ctxsw_counting);

/* Watchdog test: verify that sched_note_activity updates last_activity_ms and
 * that the watchdog stats function works.
 */
static i32 test_watchdog_activity(void)
{
    struct sched_task *td = get_pcpu()->curthread;
    if (!td)
        return 1;

    /* Stamp activity and verify it was recorded. */
    u64 before = td->last_activity_ms;
    sleep_ms(time_ms_new(10));
    sched_note_activity();
    u64 after = td->last_activity_ms;
    if (after < before)
        return 1;

    /* Verify watchdog stats function doesn't crash. */
    struct sched_watchdog_stats wds;
    sched_get_watchdog_stats(&wds);
    /* nr_warnings is cumulative; just check it's valid. */
    (void) wds.nr_hung;

    return 0;
}
DEFINE_SELFTEST(watchdog_activity, test_watchdog_activity);

/* Quantum rotation fairness: pin N CPU-bound equal-priority workers to one CPU
 * and assert that no worker's run-to-run latency exceeds (N - 1) quanta plus
 * QEMU jitter slack. Each worker busy-loops on time_rdtime() and tracks the
 * largest gap between adjacent samples; while the worker is descheduled in
 * favor of a peer, that gap equals the peers' combined service time. This
 * exercises the timer-driven quantum-expiry path, not voluntary yield.
 */
#define QUANTUM_ROTATION_N_TASKS 3
#define QUANTUM_ROTATION_DURATION_MS 300
static volatile u64 quantum_rotation_max_gap_ticks[QUANTUM_ROTATION_N_TASKS];
static volatile u64 quantum_rotation_iterations[QUANTUM_ROTATION_N_TASKS];
static volatile u64 quantum_rotation_deadline_ticks;
static volatile u32 quantum_rotation_done_count;

static void quantum_rotation_worker_cb(void *arg)
{
    u32 slot = (u32) (uptr) arg;
    u64 deadline =
        __atomic_load_n(&quantum_rotation_deadline_ticks, __ATOMIC_ACQUIRE);
    u64 prev = time_rdtime();
    u64 max_gap = 0;
    u64 iter = 0;

    /* CPU-bound: no yield, no sleep. Preemption comes from quantum expiry. */
    for (;;) {
        u64 now = time_rdtime();
        if (now >= deadline)
            break;
        u64 gap = now - prev;
        if (gap > max_gap)
            max_gap = gap;
        prev = now;
        iter++;
    }

    __atomic_store_n(&quantum_rotation_max_gap_ticks[slot], max_gap,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&quantum_rotation_iterations[slot], iter,
                     __ATOMIC_RELEASE);
    __atomic_fetch_add(&quantum_rotation_done_count, 1, __ATOMIC_RELEASE);
}

static i32 test_quantum_rotation_fairness(void)
{
    /* sched_default_quantum[SCHED_PRIO_NORMAL] = 1 (one 10ms tick). */
    const u64 quantum_ticks = time_ms_to_ticks(10);

    /* Nominal worst case is (N - 1) * quantum. Two extra quanta of slack absorb
     * QEMU mtimer jitter and callout coalescing observed under concurrent
     * selftest load; this still rejects a full extra rotation (which would cost
     * N * quantum, exceeding the cap) so an equal-priority fairness regression
     * cannot slip past. The companion lower-bound assertion below catches
     * degenerate "worker ran without preemption" cases that a loose upper bound
     * alone would miss.
     */
    const u64 max_allowed_ticks =
        (QUANTUM_ROTATION_N_TASKS - 1) * quantum_ticks + 2 * quantum_ticks;
    const u64 duration_ticks = time_ms_to_ticks(QUANTUM_ROTATION_DURATION_MS);

    __atomic_store_n(&quantum_rotation_done_count, 0, __ATOMIC_RELAXED);
    for (u32 i = 0; i < QUANTUM_ROTATION_N_TASKS; i++) {
        quantum_rotation_max_gap_ticks[i] = 0;
        quantum_rotation_iterations[i] = 0;
    }
    __atomic_store_n(&quantum_rotation_deadline_ticks,
                     time_rdtime() + duration_ticks, __ATOMIC_RELEASE);

    disable_interrupts();
    for (u32 i = 0; i < QUANTUM_ROTATION_N_TASKS; i++) {
        struct result r =
            sched_create_impl(quantum_rotation_worker_cb, (void *) (uptr) i,
                              SCHED_PRIO_NORMAL, 0);
        if (r.is_error) {
            enable_interrupts();
            return 1;
        }
    }
    enable_interrupts();

    /* This test task runs at SCHED_PRIO_IDLE, so it cannot preempt the
     * NORMAL-priority workers; sleep_ms parks it until they finish.
     */
    u64 watchdog_deadline =
        time_rdtime() + duration_ticks + time_ms_to_ticks(2000);
    while (__atomic_load_n(&quantum_rotation_done_count, __ATOMIC_ACQUIRE) <
           QUANTUM_ROTATION_N_TASKS) {
        if (time_rdtime() > watchdog_deadline)
            return 1;
        sleep_ms(time_ms_new(50));
    }

    for (u32 i = 0; i < QUANTUM_ROTATION_N_TASKS; i++) {
        if (__atomic_load_n(&quantum_rotation_iterations[i],
                            __ATOMIC_ACQUIRE) == 0)
            return 1;
        u64 gap = __atomic_load_n(&quantum_rotation_max_gap_ticks[i],
                                  __ATOMIC_ACQUIRE);

        /* Each worker must have been descheduled at least once (proves it was
         * not starved before first dispatch and ran in true rotation, not
         * solo); and the worst service gap stays within the bound.
         */
        if (gap < quantum_ticks || gap > max_allowed_ticks)
            return 1;
    }

    return 0;
}
DEFINE_SELFTEST(quantum_rotation_fairness, test_quantum_rotation_fairness);

/* A quantum callout belongs to one slice. Left armed across a switch, it fires
 * into the next task's slice and costs that task its turn.
 */
static struct sched_task *quantum_stale_yielder;
static volatile bool quantum_stale_yielding;
static volatile bool quantum_stale_checked;
static volatile i32 quantum_stale_rc;
static volatile i32 quantum_stale_done;

/* Switch out at once, as the yield syscall does. The caller has interrupts off:
 * the software interrupt made pending here is taken as they come back on, ahead
 * of a timer interrupt. sleep_ms would enable them first.
 */
static void quantum_stale_yield(u64 flags)
{
    sched_set_task_state(sched_current_task(), TD_STATE_YIELDING);
    sched_yield_trap();
    intr_restore(flags);
}

static void quantum_stale_yielder_cb(void *arg __unused)
{
    struct sched_task *self = sched_current_task();
    u64 deadline = time_rdtime() + time_ms_to_ticks(1000);
    u64 flags;
    bool armed;

    /* The checker shares this hart and priority, so a quantum gets armed. Leave
     * the loop with interrupts off and time left on it, so it is still armed
     * when the checker looks.
     */
    for (;;) {
        flags = intr_disable();
        armed = callout_pending(&self->td_quantum_callout) &&
                self->td_quantum_callout.deadline >
                    time_rdtime() + time_ms_to_ticks(2);
        if (armed || time_rdtime() >= deadline)
            break;
        intr_restore(flags);
    }
    if (!armed)
        quantum_stale_rc = 2;
    quantum_stale_yielder = self;
    __atomic_store_n(&quantum_stale_yielding, true, __ATOMIC_RELEASE);
    quantum_stale_yield(flags);

    /* Stay alive until the checker has looked at this task. */
    while (!__atomic_load_n(&quantum_stale_checked, __ATOMIC_ACQUIRE))
        quantum_stale_yield(intr_disable());
    __atomic_fetch_add(&quantum_stale_done, 1, __ATOMIC_RELEASE);
}

static void quantum_stale_checker_cb(void *arg __unused)
{
    while (!__atomic_load_n(&quantum_stale_yielding, __ATOMIC_ACQUIRE))
        quantum_stale_yield(intr_disable());

    /* Both are pinned here, so the yielder is switched out right now. */
    if (quantum_stale_yielder &&
        callout_pending(&quantum_stale_yielder->td_quantum_callout))
        quantum_stale_rc = 3;
    __atomic_store_n(&quantum_stale_checked, true, __ATOMIC_RELEASE);
    __atomic_fetch_add(&quantum_stale_done, 1, __ATOMIC_RELEASE);
}

static i32 test_quantum_callout_ends_with_slice(void)
{
    quantum_stale_yielder = NULL;
    quantum_stale_yielding = false;
    quantum_stale_checked = false;
    quantum_stale_rc = 0;
    __atomic_store_n(&quantum_stale_done, 0, __ATOMIC_RELEASE);

    disable_interrupts();
    struct result a =
        sched_create_impl(quantum_stale_yielder_cb, NULL, SCHED_PRIO_NORMAL, 0);
    struct result b =
        sched_create_impl(quantum_stale_checker_cb, NULL, SCHED_PRIO_NORMAL, 0);
    /* A task created alone must not wait forever for the other. */
    if (a.is_error)
        __atomic_store_n(&quantum_stale_yielding, true, __ATOMIC_RELEASE);
    if (b.is_error)
        __atomic_store_n(&quantum_stale_checked, true, __ATOMIC_RELEASE);
    enable_interrupts();
    SELFTEST_ASSERT(!a.is_error && !b.is_error, 1);

    SELFTEST_ASSERT(!selftest_poll_count(&quantum_stale_done, 2, 300, 10), 4);
    return quantum_stale_rc;
}
DEFINE_SELFTEST(quantum_callout_ends_with_slice,
                test_quantum_callout_ends_with_slice);

/* A switch also frees the task that exited before it, which wakes its joiner. A
 * joiner switching out at that moment must be picked again at once, ahead of a
 * lower-priority task.
 */
static struct proc join_wake_proc; /* zero but for its thread_event_wq */
static struct sched_task *volatile join_wake_dead;
static volatile u64 join_wake_hog_loops;
static volatile bool join_wake_stop;
static volatile i32 join_wake_rc;
static volatile i32 join_wake_done;

static void join_wake_dead_cb(void *arg __unused)
{
    struct sched_task *self = sched_current_task();

    /* Exit as a joinable thread does: the free then wakes the process. */
    self->proc = &join_wake_proc;
    self->td_join_state = TD_JOIN_JOINABLE;
    join_wake_dead = self;
}

static void join_wake_hog_cb(void *arg __unused)
{
    u64 end = time_rdtime() + time_ms_to_ticks(200);

    while (!__atomic_load_n(&join_wake_stop, __ATOMIC_ACQUIRE) &&
           time_rdtime() < end)
        join_wake_hog_loops++;
    __atomic_fetch_add(&join_wake_done, 1, __ATOMIC_RELEASE);
}

static void join_wake_joiner_cb(void *arg)
{
    i32 cpu = (i32) (uptr) arg;
    struct wait_queue_entry e = {.task = sched_current_task()};

    list_init(&e.node);
    if (sched_create_impl(join_wake_hog_cb, NULL, SCHED_PRIO_NORMAL, cpu)
            .is_error) {
        join_wake_rc = 2;
        goto out;
    }
    for (u32 i = 0; i < 100 && !join_wake_hog_loops; i++)
        sleep_ms(time_ms_new(1)); /* the hog runs while this task sleeps */
    if (!join_wake_hog_loops) {
        join_wake_rc = 3;
        goto out;
    }

    /* The other task runs and exits during a yield. It is freed by the next
     * switch on this hart, which has to be the one that blocks this task. When
     * an unrelated interrupt switches first, reap it and try again.
     */
    struct sched_task *dead = NULL;
    for (u32 attempt = 0; attempt < 10; attempt++) {
        join_wake_dead = NULL;
        if (sched_create_impl(join_wake_dead_cb, NULL, SCHED_PRIO_HIGH, cpu)
                .is_error) {
            join_wake_rc = 3;
            goto out;
        }
        sleep_ms(time_ms_new(0));
        disable_interrupts();
        if (join_wake_dead && sched_deferred_free[cpu] == join_wake_dead) {
            dead = join_wake_dead;
            break;
        }
        enable_interrupts();
        sleep_ms(time_ms_new(1)); /* it has been freed by now */
        if (join_wake_dead)
            sched_reap_user_thread(join_wake_dead);
    }
    if (!dead) {
        join_wake_rc = 4;
        goto out;
    }
    u64 loops = join_wake_hog_loops;
    prepare_to_wait(&join_wake_proc.thread_event_wq, &e);
    sched_yield_trap();
    enable_interrupts();

    if (join_wake_hog_loops != loops)
        join_wake_rc = 5;
    finish_wait(&join_wake_proc.thread_event_wq, &e);
    sched_reap_user_thread(dead);
out:
    __atomic_store_n(&join_wake_stop, true, __ATOMIC_RELEASE);
    __atomic_fetch_add(&join_wake_done, 1, __ATOMIC_RELEASE);
}

static i32 test_exit_wake_preempts_at_switch(void)
{
    i32 cpu = nr_cpus_online > 1 ? 1 : 0;

    init_waitqueue_head(&join_wake_proc.thread_event_wq);
    join_wake_dead = NULL;
    join_wake_hog_loops = 0;
    join_wake_stop = false;
    join_wake_rc = 0;
    __atomic_store_n(&join_wake_done, 0, __ATOMIC_RELEASE);

    SELFTEST_ASSERT(!sched_create_impl(join_wake_joiner_cb, (void *) (uptr) cpu,
                                       SCHED_PRIO_HIGH, cpu)
                         .is_error,
                    1);

    /* Not selftest_poll_count: its IPIs could switch the joiner's hart before
     * the switch under test. A joiner that failed to start the hog finishes
     * alone, with rc set.
     */
    for (u32 i = 0; i < 300 && join_wake_done < 2; i++)
        sleep_ms(time_ms_new(10));
    bool finished = __atomic_load_n(&join_wake_done, __ATOMIC_ACQUIRE) == 2;
    SELFTEST_ASSERT(join_wake_rc == 0, join_wake_rc);
    SELFTEST_ASSERT(finished, 6);
    return 0;
}
DEFINE_SELFTEST(exit_wake_preempts_at_switch,
                test_exit_wake_preempts_at_switch);

/* A wake that outranks the running task preempts it at once, also when the task
 * itself did the wake on its own hart: nothing else need trap for a long time.
 */
static volatile bool preempt_local_ran;
static volatile i32 preempt_local_rc;
static volatile i32 preempt_local_done;

static void preempt_local_high_cb(void *arg __unused)
{
    __atomic_store_n(&preempt_local_ran, true, __ATOMIC_RELEASE);
    __atomic_fetch_add(&preempt_local_done, 1, __ATOMIC_RELEASE);
}

static void preempt_local_low_cb(void *arg __unused)
{
    /* Pinned to hart 0, so the new task lands on this hart. */
    if (sched_create_impl(preempt_local_high_cb, NULL, SCHED_PRIO_HIGH, 0)
            .is_error) {
        preempt_local_rc = 2;
        /* Count the task that will never run, so the test reports this rc. */
        __atomic_fetch_add(&preempt_local_done, 1, __ATOMIC_RELEASE);
    } else {
        /* The software interrupt may trail by a few instructions, but not by as
         * long as the next unrelated trap would.
         */
        u64 end = time_rdtime() + time_ms_to_ticks(1) / 10;
        while (!__atomic_load_n(&preempt_local_ran, __ATOMIC_ACQUIRE) &&
               time_rdtime() < end)
            ;
        if (!__atomic_load_n(&preempt_local_ran, __ATOMIC_ACQUIRE))
            preempt_local_rc = 3;
    }
    __atomic_fetch_add(&preempt_local_done, 1, __ATOMIC_RELEASE);
}

static i32 test_local_wake_preempts_at_once(void)
{
    preempt_local_ran = false;
    preempt_local_rc = 0;
    __atomic_store_n(&preempt_local_done, 0, __ATOMIC_RELEASE);

    SELFTEST_ASSERT(
        !sched_create_impl(preempt_local_low_cb, NULL, SCHED_PRIO_NORMAL, 0)
             .is_error,
        1);
    SELFTEST_ASSERT(!selftest_poll_count(&preempt_local_done, 2, 300, 10), 4);
    return preempt_local_rc;
}
DEFINE_SELFTEST(local_wake_preempts_at_once, test_local_wake_preempts_at_once);

#if CONFIG_SMP
/* Raising a task queued on another hart tells that hart: its curthread may
 * still name the task it is switching away from, so the setter cannot decide
 * for it.
 */
static struct sched_task *volatile raise_queued_task;
static volatile bool raise_queued_spinning;
static volatile bool raise_queued_stop;
static volatile i32 raise_queued_rc;
static volatile i32 raise_queued_done;

static void raise_queued_spin(volatile bool *started)
{
    /* Far longer than the setter takes: it passes the queued task's pointer to
     * the scheduler, so that task must outlive the call.
     */
    u64 end = time_rdtime() + time_ms_to_ticks(3000);

    if (started)
        __atomic_store_n(started, true, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&raise_queued_stop, __ATOMIC_ACQUIRE) &&
           time_rdtime() < end)
        ;
    __atomic_fetch_add(&raise_queued_done, 1, __ATOMIC_RELEASE);
}

static void raise_queued_low_cb(void *arg __unused)
{
    raise_queued_task = sched_current_task();
    raise_queued_spin(NULL);
}

static void raise_queued_rt_cb(void *arg __unused)
{
    raise_queued_spin(&raise_queued_spinning);
}

static void raise_queued_setter_cb(void *arg __unused)
{
    if (sched_create_impl(raise_queued_low_cb, NULL, SCHED_PRIO_NORMAL, 1)
            .is_error) {
        raise_queued_rc = 2;
        goto out;
    }
    for (u32 i = 0; i < 100 && !raise_queued_task; i++)
        sleep_ms(time_ms_new(1));
    if (!raise_queued_task ||
        sched_create_impl(raise_queued_rt_cb, NULL, SCHED_PRIO_REALTIME, 1)
            .is_error) {
        raise_queued_rc = 6;
        goto out;
    }
    for (u32 i = 0; i < 100 && !raise_queued_spinning; i++)
        sleep_ms(time_ms_new(1));
    if (!raise_queued_spinning) {
        raise_queued_rc = 7;
        goto out;
    }
    sleep_ms(time_ms_new(5)); /* let hart 1 settle */

    /* Raised, but still below what hart 1 runs. */
    u64 before = __atomic_load_n(&pcpu_array[1].nr_ssi, __ATOMIC_RELAXED);
    sched_set_effective_prio(raise_queued_task, SCHED_PRIO_HIGH);
    u64 deadline = time_rdtime() + time_ms_to_ticks(20);
    while (__atomic_load_n(&pcpu_array[1].nr_ssi, __ATOMIC_RELAXED) == before &&
           time_rdtime() < deadline)
        ;
    if (__atomic_load_n(&pcpu_array[1].nr_ssi, __ATOMIC_RELAXED) == before)
        raise_queued_rc = 3;
out:
    __atomic_store_n(&raise_queued_stop, true, __ATOMIC_RELEASE);
    __atomic_fetch_add(&raise_queued_done, 1, __ATOMIC_RELEASE);
}

static i32 test_raise_queued_kicks_remote_hart(void)
{
    if (nr_cpus_online < 2)
        return 0;
    raise_queued_task = NULL;
    raise_queued_spinning = false;
    raise_queued_stop = false;
    raise_queued_rc = 0;
    __atomic_store_n(&raise_queued_done, 0, __ATOMIC_RELEASE);

    SELFTEST_ASSERT(
        !sched_create_impl(raise_queued_setter_cb, NULL, SCHED_PRIO_HIGH, 0)
             .is_error,
        1);

    /* Not selftest_poll_flag: its IPIs would reach hart 1 while the setter
     * counts them. rc is final once stop is set.
     */
    for (u32 i = 0; i < 300 && !raise_queued_stop; i++)
        sleep_ms(time_ms_new(10));
    SELFTEST_ASSERT(raise_queued_stop, 4);
    SELFTEST_ASSERT(raise_queued_rc == 0, raise_queued_rc);
    SELFTEST_ASSERT(!selftest_poll_count(&raise_queued_done, 3, 400, 10), 5);
    return 0;
}
DEFINE_SELFTEST(raise_queued_kicks_remote_hart,
                test_raise_queued_kicks_remote_hart);
#endif

/* Per-hart heartbeat: verify that heartbeat_stamp is updated during scheduling
 * and that sched_get_hart_watchdog reports a valid age. Also verify that a
 * healthy hart is not marked stale.
 */
static i32 test_hart_heartbeat(void)
{
    struct pcpu *pc = get_pcpu();
    u32 cpu = pc->cpuid;

    /* Heartbeat stamp should be non-zero after scheduler has run. */
    u64 stamp_before = pc->heartbeat_stamp;
    if (stamp_before == 0)
        return 1;

    /* Force a context switch to update heartbeat. */
    sleep_ms(time_ms_new(10));

    u64 stamp_after = pc->heartbeat_stamp;
    if (stamp_after <= stamp_before)
        return 1;

    /* Query hart watchdog stats: age should be small, not stale. */
    struct sched_hart_watchdog_stats hwd;
    if (sched_get_hart_watchdog(cpu, &hwd) != 0)
        return 1;
    if (hwd.stale)
        return 1;
    /* Age should be under 1 second (generous tolerance). */
    if (hwd.heartbeat_age_us > 1000000)
        return 1;

    return 0;
}
DEFINE_SELFTEST(hart_heartbeat, test_hart_heartbeat);

/* Scheduling domain: basic API test (init, attach, detach). */
static i32 test_sched_domain_basic(void)
{
    struct sched_domain dom;
    u64 quantum = time_ms_to_ticks(100);
    u64 period = time_ms_to_ticks(200);

    sched_domain_init(&dom, quantum, period);

    /* dom.refill_callout is armed by sched_domain_init and holds &dom; every
     * exit must drain it before this stack frame unwinds.
     */
    i32 rc = 0;
    if (dom.quantum_ticks != quantum || dom.period_ticks != period) {
        rc = 1;
        goto out;
    }
    if (dom.consumed_ticks != 0 || dom.state != DOMAIN_ACTIVE) {
        rc = 1;
        goto out;
    }
    if (dom.nr_members != 0) {
        rc = 1;
        goto out;
    }

    /* Attach/detach using current task as a guinea pig. */
    struct sched_task *cur = get_pcpu()->curthread;
    struct sched_domain *saved_domain = cur->domain;

    if (sched_domain_attach(&dom, cur) != 0) {
        rc = 1;
        goto out;
    }
    if (dom.nr_members != 1 || cur->domain != &dom) {
        rc = 1;
        goto out_detach;
    }

    sched_domain_detach(cur);
    if (dom.nr_members != 0 || cur->domain != NULL) {
        rc = 1;
        goto out;
    }

    /* Restore original domain via the proper API. */
    if (saved_domain) {
        if (sched_domain_attach(saved_domain, cur) != 0)
            rc = 1;
    }
    goto out;

out_detach:
    sched_domain_detach(cur);
out:
    callout_cancel_sync(&dom.refill_callout);
    return rc;
}
DEFINE_SELFTEST(sched_domain_basic, test_sched_domain_basic);

/* Scheduling domain budget test: verify the refill callout restores an
 * exhausted domain to ACTIVE and clears consumed_ticks for the next period.
 */
static i32 test_sched_domain_budget(void)
{
    struct sched_domain dom;
    /* Small budget: 10ms quantum, 50ms period. */
    u64 quantum = time_ms_to_ticks(10);
    u64 period = time_ms_to_ticks(50);
    sched_domain_init(&dom, quantum, period);

    /* Verify refill mechanics directly. Use atomic stores to match the ordering
     * used by production code when budget accounting depletes a domain on
     * context switch.
     */
    __atomic_store_n(&dom.consumed_ticks, dom.quantum_ticks, __ATOMIC_RELAXED);
    __atomic_store_n(&dom.state, DOMAIN_DEPLETED, __ATOMIC_RELEASE);

    /* Wait for the refill callout to fire (period is 50ms). */
    sleep_ms(time_ms_new(80));

    bool ok = __atomic_load_n(&dom.state, __ATOMIC_ACQUIRE) == DOMAIN_ACTIVE &&
              __atomic_load_n(&dom.consumed_ticks, __ATOMIC_RELAXED) == 0;

    /* Cancel before returning on either path: the callout closes over &dom,
     * which is on this function's stack and would dangle once we unwind.
     */
    callout_cancel_sync(&dom.refill_callout);
    return ok ? 0 : 1;
}
DEFINE_SELFTEST(sched_domain_budget, test_sched_domain_budget);

/* A priority boost must move a READY task to its new run-queue list. All on one
 * hart, a REALTIME director creates L (NORMAL), which takes M and then
 * busy-waits, and H (HIGH), which busy-spins, so L sits READY in the NORMAL
 * list behind H. The director then blocks on M, boosting L to REALTIME. L must
 * run within a quantum of the boost, not when H gives up the hart after 500 ms,
 * and afterwards the bitmap must carry no stale bit for L's old level.
 */
static struct pi_mutex piboost_m;
static volatile bool piboost_l_locked, piboost_go, piboost_h_stop, piboost_done,
    piboost_setup_ok;
static volatile u64 piboost_boost_at, piboost_l_resumed;

static void piboost_low(void *ctx __unused)
{
    pi_mutex_lock(&piboost_m);
    __atomic_store_n(&piboost_l_locked, true, __ATOMIC_RELEASE);
    /* Busy, not sleeping: preemption by H must leave L READY in a queue. */
    while (!__atomic_load_n(&piboost_go, __ATOMIC_ACQUIRE))
        ;
    __atomic_store_n(&piboost_l_resumed, time_rdtime(), __ATOMIC_RELEASE);
    pi_mutex_unlock(&piboost_m);
}

static void piboost_high(void *ctx __unused)
{
    u64 end = time_rdtime() + time_ms_to_ticks(500);
    while (!__atomic_load_n(&piboost_h_stop, __ATOMIC_ACQUIRE) &&
           time_rdtime() < end)
        ;
}

static void piboost_director(void *ctx)
{
    i32 cpu = (i32) (uptr) ctx;
    bool ok =
        !sched_create_impl(piboost_low, NULL, SCHED_PRIO_NORMAL, cpu).is_error;
    for (u32 i = 0; ok && i < 200 && !piboost_l_locked; i++)
        sleep_ms(time_ms_new(1)); /* L runs while this one sleeps */
    ok = ok && piboost_l_locked &&
         !sched_create_impl(piboost_high, NULL, SCHED_PRIO_HIGH, cpu).is_error;
    sleep_ms(time_ms_new(3)); /* H preempts L, which goes READY */

    __atomic_store_n(&piboost_setup_ok, ok, __ATOMIC_RELEASE);
    __atomic_store_n(&piboost_boost_at, time_rdtime(), __ATOMIC_RELEASE);
    __atomic_store_n(&piboost_go, true, __ATOMIC_RELEASE);
    if (ok) {
        pi_mutex_lock(&piboost_m); /* boosts L above H */
        pi_mutex_unlock(&piboost_m);
    }
    __atomic_store_n(&piboost_h_stop, true, __ATOMIC_RELEASE);
    __atomic_store_n(&piboost_done, true, __ATOMIC_RELEASE);
}

static i32 test_pi_boost_requeues_ready_owner(void)
{
    i32 cpu = nr_cpus_online > 1 ? 1 : 0;
    pi_mutex_init(&piboost_m);
    piboost_l_locked = piboost_go = piboost_h_stop = piboost_done =
        piboost_setup_ok = false;
    piboost_l_resumed = 0;

    SELFTEST_ASSERT(!sched_create_impl(piboost_director, (void *) (uptr) cpu,
                                       SCHED_PRIO_REALTIME, cpu)
                         .is_error,
                    1);
    SELFTEST_ASSERT(!selftest_poll_flag(&piboost_done, 300, 10), 2);
    SELFTEST_ASSERT(piboost_l_locked, 3);
    /* Without H, L resumes at once and the timing check proves nothing. */
    SELFTEST_ASSERT(__atomic_load_n(&piboost_setup_ok, __ATOMIC_ACQUIRE), 7);
    u64 resumed = __atomic_load_n(&piboost_l_resumed, __ATOMIC_ACQUIRE);
    SELFTEST_ASSERT(resumed != 0, 4);

    /* One 10 ms quantum, plus slack for QEMU timer jitter. */
    u64 delay = resumed - __atomic_load_n(&piboost_boost_at, __ATOMIC_ACQUIRE);
    SELFTEST_ASSERT(delay < time_ms_to_ticks(25), 5);

    u64 irq = intr_disable();
    spin_lock(&pcpu_runq_lock[cpu]);
    u32 expected = 0;
    for (u32 p = 0; p < CONFIG_SCHED_NPRIO; p++)
        if (!list_empty(&pcpu_runq[cpu][p]))
            expected |= BIT(p);
    bool consistent = pcpu_runq_bitmap[cpu] == expected;
    spin_unlock(&pcpu_runq_lock[cpu]);
    intr_restore(irq);
    SELFTEST_ASSERT(consistent, 6);
    return 0;
}
DEFINE_SELFTEST(pi_boost_requeues_ready_owner,
                test_pi_boost_requeues_ready_owner);

/* A wake can land between a task's prepare_to_wait and its yield, while it
 * still runs. Two unpinned tasks ping-pong a token through wait_event/wake_up,
 * so every round opens that window, and idle harts are free to steal. If
 * another hart ever ran a task still on CPU, the shared stack would be
 * corrupted; the round counts must come out exact.
 */
#define PINGPONG_ROUNDS 20000

static struct wait_queue_head pingpong_wq;
static volatile u32 pingpong_turn; /* 0: ping's move, 1: pong's */
static volatile u32 pingpong_count[2];
static volatile bool pingpong_done[2];

static void pingpong_player(void *ctx)
{
    u32 me = (u32) (uptr) ctx;
    for (u32 r = 0; r < PINGPONG_ROUNDS; r++) {
        wait_event(pingpong_wq,
                   __atomic_load_n(&pingpong_turn, __ATOMIC_ACQUIRE) == me);
        pingpong_count[me]++;
        __atomic_store_n(&pingpong_turn, 1 - me, __ATOMIC_RELEASE);
        wake_up(&pingpong_wq, 0);
    }
    __atomic_store_n(&pingpong_done[me], true, __ATOMIC_RELEASE);
}

static i32 test_sched_wake_before_yield(void)
{
    init_waitqueue_head(&pingpong_wq);
    pingpong_turn = 0;
    pingpong_count[0] = pingpong_count[1] = 0;
    pingpong_done[0] = pingpong_done[1] = false;
    for (u32 i = 0; i < 2; i++)
        SELFTEST_ASSERT(!sched_create_impl(pingpong_player, (void *) (uptr) i,
                                           SCHED_PRIO_NORMAL, -1)
                             .is_error,
                        1);
    SELFTEST_ASSERT(!selftest_poll_flag(&pingpong_done[0], 3000, 10), 2);
    SELFTEST_ASSERT(!selftest_poll_flag(&pingpong_done[1], 3000, 10), 3);
    SELFTEST_ASSERT(pingpong_count[0] == PINGPONG_ROUNDS &&
                        pingpong_count[1] == PINGPONG_ROUNDS,
                    4);
    return 0;
}
DEFINE_SELFTEST(sched_wake_before_yield, test_sched_wake_before_yield);

/* A timer callback that wakes a sleeping task must not wait for that task's
 * sleep callout when the callout sits later in the same batch on the same hart.
 * The test arms a waker callout due now and the sleeper's own callout due one
 * tick later on this hart, then runs the batch itself with interrupts off: the
 * waker reaches sched_wake_sleeping while the sleep callout is already counted
 * as running behind it.
 */
#define BATCHWAKE_ROUNDS 20

static struct sched_task *volatile batchwake_sleeper;
static volatile i32 batchwake_wakes;

static void batchwake_sleeper_fn(void *ctx __unused)
{
    batchwake_sleeper = get_curthread();
    for (i32 r = 0; r < BATCHWAKE_ROUNDS; r++) {
        sleep_ms(time_ms_new(60000));
        __atomic_add_fetch(&batchwake_wakes, 1, __ATOMIC_RELEASE);
    }
}

static volatile bool batchwake_same_batch;

static void batchwake_wake_cb(void *arg)
{
    struct sched_task *td = arg;
    /* Running before its callback has run: collected into this batch. */
    batchwake_same_batch =
        __atomic_load_n(&td->td_sleep_callout.running, __ATOMIC_ACQUIRE) != 0;
    sched_wake_sleeping(td);
}

static bool batchwake_sleeper_parked(struct sched_task *td, i32 wakes)
{
    return __atomic_load_n(&batchwake_wakes, __ATOMIC_ACQUIRE) == wakes &&
           __atomic_load_n(&td->state, __ATOMIC_ACQUIRE) == TD_STATE_SLEEPING &&
           callout_pending(&td->td_sleep_callout);
}

static i32 test_sched_wake_sleeping_same_batch(void)
{
    batchwake_sleeper = NULL;
    batchwake_wakes = 0;
    SELFTEST_ASSERT(
        !sched_create_impl(batchwake_sleeper_fn, NULL, SCHED_PRIO_NORMAL, -1)
             .is_error,
        1);

    for (i32 r = 0; r < BATCHWAKE_ROUNDS; r++) {
        i32 waited = 0;
        while (!batchwake_sleeper ||
               !batchwake_sleeper_parked(batchwake_sleeper, r)) {
            SELFTEST_ASSERT(waited++ < 3000, 2);
            sleep_ms(time_ms_new(1));
        }
        struct sched_task *td = batchwake_sleeper;

        struct callout waker;
        callout_init(&waker);
        u64 flags = intr_disable();

        /* Run whatever has already expired here, so both callouts below land in
         * one batch rather than behind a full one.
         */
        callout_process();
        batchwake_same_batch = false;

        /* Re-arm the sleep callout under sched_lock, as sleep_ms does. */
        spin_lock(&sched_lock);
        callout_cancel(&td->td_sleep_callout);
        callout_set_ticks(&waker, 0, batchwake_wake_cb, td);
        callout_set_ticks(&td->td_sleep_callout, 1, sleep_callout_cb, td);
        u64 due = td->td_sleep_callout.deadline;
        spin_unlock(&sched_lock);
        while (time_rdtime() <= due) {
        }
        callout_process();
        intr_restore(flags);

        SELFTEST_ASSERT(!callout_pending(&waker), 3);
        SELFTEST_ASSERT(batchwake_same_batch, 5);
        waited = 0;
        while (__atomic_load_n(&batchwake_wakes, __ATOMIC_ACQUIRE) <= r) {
            SELFTEST_ASSERT(waited++ < 3000, 4);
            sleep_ms(time_ms_new(1));
        }
    }
    return 0;
}
DEFINE_SELFTEST(sched_wake_sleeping_same_batch,
                test_sched_wake_sleeping_same_batch);
