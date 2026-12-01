/* SPDX-License-Identifier: MIT */
#include <mazu/ipi.h>
#include <mazu/pcpu.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>
#include <mazu/time.h>

#include "tests-common.h"
#include "tests-proc-helpers.h"

/* Test-only helpers, kept out of the kernel proper. */

static bool proc_vma_contains(struct proc *p, ptr addr, sz len)
{
    return proc_vma_check_access(p, addr, len, 0);
}

static i32 selftest_proc_alloc_free(void)
{
    struct proc *p = proc_alloc();
    assert(p);
    assert(p->magic == PROC_MAGIC);
    assert(p->state == PROC_STATE_EMBRYO);
    assert(p->pid > 0);
    u16 pid = p->pid;
    u32 gen_before = p->generation;
    assert(proc_find(pid) == p);
    proc_free(p);
    assert(p->state == PROC_STATE_FREE);
    assert(p->magic == 0xDEADDEADU);         /* poisoned after free */
    assert(p->generation == gen_before + 1); /* generation incremented */
    assert(proc_find(pid) == NULL);
    return 0;
}
DEFINE_SELFTEST(proc_alloc_free, selftest_proc_alloc_free);

static i32 selftest_proc_cap_fd_slots(void)
{
    struct proc *p = proc_alloc();
    assert(p);
    assert(cap_fd_is_valid(p, PROC_FD_STDIN));
    assert(cap_fd_is_valid(p, PROC_FD_STDOUT));
    assert(cap_fd_is_valid(p, PROC_FD_STDERR));
    for (sz i = PROC_FD_STDERR + 1; i < PROC_FD_MAX; i++)
        assert(!cap_fd_is_valid(p, (i32) i));
    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(proc_cap_fd_slots, selftest_proc_cap_fd_slots);

static i32 selftest_proc_pid_wrap_collision(void)
{
    u16 old_next_pid = next_pid;
    next_pid = U16_MAX;

    struct proc *p1 = proc_alloc();
    struct proc *p2 = proc_alloc();
    assert(p1);
    assert(p2);
    assert(p1->pid == U16_MAX);
    assert(p2->pid == 1);
    assert(p1->pid != p2->pid);

    proc_free(p1);
    proc_free(p2);
    next_pid = old_next_pid;
    return 0;
}
DEFINE_SELFTEST(proc_pid_wrap_collision, selftest_proc_pid_wrap_collision);

/* After pid reuse a zombie can carry this parent's pid but another generation:
 * it belongs to another owner of that pid. Waiting must reap only the child
 * whose generation matches, even when the stale zombie sits in a lower table
 * slot. The reap loop used to match on pid alone.
 */
static i32 selftest_proc_wait_matches_generation(void)
{
    struct proc *parent = alloc_running_proc();
    SELFTEST_ASSERT(parent, 1);

    struct proc *stale = alloc_running_proc();
    SELFTEST_ASSERT(stale, 2);
    stale->parent_pid = parent->pid;
    stale->parent_generation = parent->generation + 1;
    proc_set_state(stale, PROC_STATE_ZOMBIE);

    struct proc *child = alloc_running_proc();
    SELFTEST_ASSERT(child, 3);
    SELFTEST_ASSERT(proc_slot(stale) < proc_slot(child), 4);
    proc_test_link(child, parent);
    child->exit_code = 42;
    u16 child_pid = child->pid;
    proc_set_state(child, PROC_STATE_ZOMBIE);
    SELFTEST_ASSERT(test_count_children(parent) == 1, 5);

    u16 pid = 0;
    i32 code = 0;
    SELFTEST_ASSERT(proc_wait_child(parent, &pid, &code) == 0, 6);
    SELFTEST_ASSERT(pid == child_pid && code == 42, 7);
    SELFTEST_ASSERT(stale->state == PROC_STATE_ZOMBIE, 8);
    SELFTEST_ASSERT(test_count_children(parent) == 0, 9);

    proc_free(stale);
    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_wait_matches_generation,
                selftest_proc_wait_matches_generation);

static i32 selftest_proc_vma_tracking(void)
{
    struct proc *p = proc_alloc();
    assert(p);
    assert(p->n_vmas == 0);

    /* Register a code VMA at USER_CODE_BASE, 2 pages. */
    i32 rc = proc_add_vma(p, USER_CODE_BASE, 2UL * PAGE_SIZE,
                          VMA_PERM_READ | VMA_PERM_EXEC);
    assert(rc == 0);
    assert(p->n_vmas == 1);

    /* Register a stack VMA. */
    rc = proc_add_vma(p, (ptr) (USER_STACK_TOP - 4UL * PAGE_SIZE),
                      4UL * PAGE_SIZE, VMA_PERM_READ | VMA_PERM_WRITE);
    assert(rc == 0);
    assert(p->n_vmas == 2);

    /* Address inside code VMA should be found. */
    assert(proc_vma_contains(p, USER_CODE_BASE + 0x100, 0x10));

    /* Address inside stack VMA should be found. */
    assert(proc_vma_contains(p, (ptr) (USER_STACK_TOP - PAGE_SIZE), 0x10));

    /* Address outside any VMA should NOT be found. */
    assert(!proc_vma_contains(p, USER_DATA_BASE, 0x10));

    /* Zero-length access is always valid. */
    assert(proc_vma_contains(p, 0, 0));

    /* Cross-VMA boundary should fail. */
    assert(!proc_vma_contains(p, USER_CODE_BASE + PAGE_SIZE, 2UL * PAGE_SIZE));

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(proc_vma_tracking, selftest_proc_vma_tracking);

static i32 selftest_proc_state_machine(void)
{
    struct proc *p = proc_alloc();
    assert(p);
    assert(p->state == PROC_STATE_EMBRYO);

    /* EMBRYO -> RUNNING */
    proc_set_state(p, PROC_STATE_RUNNING);
    assert(p->state == PROC_STATE_RUNNING);

    /* RUNNING -> ZOMBIE */
    proc_set_state(p, PROC_STATE_ZOMBIE);
    assert(p->state == PROC_STATE_ZOMBIE);

    /* ZOMBIE -> FREE (via proc_free) */
    proc_free(p);
    assert(p->state == PROC_STATE_FREE);

    return 0;
}
DEFINE_SELFTEST(proc_state_machine, selftest_proc_state_machine);

static i32 selftest_proc_sleeping_transition(void)
{
    struct proc *p = proc_alloc();
    assert(p);
    proc_set_state(p, PROC_STATE_RUNNING);

    proc_set_state(p, PROC_STATE_SLEEPING);
    assert(p->state == PROC_STATE_SLEEPING);

    proc_set_state(p, PROC_STATE_RUNNING);
    assert(p->state == PROC_STATE_RUNNING);

    /* Cleanup. */
    proc_set_state(p, PROC_STATE_ZOMBIE);
    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(proc_sleeping_transition, selftest_proc_sleeping_transition);

static i32 selftest_proc_reparent_orphan(void)
{
    /* Allocate "init" (PID 1) as the reparent target. */
    u16 save_next = next_pid;
    next_pid = 1;
    struct proc *init = proc_alloc();
    assert(init);
    assert(init->pid == 1);
    proc_set_state(init, PROC_STATE_RUNNING);

    /* Allocate parent and two children. */
    struct proc *parent = proc_alloc();
    assert(parent);
    proc_set_state(parent, PROC_STATE_RUNNING);

    struct proc *c1 = proc_alloc();
    assert(c1);
    proc_test_link(c1, parent);
    proc_set_state(c1, PROC_STATE_RUNNING);

    struct proc *c2 = proc_alloc();
    assert(c2);
    proc_test_link(c2, parent);
    proc_set_state(c2, PROC_STATE_RUNNING);

    assert(test_count_children(parent) == 2);

    /* Parent exits; children should be reparented to PID 1. */
    proc_reparent_children(parent);

    assert(c1->parent_pid == 1);
    assert(c2->parent_pid == 1);
    assert(test_count_children(init) == 2);
    assert(test_count_children(parent) == 0);

    /* Cleanup. */
    proc_set_state(c1, PROC_STATE_ZOMBIE);
    proc_free(c1);
    proc_set_state(c2, PROC_STATE_ZOMBIE);
    proc_free(c2);
    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    proc_set_state(init, PROC_STATE_ZOMBIE);
    proc_free(init);
    next_pid = save_next;
    return 0;
}
DEFINE_SELFTEST(proc_reparent_orphan, selftest_proc_reparent_orphan);

static i32 selftest_proc_reparent_zombie(void)
{
    u16 save_next = next_pid;
    next_pid = 1;
    struct proc *init = proc_alloc();
    assert(init && init->pid == 1);
    proc_set_state(init, PROC_STATE_RUNNING);

    struct proc *parent = proc_alloc();
    assert(parent);
    proc_set_state(parent, PROC_STATE_RUNNING);

    struct proc *child = proc_alloc();
    assert(child);
    proc_test_link(child, parent);
    proc_set_state(child, PROC_STATE_RUNNING);
    proc_set_state(child, PROC_STATE_ZOMBIE); /* child died first */
    u16 child_pid = child->pid;

    /* Parent exits; zombie child should be reparented to init. */
    proc_reparent_children(parent);
    assert(child->parent_pid == 1);
    assert(test_count_children(init) == 1);

    /* Verify child is still findable as zombie under init. */
    struct proc *found = proc_find(child_pid);
    assert(found == child);
    assert(found->state == PROC_STATE_ZOMBIE);

    /* Cleanup: free zombie child, then parent and init. */
    proc_free(child);
    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    proc_set_state(init, PROC_STATE_ZOMBIE);
    proc_free(init);
    next_pid = save_next;
    return 0;
}
DEFINE_SELFTEST(proc_reparent_zombie, selftest_proc_reparent_zombie);

/* Test multi-child wait: spawn 3 children, make zombies, wait all. */
static i32 selftest_proc_multi_child_wait(void)
{
    struct proc *parent = proc_alloc();
    assert(parent);
    proc_set_state(parent, PROC_STATE_RUNNING);

    struct proc *children[3];
    for (sz i = 0; i < 3; i++) {
        children[i] = proc_alloc();
        assert(children[i]);
        children[i]->parent_pid = parent->pid;
        children[i]->parent_generation = parent->generation;
        proc_set_state(children[i], PROC_STATE_RUNNING);
    }

    /* All children exit (become zombies). */
    for (sz i = 0; i < 3; i++) {
        children[i]->exit_code = (i32) (10 + i);
        proc_set_state(children[i], PROC_STATE_ZOMBIE);
    }

    /* Wait for all 3 children via proc_wait_child. */
    for (sz i = 0; i < 3; i++) {
        u16 pid;
        i32 code;
        i32 rc = proc_wait_child(parent, &pid, &code);
        assert(rc == 0);
        assert(pid > 0);
    }

    /* No more children -> ECHILD. */
    u16 pid;
    i32 code;
    assert(proc_wait_child(parent, &pid, &code) == -(i32) ECHILD);

    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_multi_child_wait, selftest_proc_multi_child_wait);

/* Test proc_exit: full exit sequence with reparenting. */
static i32 selftest_proc_exit_lifecycle(void)
{
    struct proc *parent = proc_alloc();
    assert(parent);
    proc_set_state(parent, PROC_STATE_RUNNING);

    struct proc *child = proc_alloc();
    assert(child);
    proc_test_link(child, parent);
    proc_set_state(child, PROC_STATE_RUNNING);

    u16 child_pid = child->pid;

    /* Child exits via proc_exit. */
    proc_exit(child, 42);

    /* Child should be zombie (parent is alive). */
    struct proc *found = proc_find(child_pid);
    assert(found == child);
    assert(found->state == PROC_STATE_ZOMBIE);
    assert(found->exit_code == 42);

    /* Parent reaps. */
    u16 pid;
    i32 code;
    i32 rc = proc_wait_child(parent, &pid, &code);
    assert(rc == 0);
    assert(pid == child_pid);
    assert(code == 42);

    /* Child slot now FREE and unreachable. */
    assert(proc_find(child_pid) == NULL);

    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_exit_lifecycle, selftest_proc_exit_lifecycle);

/* Test resource cleanup: proc slot is reusable after proc_exit + wait. */
static i32 selftest_proc_slot_reuse(void)
{
    struct proc *parent = proc_alloc();
    assert(parent);
    proc_set_state(parent, PROC_STATE_RUNNING);

    struct proc *child = proc_alloc();
    assert(child);
    proc_test_link(child, parent);
    proc_set_state(child, PROC_STATE_RUNNING);

    u32 gen = child->generation;

    proc_exit(child, 0);

    u16 pid;
    i32 code;
    proc_wait_child(parent, &pid, &code);

    /* After reap, the slot should be FREE with incremented generation. */
    assert(child->state == PROC_STATE_FREE);
    assert(child->generation == gen + 1);

    /* Can allocate again in that slot. */
    struct proc *reused = proc_alloc();
    assert(reused);

    /* The allocator may or may not give us the same slot, but the table should
     * have capacity.
     */
    proc_free(reused);

    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_slot_reuse, selftest_proc_slot_reuse);

/* Verify the bounded per-process task list: a fresh proc has zero tasks and no
 * leader, attach + detach round-trip preserves invariants, the list rejects
 * overflow, and the leader accessor matches. Today PROC_THREAD_MAX is 1; the
 * test still exercises the second-attach path to lock the bound in for
 * future-proofing.
 *
 * The dummies are heap-allocated rather than stack-allocated because struct
 * sched_task carries an embedded kernel stack and guard page; two of them on
 * the test task's stack would overflow it.
 */
static i32 selftest_proc_task_list(void)
{
    struct proc *p = proc_alloc();
    assert(p);
    assert(p->n_tasks == 0);
    assert(proc_thread_group_leader(p) == NULL);

    /* Transition to RUNNING so proc_reserve_thread_slot accepts the proc; that
     * helper rejects EMBRYO / ZOMBIE / FREE intentionally to prevent
     * reservations against half-constructed or exiting processes.
     */
    proc_set_state(p, PROC_STATE_RUNNING);

    struct option_byte_array a_mem =
        kvalloc_alloc(sizeof(struct sched_task), alignof(struct sched_task));
    struct option_byte_array b_mem =
        kvalloc_alloc(sizeof(struct sched_task), alignof(struct sched_task));
    assert(!a_mem.is_none);
    assert(!b_mem.is_none);
    struct byte_array a_ba = option_byte_array_checked(a_mem);
    struct byte_array b_ba = option_byte_array_checked(b_mem);
    struct sched_task *dummy_a = byte_array_ptr(a_ba);
    struct sched_task *dummy_b = byte_array_ptr(b_ba);
    memset(dummy_a, 0, sizeof(*dummy_a));
    memset(dummy_b, 0, sizeof(*dummy_b));

    /* First attach (n_tasks == 0) bypasses the reservation requirement;
     * proc_attach_task picks slot 0 and elects the leader.
     */
    u64 flags = proc_table_lock_irqsave();
    bool ok = proc_attach_task(p, dummy_a);
    proc_table_unlock_irqrestore(flags);
    assert(ok);
    assert(p->n_tasks == 1);
    assert(proc_thread_group_leader(p) == dummy_a);

    /* Subsequent attaches (n_tasks > 0) require a slot reservation first.
     * proc_reserve_thread_slot picks the lowest free slot under lock;
     * proc_attach_task_slot consumes that reservation.
     */
    u8 slot = PROC_THREAD_MAX;
    flags = proc_table_lock_irqsave();
    ok = proc_reserve_thread_slot(p, &slot);
    proc_table_unlock_irqrestore(flags);
    assert(ok);
    assert(slot < PROC_THREAD_MAX);

    flags = proc_table_lock_irqsave();
    ok = proc_attach_task_slot(p, dummy_b, slot);
    proc_table_unlock_irqrestore(flags);
    assert(ok);
    assert(p->n_tasks == 2);
    assert(proc_thread_group_leader(p) == dummy_a);

    /* Detach the leader; dummy_b is still attached. proc_thread_group_ leader
     * migrates to the next live slot.
     */
    dummy_a->proc = p;
    flags = proc_table_lock_irqsave();
    proc_detach_task(p, dummy_a);
    proc_table_unlock_irqrestore(flags);
    assert(p->n_tasks == 1);
    assert(dummy_a->proc == NULL);

    flags = proc_table_lock_irqsave();
    proc_detach_task(p, dummy_b);
    proc_table_unlock_irqrestore(flags);
    assert(p->n_tasks == 0);
    assert(proc_thread_group_leader(p) == NULL);

    /* Detaching a task that is not in the list is a no-op. */
    flags = proc_table_lock_irqsave();
    proc_detach_task(p, dummy_b);
    proc_table_unlock_irqrestore(flags);
    assert(p->n_tasks == 0);

    /* Re-attach after detach: the slot must be reusable. Verifies the detach
     * path leaves leader_idx in a state where the next attach picks the freed
     * slot back up.
     */
    flags = proc_table_lock_irqsave();
    ok = proc_attach_task(p, dummy_b);
    proc_table_unlock_irqrestore(flags);
    assert(ok);
    assert(p->n_tasks == 1);
    assert(proc_thread_group_leader(p) == dummy_b);

    flags = proc_table_lock_irqsave();
    proc_detach_task(p, dummy_b);
    proc_table_unlock_irqrestore(flags);
    assert(p->n_tasks == 0);
    assert(proc_thread_group_leader(p) == NULL);

    kvalloc_free(a_ba);
    kvalloc_free(b_ba);
    proc_set_state(p, PROC_STATE_ZOMBIE);
    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(proc_task_list, selftest_proc_task_list);

/* Two threads wait on a parent with one child. The child's exit wakes one of
 * them, which reaps it; the other must then return ECHILD instead of sleeping
 * forever, since nothing else would wake it.
 */
static struct proc *volatile wait_pair_parent;
static volatile i32 wait_pair_done;
static volatile i32 wait_pair_ok;
static volatile i32 wait_pair_echild;

static void wait_pair_waiter(void *ctx __unused)
{
    u16 pid;
    i32 code;
    i32 rc = proc_wait_child(wait_pair_parent, &pid, &code);
    if (rc == 0)
        __atomic_add_fetch(&wait_pair_ok, 1, __ATOMIC_RELAXED);
    else if (rc == -(i32) ECHILD)
        __atomic_add_fetch(&wait_pair_echild, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&wait_pair_done, 1, __ATOMIC_RELEASE);
}

static i32 selftest_proc_wait_last_child_wakes_all(void)
{
    struct proc *parent = alloc_running_proc();
    SELFTEST_ASSERT(parent, 1);
    struct proc *child = alloc_running_proc();
    SELFTEST_ASSERT(child, 2);
    proc_test_link(child, parent);

    wait_pair_parent = parent;
    wait_pair_done = 0;
    wait_pair_ok = 0;
    wait_pair_echild = 0;
    for (i32 i = 0; i < 2; i++)
        SELFTEST_ASSERT(!sched_create_task(wait_pair_waiter, NULL).is_error, 3);

    /* Exit the child only once both waiters are queued on the parent, so the
     * test checks the wake rather than how soon a waiter got scheduled.
     */
    struct wait_queue_head *wq = &child_wqs[proc_slot(parent)];
    sz queued = 0;
    for (i32 i = 0; i < 200 && queued < 2; i++) {
        SELFTEST_KICK_AND_YIELD(5);
        u64 f = spin_lock_irqsave(&wq->lock);
        queued = 0;
        for (struct list_head *n = wq->head.next; n != &wq->head; n = n->next)
            queued++;
        spin_unlock_irqrestore(&wq->lock, f);
    }
    i32 rc = queued != 2 ? 7 : wait_pair_done != 0 ? 4 : 0;

    /* Exit the child even on a failure above, so both waiters return. */
    proc_exit(child, 0);
    if (selftest_poll_count(&wait_pair_done, 2, 40, 50))
        return rc ? rc : 5; /* a waiter is still blocked on parent */
    if (rc == 0 && !(wait_pair_ok == 1 && wait_pair_echild == 1))
        rc = 6;

    proc_test_free(parent);
    return rc;
}
DEFINE_SELFTEST(proc_wait_last_child_wakes_all,
                selftest_proc_wait_last_child_wakes_all);

/* A wait whose delivery fails, as when a sibling unmaps the status page during
 * the wait, keeps the zombie; the next wait still reaps it with its status.
 */
static i32 wait_commit_fail(u16 pid __unused, i32 code __unused, void *ctx)
{
    (*(i32 *) ctx)++;
    return -(i32) EFAULT;
}

static i32 selftest_proc_wait_commit_failure_keeps_zombie(void)
{
    struct proc *parent = alloc_running_proc();
    SELFTEST_ASSERT(parent, 1);
    struct proc *child = alloc_running_proc();
    SELFTEST_ASSERT(child, 2);
    proc_test_link(child, parent);
    child->exit_code = 5;
    u16 child_pid = child->pid;
    proc_set_state(child, PROC_STATE_ZOMBIE);

    i32 calls = 0;
    u16 pid = 0;
    i32 code = 0;
    SELFTEST_ASSERT(proc_wait_child_commit(parent, wait_commit_fail, &calls,
                                           &pid, &code) == -(i32) EFAULT,
                    3);
    SELFTEST_ASSERT(calls == 1 && child->state == PROC_STATE_ZOMBIE, 4);
    SELFTEST_ASSERT(proc_wait_child(parent, &pid, &code) == 0, 5);
    SELFTEST_ASSERT(pid == child_pid && code == 5, 6);

    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_wait_commit_failure_keeps_zombie,
                selftest_proc_wait_commit_failure_keeps_zombie);

/* One hart keeps removing and re-adding two VMAs, a 1-page one and a 16-page
 * one at a different base, so swap-delete keeps rewriting the same slot with
 * one or the other. The other hart checks, the whole time, that a fixed VMA in
 * slot 0 always passes, and that an address inside the 16-page span above the
 * 1-page VMA's base, but in neither VMA, never does. Before the table had a
 * seqcount, a check could pair one entry's base with the other's length and
 * pass that address.
 */
#define VMA_RACE_ROUNDS 200000
static struct proc *volatile vma_race_proc;
static volatile bool vma_race_stop;
static volatile bool vma_race_exited;
static volatile bool vma_race_failed;
static volatile u32 vma_race_rounds;

static void vma_race_writer(void *ctx __unused)
{
    struct proc *p = vma_race_proc;
    const vaddr_t small = p->va_code_base + 64UL * PAGE_SIZE;
    const vaddr_t big = p->va_code_base + 256UL * PAGE_SIZE;
    while (!__atomic_load_n(&vma_race_stop, __ATOMIC_ACQUIRE)) {
        /* Each add refills the slot its remove just freed, so neither fails. */
        (void) proc_remove_vma(p, small, PAGE_SIZE);
        i32 rc = proc_add_vma(p, small, PAGE_SIZE, VMA_PERM_READ);
        (void) proc_remove_vma(p, big, 16UL * PAGE_SIZE);
        rc |= proc_add_vma(p, big, 16UL * PAGE_SIZE, VMA_PERM_READ);
        if (rc != 0) {
            __atomic_store_n(&vma_race_failed, true, __ATOMIC_RELEASE);
            break;
        }
        __atomic_add_fetch(&vma_race_rounds, 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&vma_race_exited, true, __ATOMIC_RELEASE);
}

static i32 selftest_proc_vma_check_concurrent(void)
{
    if (nr_cpus_online < 2)
        return 0; /* the race needs a second hart */

    struct proc *p = alloc_running_proc();
    SELFTEST_ASSERT(p, 1);
    const vaddr_t fixed = p->va_code_base;
    const vaddr_t small = p->va_code_base + 64UL * PAGE_SIZE;
    const vaddr_t big = p->va_code_base + 256UL * PAGE_SIZE;
    SELFTEST_ASSERT(proc_add_vma(p, fixed, PAGE_SIZE, VMA_PERM_READ) == 0, 2);
    SELFTEST_ASSERT(proc_add_vma(p, small, PAGE_SIZE, VMA_PERM_READ) == 0, 3);
    SELFTEST_ASSERT(proc_add_vma(p, big, 16UL * PAGE_SIZE, VMA_PERM_READ) == 0,
                    4);
    /* Inside [small, small + 16 pages) but in no VMA. */
    const vaddr_t hole = small + 8UL * PAGE_SIZE;
    SELFTEST_ASSERT(!proc_vma_check_access(p, hole, 8, VMA_PERM_READ), 5);

    vma_race_proc = p;
    vma_race_stop = false;
    vma_race_exited = false;
    vma_race_failed = false;
    vma_race_rounds = 0;
    SELFTEST_ASSERT(
        !sched_create_task_pinned(vma_race_writer, NULL, SCHED_PRIO_NORMAL,
                                  get_cpuid() == 0 ? 1 : 0)
             .is_error,
        6);

    /* Wait for the writer to finish a round, so the checks below overlap it. */
    volatile i32 started = 0;
    for (i32 i = 0; i < 2000 && !started; i++) {
        started = __atomic_load_n(&vma_race_rounds, __ATOMIC_ACQUIRE) > 0;
        if (!started)
            sleep_ms(time_ms_new(1));
    }
    u32 rounds_before = __atomic_load_n(&vma_race_rounds, __ATOMIC_ACQUIRE);

    i32 rc = started ? 0 : 10;
    for (u32 i = 0; i < VMA_RACE_ROUNDS && rc == 0; i++) {
        if (!proc_vma_check_access(p, fixed, 8, VMA_PERM_READ))
            rc = 7;
        else if (proc_vma_check_access(p, hole, 8, VMA_PERM_READ))
            rc = 8;
    }

    u32 rounds_during =
        __atomic_load_n(&vma_race_rounds, __ATOMIC_ACQUIRE) - rounds_before;
    __atomic_store_n(&vma_race_stop, true, __ATOMIC_RELEASE);
    SELFTEST_ASSERT(!selftest_poll_flag(&vma_race_exited, 40, 50), 9);
    if (rc == 0 && (vma_race_failed || rounds_during == 0))
        rc = 11; /* the writer must run, and succeed, during the checks */
    proc_set_state(p, PROC_STATE_ZOMBIE);
    proc_free(p);
    SELFTEST_ASSERT(rc == 0, rc);
    return 0;
}
DEFINE_SELFTEST(proc_vma_check_concurrent, selftest_proc_vma_check_concurrent);

/* proc_exit detaches every attached thread, and the trap path's check ends a
 * detached user thread on its way back to U-mode even when the thread's own
 * state writes have overwritten the TERMINATING proc_exit set, but not inside a
 * syscall or on a return to S-mode. Before, a sibling that blocked or slept
 * after proc_exit's store could resume as RUNNING and go back to user code.
 */
static i32 selftest_proc_exit_ends_detached_threads(void)
{
    struct proc *p;
    struct sched_task *t1;
    SELFTEST_ASSERT(alloc_proc_and_task(&p, &t1), 1);
    struct sched_task *t2 = alloc_mock_task();
    SELFTEST_ASSERT(t2, 2);
    t2->proc = p;
    u8 slot;
    SELFTEST_ASSERT(proc_reserve_thread_slot(p, &slot), 13);
    u64 f = proc_table_lock_irqsave();
    bool ok = proc_attach_task_slot(p, t2, slot);
    proc_table_unlock_irqrestore(f);
    SELFTEST_ASSERT(ok, 3);
    t1->state = TD_STATE_RUNNING;
    t2->state = TD_STATE_BLOCKED;
    t1->td_user = true;
    t2->td_user = true;

    proc_exit(p, 0); /* auto-reaped: no live parent */
    SELFTEST_ASSERT(!t1->proc && !t2->proc, 4);

    /* t2 woke and its own wake path overwrote TERMINATING. */
    t2->state = TD_STATE_RUNNING;
    t2->td_in_syscall = true;
    SELFTEST_ASSERT(!sched_end_if_detached(t2, true), 5);
    t2->td_in_syscall = false;
    SELFTEST_ASSERT(!sched_end_if_detached(t2, false), 6);
    SELFTEST_ASSERT(t2->state == TD_STATE_RUNNING, 7);
    SELFTEST_ASSERT(sched_end_if_detached(t2, true), 8);
    SELFTEST_ASSERT(t2->state == TD_STATE_TERMINATING, 9);

    struct sched_task *clean = alloc_mock_task();
    SELFTEST_ASSERT(clean, 10);
    clean->state = TD_STATE_RUNNING;
    SELFTEST_ASSERT(!sched_end_if_detached(clean, true), 11);
    SELFTEST_ASSERT(clean->state == TD_STATE_RUNNING, 12);

    free_mock_task(clean);
    free_mock_task(t2);
    free_mock_task(t1);
    return 0;
}
DEFINE_SELFTEST(proc_exit_ends_detached_threads,
                selftest_proc_exit_ends_detached_threads);

/* While one waiter delivers a zombie's status, the zombie is claimed: another
 * waiter looking for a zombie child of the same parent does not see it. A
 * failed delivery releases the claim. Two waiters used to be able to pick the
 * same zombie, and the one that lost the reap returned another child, or
 * ECHILD, after copying out this one's status.
 */
static struct proc *wait_claim_parent;
static i32 wait_claim_seen;

static i32 wait_claim_probe(u16 pid __unused, i32 code __unused, void *ctx)
{
    u64 f = proc_table_lock_irqsave();
    wait_claim_seen = find_zombie_child_locked(wait_claim_parent) ? 1 : 0;
    proc_table_unlock_irqrestore(f);
    return *(i32 *) ctx;
}

static i32 selftest_proc_wait_claims_zombie(void)
{
    struct proc *parent = alloc_running_proc();
    SELFTEST_ASSERT(parent, 1);
    struct proc *child = alloc_child_of(parent);
    SELFTEST_ASSERT(child, 2);
    proc_set_state(child, PROC_STATE_ZOMBIE);
    wait_claim_parent = parent;

    i32 fail = -(i32) EFAULT;
    u16 pid;
    i32 code;
    wait_claim_seen = -1;
    SELFTEST_ASSERT(proc_wait_child_commit(parent, wait_claim_probe, &fail,
                                           &pid, &code) == -(i32) EFAULT,
                    3);
    SELFTEST_ASSERT(wait_claim_seen == 0, 4); /* hidden while claimed */
    u64 f = proc_table_lock_irqsave();
    bool visible = find_zombie_child_locked(parent) == child;
    proc_table_unlock_irqrestore(f);
    SELFTEST_ASSERT(visible, 5); /* released after the failed delivery */

    i32 ok = 0;
    SELFTEST_ASSERT(
        proc_wait_child_commit(parent, wait_claim_probe, &ok, &pid, &code) == 0,
        6);
    SELFTEST_ASSERT(test_count_children(parent) == 0, 7);

    proc_test_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_wait_claims_zombie, selftest_proc_wait_claims_zombie);
