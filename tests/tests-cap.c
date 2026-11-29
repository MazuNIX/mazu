/* SPDX-License-Identifier: MIT */

#include <kernel/ipc/mqueue.h>
#include <kernel/proc/pipe.h>
#include <kernel/sync/sync_handle.h>
#include <kernel/timer/posix_timer.h>
#include <mazu/cap.h>
#include <mazu/ipi.h>
#include <mazu/kvalloc.h>
#include <mazu/pcpu.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>
#include <mazu/time.h>

#include "tests-common.h"
#include "tests-proc-helpers.h"

static i32 selftest_cap_drop_invalidates_token(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i64 token = cap_get_token(p, PROC_FD_STDOUT, CAP_TYPE_FD);
    assert(token > 0);
    assert(cap_drop_token(p, (u64) token) == 0);
    assert(!cap_fd_is_valid(p, PROC_FD_STDOUT));
    assert(cap_drop_token(p, (u64) token) == -(i64) EBADF);

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_drop_invalidates_token,
                selftest_cap_drop_invalidates_token);

static i32 selftest_cap_timer_token_drop(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i32 object_index = posix_timer_alloc(p);
    assert(object_index >= 0);
    i32 handle = cap_open_timer(p, (u16) object_index,
                                CAP_RIGHT_READ | CAP_RIGHT_WRITE, 3, true);
    assert(handle == 3);

    i64 token = cap_get_token(p, handle, CAP_TYPE_TIMER);
    assert(token > 0);
    assert(cap_drop_token(p, (u64) token) == 0);
    assert(!cap_slot_read(p, handle).valid);
    struct posix_timer *timer = posix_timer_ptr((u16) object_index);
    assert(timer);
    assert(!timer->in_use);

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_timer_token_drop, selftest_cap_timer_token_drop);

static i32 selftest_cap_transfer_revokes_child_dups(void)
{
    struct proc *parent = proc_alloc();
    struct proc *child = proc_alloc();
    assert(parent);
    assert(child);
    proc_test_link(child, parent);

    struct pipe *pipe = pipe_alloc();
    assert(pipe);
    assert(cap_open_pipe(parent, pipe, true, CAP_RIGHT_READ | CAP_RIGHT_GRANT,
                         3, true) == 3);

    i64 src_token = cap_get_token(parent, 3, CAP_TYPE_FD);
    assert(src_token > 0);
    i64 delegate =
        cap_transfer(parent, child->pid, (u64) src_token, CAP_RIGHT_READ);
    assert(delegate > 0);

    assert(cap_fd_is_valid(child, 3));
    i64 child_token = cap_get_token(child, 3, CAP_TYPE_FD);
    assert(child_token > 0);

    /* The child's copy lacks GRANT, so even its own child cannot get it, and
     * the parent is no descendant of the child at all.
     */
    struct proc *grandchild = proc_alloc();
    assert(grandchild);
    proc_test_link(grandchild, child);
    assert(cap_transfer(child, grandchild->pid, (u64) child_token,
                        CAP_RIGHT_READ) == -(i64) EACCES);
    assert(cap_transfer(child, parent->pid, (u64) child_token,
                        CAP_RIGHT_READ) == -(i64) EPERM);
    proc_free(grandchild);

    assert(cap_dup_fd(child, 3, 4, true) == 4);
    assert(cap_fd_is_valid(child, 4));

    assert(cap_revoke_delegate(parent, (u64) delegate) == 0);
    assert(!cap_fd_is_valid(child, 3));
    assert(!cap_fd_is_valid(child, 4));

    proc_free(parent);
    proc_free(child);
    return 0;
}
DEFINE_SELFTEST(cap_transfer_revokes_child_dups,
                selftest_cap_transfer_revokes_child_dups);

static i32 selftest_cap_inherit_preserves_rights(void)
{
    struct proc *parent = proc_alloc();
    struct proc *child = proc_alloc();
    struct proc *grandchild = proc_alloc();
    assert(parent);
    assert(child);
    assert(grandchild);

    assert(cap_inherit_fd(parent, child, PROC_FD_STDOUT, 5) == 5);
    assert(cap_fd_is_valid(child, 5));
    assert(cap_fd_has_rights(child, 5, CAP_RIGHT_GRANT));
    assert(cap_fd_has_rights(child, 5, CAP_RIGHT_WRITE));

    assert(cap_inherit_fd(child, grandchild, 5, 6) == 6);
    assert(cap_fd_is_valid(grandchild, 6));
    assert(cap_fd_has_rights(grandchild, 6, CAP_RIGHT_GRANT));

    proc_free(parent);
    proc_free(child);
    proc_free(grandchild);
    return 0;
}
DEFINE_SELFTEST(cap_inherit_preserves_rights,
                selftest_cap_inherit_preserves_rights);

static i32 selftest_cap_revoke_preserves_unrelated_aliases(void)
{
    struct proc *parent = proc_alloc();
    struct proc *child = proc_alloc();
    assert(parent);
    assert(child);
    proc_test_link(child, parent);

    struct pipe *pipe = pipe_alloc();
    assert(pipe);
    assert(cap_open_pipe(parent, pipe, true, CAP_RIGHT_READ | CAP_RIGHT_GRANT,
                         3, true) == 3);

    i64 src_token = cap_get_token(parent, 3, CAP_TYPE_FD);
    assert(src_token > 0);

    i64 delegate_a =
        cap_transfer(parent, child->pid, (u64) src_token, CAP_RIGHT_READ);
    assert(delegate_a > 0);
    assert(cap_fd_is_valid(child, 3));

    assert(cap_dup_fd(child, 3, 4, true) == 4);
    assert(cap_fd_is_valid(child, 4));

    i64 delegate_b =
        cap_transfer(parent, child->pid, (u64) src_token, CAP_RIGHT_READ);
    assert(delegate_b > 0);
    assert(cap_fd_is_valid(child, 5));

    assert(cap_revoke_delegate(parent, (u64) delegate_a) == 0);
    assert(!cap_fd_is_valid(child, 3));
    assert(!cap_fd_is_valid(child, 4));
    assert(cap_fd_is_valid(child, 5));

    proc_free(parent);
    proc_free(child);
    return 0;
}
DEFINE_SELFTEST(cap_revoke_preserves_unrelated_aliases,
                selftest_cap_revoke_preserves_unrelated_aliases);

static i32 selftest_cap_inherit_clones_non_grant_fd(void)
{
    struct proc *parent = proc_alloc();
    struct proc *child = proc_alloc();
    assert(parent);
    assert(child);

    struct pipe *pipe = pipe_alloc();
    assert(pipe);
    assert(cap_open_pipe(parent, pipe, true, CAP_RIGHT_READ, 3, true) == 3);
    assert(!cap_fd_has_rights(parent, 3, CAP_RIGHT_GRANT));

    assert(cap_inherit_fd(parent, child, 3, 3) == 3);
    assert(cap_fd_is_valid(child, 3));
    assert(cap_fd_has_rights(child, 3, CAP_RIGHT_READ));
    assert(!cap_fd_has_rights(child, 3, CAP_RIGHT_GRANT));

    proc_free(parent);
    proc_free(child);
    return 0;
}
DEFINE_SELFTEST(cap_inherit_clones_non_grant_fd,
                selftest_cap_inherit_clones_non_grant_fd);

static i32 selftest_cap_revoke_delegate_revokes_spawned_child(void)
{
    struct proc *donor = proc_alloc();
    struct proc *parent = proc_alloc();
    struct proc *child = proc_alloc();
    assert(donor);
    assert(parent);
    assert(child);
    proc_test_link(parent, donor);

    struct pipe *pipe = pipe_alloc();
    assert(pipe);
    assert(cap_open_pipe(donor, pipe, true, CAP_RIGHT_READ | CAP_RIGHT_GRANT, 3,
                         true) == 3);

    i64 src_token = cap_get_token(donor, 3, CAP_TYPE_FD);
    assert(src_token > 0);
    i64 delegate =
        cap_transfer(donor, parent->pid, (u64) src_token, CAP_RIGHT_READ);
    assert(delegate > 0);
    assert(cap_fd_is_valid(parent, 3));
    assert(!cap_fd_has_rights(parent, 3, CAP_RIGHT_GRANT));
    child->parent_pid = parent->pid;
    child->parent_generation = parent->generation;
    assert(cap_inherit_fd(parent, child, 3, 3) == 3);
    assert(cap_fd_is_valid(child, 3));

    assert(cap_revoke_delegate(donor, (u64) delegate) == 0);
    assert(!cap_fd_is_valid(parent, 3));
    assert(!cap_fd_is_valid(child, 3));

    proc_free(donor);
    proc_free(parent);
    proc_free(child);
    return 0;
}
DEFINE_SELFTEST(cap_revoke_delegate_revokes_spawned_child,
                selftest_cap_revoke_delegate_revokes_spawned_child);

static i32 selftest_cap_mutex_token_drop(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i32 object_index = sync_mutex_alloc(p);
    assert(object_index >= 0);
    i32 handle = cap_open_handle(p, (u16) object_index, CAP_TYPE_MUTEX,
                                 CAP_RIGHT_WRITE, 5, true);
    assert(handle == 5);

    i64 token = cap_get_token(p, handle, CAP_TYPE_MUTEX);
    assert(token > 0);
    assert(cap_drop_token(p, (u64) token) == 0);
    assert(!cap_slot_read(p, handle).valid);
    assert(!sync_mutex_get(object_index));

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_mutex_token_drop, selftest_cap_mutex_token_drop);

/* Validate the cap_lookup_object active-use pin lifecycle: (1) lookup bumps
 * refcount above 1 so an intervening drop cannot free
 *     the underlying primitive,
 * (2) cap_put_ref decrements; the next drop frees, (3) without cap_put_ref the
 * slot stays alive (refcount remains > 0).
 */
static i32 selftest_cap_lookup_object_pins_sync(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i32 object_index = sync_mutex_alloc(p);
    assert(object_index >= 0);
    i32 handle = cap_open_handle(p, (u16) object_index, CAP_TYPE_MUTEX,
                                 CAP_RIGHT_WRITE, 5, true);
    assert(handle == 5);

    /* Pin via cap_lookup_object, then concurrently drop the token. The
     * underlying mutex must stay live until cap_put_ref runs.
     */
    struct cap_ref ref =
        cap_lookup_object(p, handle, CAP_RIGHT_WRITE, CAP_TYPE_MUTEX);
    assert(ref.type == CAP_TYPE_MUTEX);

    i64 token = cap_get_token(p, handle, CAP_TYPE_MUTEX);
    assert(token > 0);
    assert(cap_drop_token(p, (u64) token) == 0);
    /* The cap slot is gone, but the pinned object survives. */
    assert(!cap_slot_read(p, handle).valid);
    assert(sync_mutex_get(object_index));

    /* Release the pin -- now the underlying primitive is destroyed. */
    cap_put_ref(&ref);
    assert(sync_mutex_get(object_index) == NULL);
    assert(ref.type == CAP_TYPE_NONE);

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_lookup_object_pins_sync,
                selftest_cap_lookup_object_pins_sync);

static i32 selftest_cap_thread_slots_are_reserved(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i32 object_index = posix_timer_alloc(p);
    assert(object_index >= 0);

    i32 reserved_slot = CAP_SPACE_SLOTS - 1;
    assert(cap_open_timer(p, (u16) object_index,
                          CAP_RIGHT_READ | CAP_RIGHT_WRITE, reserved_slot,
                          true) == -(i32) EBADF);
    assert(posix_timer_ptr((u16) object_index)->in_use);
    posix_timer_put_idx((u16) object_index);

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_thread_slots_are_reserved,
                selftest_cap_thread_slots_are_reserved);

static i32 selftest_cap_dup_reserved_slot_preserves_thread_handle(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    /* sched_task carries an embedded kernel stack and guard page; allocate it
     * on the kvalloc heap rather than the selftest task's own stack to avoid
     * overflowing into the guard.
     */
    struct option_byte_array td_mem =
        kvalloc_alloc(sizeof(struct sched_task), alignof(struct sched_task));
    assert(!td_mem.is_none);
    struct byte_array td_ba = option_byte_array_checked(td_mem);
    struct sched_task *td = byte_array_ptr(td_ba);
    memset(td, 0, sizeof(*td));

    td->proc = p;
    {
        u64 flags = proc_table_lock_irqsave();
        assert(proc_attach_task(p, td));
        proc_table_unlock_irqrestore(flags);
    }

    u8 thread_slot = proc_task_slot(p, td);
    i32 reserved_slot = CAP_SPACE_SLOTS - PROC_THREAD_MAX + (i32) thread_slot;
    i32 thread_handle =
        cap_open_handle(p, thread_slot, CAP_TYPE_THREAD,
                        CAP_RIGHT_READ | CAP_RIGHT_WRITE, reserved_slot, true);
    assert(thread_handle == reserved_slot);
    td->td_cap_slot = (i16) thread_handle;

    i64 thread_token = cap_get_token(p, thread_handle, CAP_TYPE_THREAD);
    assert(thread_token > 0);
    assert(cap_dup_fd(p, PROC_FD_STDOUT, thread_handle, true) == -(i32) EBADF);
    assert(cap_get_token(p, thread_handle, CAP_TYPE_THREAD) == thread_token);

    /* Detach the dummy task so proc_free sees an empty task list, then release
     * the heap-allocated task storage.
     */
    {
        u64 flags = proc_table_lock_irqsave();
        proc_detach_task(p, td);
        proc_table_unlock_irqrestore(flags);
    }
    kvalloc_free(td_ba);
    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_dup_reserved_slot_preserves_thread_handle,
                selftest_cap_dup_reserved_slot_preserves_thread_handle);

/* Token slot_index spans bits 40..47 (8 bits). Setting bit 47 in an otherwise
 * valid token must yield an out-of-range slot and reject the lookup; the
 * earlier mask collapsed bit 47 to a live alias.
 */
static i32 selftest_cap_token_slot_bit47_rejected(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i64 token = cap_get_token(p, PROC_FD_STDOUT, CAP_TYPE_FD);
    assert(token > 0);

    u64 aliased = (u64) token | ((u64) 1 << 47);
    assert(aliased != (u64) token);
    /* The aliased token must NOT validate; cap_drop_token returns EBADF. */
    assert(cap_drop_token(p, aliased) == -(i64) EBADF);
    /* Original cap is still live. */
    assert(cap_fd_is_valid(p, PROC_FD_STDOUT));

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_token_slot_bit47_rejected,
                selftest_cap_token_slot_bit47_rejected);

static i32 selftest_cap_mqueue_token_drop(void)
{
    struct proc *p = proc_alloc();
    assert(p);

    i32 object_index = mqueue_open(p, 4, 16);
    assert(object_index >= 0);
    i32 handle = cap_open_handle(p, (u16) object_index, CAP_TYPE_MQUEUE,
                                 CAP_RIGHT_READ | CAP_RIGHT_WRITE, 6, true);
    assert(handle == 6);

    i64 token = cap_get_token(p, handle, CAP_TYPE_MQUEUE);
    assert(token > 0);
    assert(cap_drop_token(p, (u64) token) == 0);
    assert(!cap_slot_read(p, handle).valid);
    assert(mqueue_close(object_index) == -(i32) EBADF);

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(cap_mqueue_token_drop, selftest_cap_mqueue_token_drop);

/* Exit drops a process's capabilities, so refcounts alone decide when its
 * objects go. A creates a mutex and exits, B allocates a mutex in the slot A's
 * freed, then A's parent reaps A: B's mutex must survive. Before, exit freed
 * A's slot outright and the reap dropped A's cap again, freeing B's mutex.
 */
static struct proc *p2_child_of(struct proc *parent)
{
    struct proc *c = alloc_running_proc();
    if (c)
        proc_test_link(c, parent);
    return c;
}

static i32 selftest_proc_exit_sync_slot_reuse(void)
{
    struct proc *parent = alloc_running_proc();
    SELFTEST_ASSERT(parent, 1);
    struct proc *a = p2_child_of(parent);
    SELFTEST_ASSERT(a, 2);

    i32 idx_a = sync_mutex_alloc(a);
    SELFTEST_ASSERT(idx_a >= 0, 3);
    SELFTEST_ASSERT(cap_open_handle(a, (u16) idx_a, CAP_TYPE_MUTEX,
                                    CAP_RIGHT_WRITE, -1, false) >= 0,
                    4);
    proc_exit(a, 0);
    SELFTEST_ASSERT(a->state == PROC_STATE_ZOMBIE, 5);

    struct proc *b = alloc_running_proc();
    SELFTEST_ASSERT(b, 6);
    i32 idx_b = sync_mutex_alloc(b);
    SELFTEST_ASSERT(idx_b == idx_a, 7); /* the reuse this test is about */
    SELFTEST_ASSERT(cap_open_handle(b, (u16) idx_b, CAP_TYPE_MUTEX,
                                    CAP_RIGHT_WRITE, -1, false) >= 0,
                    8);

    u16 pid;
    i32 code;
    SELFTEST_ASSERT(proc_wait_child(parent, &pid, &code) == 0, 9);
    SELFTEST_ASSERT(sync_mutex_get(idx_b) != NULL, 10);

    proc_set_state(b, PROC_STATE_ZOMBIE);
    proc_free(b); /* drops B's cap, freeing the mutex */
    SELFTEST_ASSERT(sync_mutex_get(idx_b) == NULL, 11);
    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return 0;
}
DEFINE_SELFTEST(proc_exit_sync_slot_reuse, selftest_proc_exit_sync_slot_reuse);

/* An exiting child's fds close at exit, not at reap, so a parent reading the
 * child's pipe sees EOF before it waits. Before, the zombie kept the write end
 * open and "read to EOF, then wait" deadlocked.
 */
static i32 selftest_proc_exit_closes_pipe(void)
{
    struct proc *parent = alloc_running_proc();
    SELFTEST_ASSERT(parent, 1);
    struct proc *child = p2_child_of(parent);
    SELFTEST_ASSERT(child, 2);

    struct pipe *pipe = pipe_alloc();
    SELFTEST_ASSERT(pipe, 3);
    SELFTEST_ASSERT(
        cap_open_pipe(parent, pipe, true, CAP_RIGHT_READ, -1, false) >= 0, 4);
    SELFTEST_ASSERT(
        cap_open_pipe(child, pipe, false, CAP_RIGHT_WRITE, -1, false) >= 0, 5);

    proc_exit(child, 0);
    SELFTEST_ASSERT(child->state == PROC_STATE_ZOMBIE, 6);
    SELFTEST_ASSERT(__atomic_load_n(&pipe->writers, __ATOMIC_ACQUIRE) == 0, 7);
    byte c;
    SELFTEST_ASSERT(pipe_read(pipe, &c, 1) == 0, 8); /* EOF, no block */

    u16 pid;
    i32 code;
    SELFTEST_ASSERT(proc_wait_child(parent, &pid, &code) == 0, 9);
    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent); /* closes the read end and frees the pipe */
    return 0;
}
DEFINE_SELFTEST(proc_exit_closes_pipe, selftest_proc_exit_closes_pipe);

/* Allocate and dispose fd pool entries from two harts at once. Every entry a
 * hart holds must keep in_use, refcount 1, and the payload it wrote: before
 * dispose freed an entry with one store, its memset could clear in_use first
 * and then zero an entry the other hart had claimed in that gap.
 */
#define CAP_FD_POOL_RACE_ITERS 300000
static volatile bool cap_fd_race_stop;
static volatile bool cap_fd_race_exited;
static volatile i32 cap_fd_race_bad;

/* One round: claim an entry, stamp it, check it survived, dispose it. */
static void cap_fd_race_round(u32 marker)
{
    i32 idx = cap_fd_pool_alloc(CAP_FD_KIND_CONSOLE);
    if (idx < 0)
        return; /* pool full from other users: not this test's concern */
    struct fd_pool_entry *e = fd_pool_entry((u16) idx);
    __atomic_store_n(&e->open_flags, marker, __ATOMIC_RELAXED);
    for (volatile i32 d = 0; d < 16; d++)
        ;
    if (!__atomic_load_n(&e->in_use, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&e->refcount, __ATOMIC_ACQUIRE) != 1 ||
        __atomic_load_n(&e->open_flags, __ATOMIC_RELAXED) != marker)
        __atomic_add_fetch(&cap_fd_race_bad, 1, __ATOMIC_RELAXED);
    cap_fd_pool_abort_new((u16) idx);
}

static void cap_fd_race_worker(void *ctx __unused)
{
    for (u32 i = 0; !__atomic_load_n(&cap_fd_race_stop, __ATOMIC_ACQUIRE);
         i++) {
        cap_fd_race_round(0x5a000000U | (i & 0xffffU));
    }
    __atomic_store_n(&cap_fd_race_exited, true, __ATOMIC_RELEASE);
}

static i32 selftest_cap_fd_pool_dispose_race(void)
{
    if (nr_cpus_online < 2)
        return 0; /* the race needs a second hart */

    cap_fd_race_stop = false;
    cap_fd_race_exited = false;
    cap_fd_race_bad = 0;

    /* Pin the worker away from this hart, at NORMAL: it never yields, and the
     * selftest main task runs at IDLE.
     */
    struct result r = sched_create_task_pinned(
        cap_fd_race_worker, NULL, SCHED_PRIO_NORMAL, get_cpuid() == 0 ? 1 : 0);
    SELFTEST_ASSERT(!r.is_error, 1);

    for (u32 i = 0; i < CAP_FD_POOL_RACE_ITERS; i++) {
        cap_fd_race_round(0xa5000000U | (i & 0xffffU));
    }

    __atomic_store_n(&cap_fd_race_stop, true, __ATOMIC_RELEASE);
    SELFTEST_ASSERT(!selftest_poll_flag(&cap_fd_race_exited, 40, 50), 2);
    SELFTEST_ASSERT(cap_fd_race_bad == 0, 3);
    return 0;
}
DEFINE_SELFTEST(cap_fd_pool_dispose_race, selftest_cap_fd_pool_dispose_race);

/* cap_transfer into a process that has exited, or been reaped, is ESRCH and
 * leaves the fd's pool refcount alone, and a torn-down cap space refuses every
 * other mint too. Transfer used to mint into the zombie, and a reap between the
 * pid lookup and the mint could mint into a FREE slot.
 */
static i32 selftest_cap_transfer_to_reaped_proc(void)
{
    struct proc *src = alloc_running_proc();
    SELFTEST_ASSERT(src, 1);
    struct proc *dst = p2_child_of(src);
    SELFTEST_ASSERT(dst, 2);
    u16 dst_pid = dst->pid;

    struct pipe *pipe = pipe_alloc();
    SELFTEST_ASSERT(pipe, 3);
    SELFTEST_ASSERT(
        cap_open_pipe(src, pipe, true, CAP_RIGHT_READ | CAP_RIGHT_GRANT, 3,
                      true) == 3,
        4);
    pipe_close_write(pipe); /* only the read end is installed */
    i64 token = cap_get_token(src, 3, CAP_TYPE_FD);
    SELFTEST_ASSERT(token > 0, 5);
    struct fd_pool_entry *e = fd_pool_entry(cap_slot_read(src, 3).object_index);
    SELFTEST_ASSERT(e && e->refcount == 1, 6);

    /* dst exits and stays a zombie, since src is its live parent. */
    proc_exit(dst, 0);
    SELFTEST_ASSERT(dst->state == PROC_STATE_ZOMBIE, 9);
    SELFTEST_ASSERT(
        cap_transfer(src, dst_pid, (u64) token, CAP_RIGHT_READ) == -(i64) ESRCH,
        10);
    SELFTEST_ASSERT(e->refcount == 1, 11);
    /* A sibling thread's own open after the teardown is refused as well. */
    SELFTEST_ASSERT(cap_open_console(dst, PROC_FD_STDOUT, CAP_RIGHT_WRITE, -1,
                                     false) == -(i32) ESRCH,
                    7);

    /* After the reap the pid is gone. */
    proc_free(dst);
    SELFTEST_ASSERT(
        cap_transfer(src, dst_pid, (u64) token, CAP_RIGHT_READ) == -(i64) ESRCH,
        12);
    SELFTEST_ASSERT(e->refcount == 1, 13);

    proc_set_state(src, PROC_STATE_ZOMBIE);
    proc_free(src); /* closes the read end and frees the pipe */
    return 0;
}
DEFINE_SELFTEST(cap_transfer_to_reaped_proc,
                selftest_cap_transfer_to_reaped_proc);
