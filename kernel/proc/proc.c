/* SPDX-License-Identifier: MIT */
/*
 * Process table management.
 *
 * Process lifecycle: FREE -> EMBRYO (alloc) -> RUNNING (activated) -> ZOMBIE
 * (exit) -> FREE (reaped by parent or auto-reaped). SLEEPING and STOPPED are
 * intermediate states for I/O and signals.
 */

#include <mazu/assert.h>
#include <mazu/cap.h>
#include <mazu/critical.h>
#include <mazu/eventlog.h>
#include <mazu/ipi.h>
#include <mazu/kvalloc.h>
#include <mazu/paging.h>
#include <mazu/print.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/string.h>
#include <mazu/time.h>
#include <mazu/uaccess.h>

#include "../lockdep.h"
#include "../sched/waitqueue.h"
#include "../sync/futex.h"
#include "../timer/posix_timer.h"
static struct proc proc_table[PROC_MAX];
spinlock_t proc_table_lock = SPINLOCK_INITIALIZER;
static u16 next_pid = 1;

/* Per-process child wait queues: parent blocks here until a child enters
 * ZOMBIE. Indexed by proc_table slot, not by PID.
 */
static struct wait_queue_head child_wqs[PROC_MAX];

static sz proc_slot(struct proc *p)
{
    DEBUG_ASSERT(p >= &proc_table[0] && p < &proc_table[PROC_MAX]);
    return (sz) (p - proc_table);
}

static vaddr_t proc_thread_stack_top(const struct proc *p, u8 slot)
{
    return (vaddr_t) (p->va_stack_top -
                      (u64) slot * (USER_STACK_SIZE + PAGE_SIZE));
}

static i32 proc_detach_thread_cap_slot_locked(struct sched_task *td)
{
    if (!td || td->td_cap_slot < 0)
        return -1;

    i32 slot = td->td_cap_slot;
    td->td_cap_slot = -1;
    return slot;
}

/* Interrupts go off before lockdep_acquire and back on after lockdep_release:
 * lockdep state is per hart, and a preemptible syscall could otherwise migrate
 * between the two and leave the level marked held on the wrong hart.
 */
u64 proc_table_lock_irqsave(void)
{
    u64 flags = intr_disable();
    lockdep_acquire(LOCK_LEVEL_PROC);
    spin_lock(&proc_table_lock);
    return flags;
}

void proc_table_unlock_irqrestore(u64 flags)
{
    spin_unlock(&proc_table_lock);
    lockdep_release(LOCK_LEVEL_PROC);
    intr_restore(flags);
}

u64 proc_fd_lock_irqsave(struct proc *p)
{
    assert(p);
    u64 flags = intr_disable();
    lockdep_acquire(LOCK_LEVEL_FD);
    spin_lock(&p->fd_lock);
    return flags;
}

void proc_fd_unlock_irqrestore(struct proc *p, u64 flags)
{
    assert(p);
    spin_unlock(&p->fd_lock);
    lockdep_release(LOCK_LEVEL_FD);
    intr_restore(flags);
}

u64 proc_sig_lock_irqsave(struct proc *p)
{
    assert(p);
    u64 flags = intr_disable();
    lockdep_acquire(LOCK_LEVEL_SIG);
    spin_lock(&p->sig_lock);
    return flags;
}

void proc_sig_unlock_irqrestore(struct proc *p, u64 flags)
{
    assert(p);
    spin_unlock(&p->sig_lock);
    lockdep_release(LOCK_LEVEL_SIG);
    intr_restore(flags);
}

static u16 proc_alloc_pid_locked(void)
{
    for (u32 attempts = 0; attempts < U16_MAX; attempts++) {
        if (next_pid == 0)
            next_pid = 1; /* PID 0 is reserved/invalid. */
        u16 pid = next_pid++;
        bool in_use = false;
        for (sz i = 0; i < PROC_MAX; i++) {
            if (proc_table[i].state != PROC_STATE_FREE &&
                proc_table[i].pid == pid) {
                in_use = true;
                break;
            }
        }
        if (!in_use)
            return pid;
    }
    return 0;
}

/* Open a write section on p's VMA table: take vma_lock with interrupts off and
 * bump vma_seq, so a lock-free reader that overlaps the change retries.
 */
static u64 proc_vma_write_begin(struct proc *p)
{
    u64 flags = spin_lock_irqsave(&p->vma_lock);
    seqcount_write_begin(&p->vma_seq);
    return flags;
}

static void proc_vma_write_end(struct proc *p, u64 flags)
{
    seqcount_write_end(&p->vma_seq);
    spin_unlock_irqrestore(&p->vma_lock, flags);
}

/* Store one VMA entry field by field. Readers load the same fields without the
 * lock, so every access is atomic; vma_seq tells them when to retry.
 */
static void proc_vma_store(struct vma *v,
                           vaddr_t base,
                           sz len,
                           u16 perms,
                           bool active)
{
    __atomic_store_n(&v->base, base, __ATOMIC_RELAXED);
    __atomic_store_n(&v->len, len, __ATOMIC_RELAXED);
    __atomic_store_n(&v->perms, perms, __ATOMIC_RELAXED);
    __atomic_store_n(&v->active, active, __ATOMIC_RELAXED);
}

/* Zero a free slot for reuse. A thread still on the old process may read the
 * VMA fields without a lock, so reset those with atomic stores inside a vma_seq
 * write section, keeping the count going up so that reader retries, and memset
 * only the rest of the slot. Hold vma_lock throughout, and leave it out of the
 * memset, so a VMA writer still on the old process cannot overlap the reset.
 */
static void proc_reset_locked(struct proc *p)
{
    const sz lo = offsetof(struct proc, vma_lock);
    const sz hi =
        offsetof(struct proc, vma_cache_write) + sizeof(p->vma_cache_write);

    u64 flags = proc_vma_write_begin(p);
    memset(p, 0, lo);
    memset((byte *) p + hi, 0, sizeof(*p) - hi);
    __atomic_store_n(&p->n_vmas, 0, __ATOMIC_RELAXED);
    for (sz i = 0; i < PROC_VMA_MAX; i++)
        proc_vma_store(&p->vmas[i], 0, 0, 0, false);
    __atomic_store_n(&p->vma_cache_read, PROC_VMA_MAX, __ATOMIC_RELAXED);
    __atomic_store_n(&p->vma_cache_write, PROC_VMA_MAX, __ATOMIC_RELAXED);
    proc_vma_write_end(p, flags);
}

static void proc_free_locked(struct proc *p)
{
    MAGIC_CHECK(p, PROC_MAGIC);
    DEBUG_ASSERT(p->state == PROC_STATE_ZOMBIE ||
                 p->state == PROC_STATE_EMBRYO);

    proc_free_user_pages(p);

    cap_space_teardown(p);

    u64 vflags = proc_vma_write_begin(p);
    __atomic_store_n(&p->n_vmas, 0, __ATOMIC_RELAXED);
    proc_vma_write_end(p, vflags);
    p->generation++;
    p->magic = 0xDEADDEADU; /* poison for use-after-free detection */
    p->state = PROC_STATE_FREE;
}

void proc_init(void)
{
    memset(proc_table, 0, sizeof(proc_table));
    proc_table_lock = (spinlock_t) SPINLOCK_INITIALIZER;
    next_pid = 1;
    cap_init();
    for (sz i = 0; i < PROC_MAX; i++) {
        init_waitqueue_head(&child_wqs[i]);
        init_waitqueue_head(&proc_table[i].thread_event_wq);
    }
}

void proc_set_state(struct proc *p, enum proc_state new_state)
{
    assert(p);
    MAGIC_CHECK(p, PROC_MAGIC);
#if __DEBUG__
    /* Valid state transitions encoded as a bitmask per source state. */
    static const u8 valid_transitions[] = {
        [PROC_STATE_FREE] = BIT(PROC_STATE_EMBRYO),
        [PROC_STATE_EMBRYO] = BIT(PROC_STATE_RUNNING) | BIT(PROC_STATE_FREE),
        [PROC_STATE_RUNNING] = BIT(PROC_STATE_SLEEPING) |
                               BIT(PROC_STATE_STOPPED) | BIT(PROC_STATE_ZOMBIE),
        [PROC_STATE_SLEEPING] =
            BIT(PROC_STATE_RUNNING) | BIT(PROC_STATE_ZOMBIE),
        [PROC_STATE_STOPPED] = BIT(PROC_STATE_RUNNING) | BIT(PROC_STATE_ZOMBIE),
        [PROC_STATE_ZOMBIE] = BIT(PROC_STATE_FREE),
    };
    DEBUG_ASSERT(valid_transitions[p->state] & BIT(new_state));
#endif
    p->state = new_state;
}

struct proc *proc_alloc(void)
{
    u64 flags = proc_table_lock_irqsave();
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state == PROC_STATE_FREE) {
            struct proc *p = &proc_table[i];
            u32 gen = p->generation;

            u16 pid = proc_alloc_pid_locked();
            if (pid == 0) {
                proc_table_unlock_irqrestore(flags);
                return NULL;
            }

            proc_reset_locked(p);
            p->generation = gen;
            p->magic = PROC_MAGIC;
            p->pid = pid;
            p->state = PROC_STATE_EMBRYO;
            p->leader_idx = PROC_THREAD_MAX;
            p->watchdog_heartbeat_ms = time_current_ms().ms;
            p->fd_lock = (spinlock_t) SPINLOCK_INITIALIZER;
            p->sig_lock = (spinlock_t) SPINLOCK_INITIALIZER;
            init_waitqueue_head(&p->thread_event_wq);
            p->cwd[0] = '/';
            p->cwd_len = 1;

            /* Assign per-process VA window based on table slot index. Each slot
             * gets PROC_SLOT_SIZE bytes of virtual address space so concurrent
             * processes never overlap.
             */
            p->va_code_base = (vaddr_t) (USER_CODE_BASE + i * PROC_SLOT_SIZE);
            p->va_stack_top =
                (vaddr_t) (USER_CODE_BASE + (i + 1) * PROC_SLOT_SIZE);

            /* Re-initialize the child wait queue for this slot. Ensures a clean
             * list head regardless of prior state.
             */
            init_waitqueue_head(&child_wqs[i]);
            cap_space_init(p);
            proc_table_unlock_irqrestore(flags);
            return p;
        }
    }
    proc_table_unlock_irqrestore(flags);
    return NULL;
}

bool proc_attach_task(struct proc *p, struct sched_task *td)
{
    assert(p);
    assert(td);
    if (p->n_tasks >= PROC_THREAD_MAX)
        return false;
    for (u8 i = 0; i < PROC_THREAD_MAX; i++) {
        if (proc_attach_task_slot(p, td, i))
            return true;
    }

    /* n_tasks said there is space but no attachable slot found: invariant
     * broken.
     */
    DEBUG_ASSERT(false);
    return false;
}

bool proc_attach_task_slot(struct proc *p, struct sched_task *td, u8 slot)
{
    assert(p);
    assert(td);
    if (slot >= PROC_THREAD_MAX)
        return false;
    if (p->n_tasks >= PROC_THREAD_MAX)
        return false;
    if (p->tasks[slot])
        return false;
    if (!(p->reserved_task_slots & BIT(slot)) && p->n_tasks != 0)
        return false;

    p->reserved_task_slots &= (u8) ~BIT(slot);
    p->tasks[slot] = td;
    if (p->n_tasks == 0)
        p->leader_idx = slot;
    p->n_tasks++;
    return true;
}

bool proc_reserve_thread_slot(struct proc *p, u8 *out_slot)
{
    assert(p);
    if (!out_slot)
        return false;
    if (p->state != PROC_STATE_RUNNING)
        return false;
    if (p->n_tasks == 0)
        return false;

    u8 used = p->reserved_task_slots;
    for (u8 i = 0; i < PROC_THREAD_MAX; i++) {
        if (p->tasks[i])
            used |= BIT(i);
    }
    if (used == (u8) ((1U << PROC_THREAD_MAX) - 1U))
        return false;

    for (u8 i = 0; i < PROC_THREAD_MAX; i++) {
        if (!(used & BIT(i))) {
            p->reserved_task_slots |= BIT(i);
            *out_slot = i;
            return true;
        }
    }
    DEBUG_ASSERT(false);
    return false;
}

void proc_release_thread_slot(struct proc *p, u8 slot)
{
    assert(p);
    if (slot >= PROC_THREAD_MAX)
        return;
    p->reserved_task_slots &= (u8) ~BIT(slot);
}

void proc_detach_task(struct proc *p, struct sched_task *td)
{
    assert(p);
    if (!td)
        return;
    for (u8 i = 0; i < PROC_THREAD_MAX; i++) {
        if (p->tasks[i] == td) {
            p->tasks[i] = NULL;
            if (p->n_tasks > 0)
                p->n_tasks--;
            if (p->n_tasks == 0) {
                p->leader_idx = PROC_THREAD_MAX;
            } else if (p->leader_idx == i) {
                for (u8 j = 0; j < PROC_THREAD_MAX; j++) {
                    if (p->tasks[j]) {
                        p->leader_idx = j;
                        break;
                    }
                }
            }
            /* Release: lock-free readers (uaccess, the trap path) load it. */
            __atomic_store_n(&td->proc, NULL, __ATOMIC_RELEASE);
            return;
        }
    }
}

void proc_release_thread_stack(struct proc *p, u8 slot)
{
    assert(p);
    if (slot >= PROC_THREAD_MAX)
        return;

    vaddr_t stack_top = proc_thread_stack_top(p, slot);
    vaddr_t stack_bottom = stack_top - (vaddr_t) USER_STACK_SIZE;

    for (vaddr_t va = stack_bottom; va < stack_top; va += PAGE_SIZE)
        proc_unmap_user_page(p, va);
    proc_remove_vma(p, stack_bottom, USER_STACK_SIZE);
}

static void proc_drop_thread_token(struct proc *p, i64 token)
{
    assert(p);
    if (token < 0)
        return;

    (void) cap_drop_token(p, (u64) token);
}

i64 proc_reap_exited_thread_locked(struct proc *p, struct sched_task *td)
{
    assert(p);
    if (!td)
        return -1;

    i64 token = -1;
    u8 slot = proc_task_slot(p, td);
    if (slot < PROC_THREAD_MAX) {
        i32 cap_slot = proc_detach_thread_cap_slot_locked(td);
        if (cap_slot >= 0) {
            struct cap_slot_view cap_slot_view = cap_slot_read(p, cap_slot);
            if (cap_slot_view.valid && cap_slot_view.type == CAP_TYPE_THREAD)
                token = (i64) cap_make_handle(&cap_slot_view);
        }
        p->exited_cpu_time_us += td->cpu_time_us;
        proc_release_thread_stack(p, slot);
        proc_detach_task(p, td);
    }
    return token;
}

void proc_reap_exited_thread(struct proc *p, struct sched_task *td)
{
    assert(p);
    if (!td)
        return;

    u64 pflags = proc_table_lock_irqsave();
    i64 token = proc_reap_exited_thread_locked(p, td);
    proc_table_unlock_irqrestore(pflags);
    proc_drop_thread_token(p, token);
}

void proc_close_fd_locked(struct proc *p, i32 fd)
{
    assert(p);
    assert(fd >= 0 && fd < PROC_FD_MAX);
    (void) cap_close_fd(p, fd);
}

void proc_close_fd(struct proc *p, i32 fd)
{
    (void) cap_close_fd(p, fd);
}

/* The table slot of p's live parent, matched by pid and generation, or PROC_MAX
 * if it has none. Caller holds proc_table_lock.
 */
static sz proc_parent_slot_locked(const struct proc *p)
{
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state != PROC_STATE_FREE &&
            proc_child_matches_parent(p, &proc_table[i]))
            return i;
    }
    return PROC_MAX;
}

void proc_free(struct proc *p)
{
    assert(p);
    u64 flags = proc_table_lock_irqsave();
    sz parent_slot = proc_parent_slot_locked(p);
    proc_free_locked(p);
    proc_table_unlock_irqrestore(flags);

    /* A child freed without being reaped, such as one a failed spawn drops, may
     * have been the parent's last: wake every waiter to look again, or they
     * sleep on a parent with no children.
     */
    if (parent_slot < PROC_MAX)
        wake_up(&child_wqs[parent_slot], I32_MAX);
}

struct proc *proc_find_locked(u16 pid)
{
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state != PROC_STATE_FREE && proc_table[i].pid == pid)
            return &proc_table[i];
    }
    return NULL;
}

/* Whether src is dst or one of its ancestors. A parent chain is at most
 * PROC_MAX long; the bound also stops a cycle that stale parent links could
 * form. Caller holds proc_table_lock.
 */
static bool proc_is_ancestor_locked(const struct proc *src,
                                    const struct proc *dst)
{
    const struct proc *cur = dst;
    for (sz depth = 0; cur && depth <= PROC_MAX; depth++) {
        if (cur == src)
            return true;
        sz slot = proc_parent_slot_locked(cur);
        cur = slot < PROC_MAX ? &proc_table[slot] : NULL;
    }
    return false;
}

struct proc *proc_find_controllable_locked(const struct proc *src,
                                           u16 pid,
                                           u32 *generation,
                                           i64 *err)
{
    struct proc *target = proc_find_locked(pid);
    if (!target) {
        *err = -(i64) ESRCH;
        return NULL;
    }

    /* A child sys_spawn is still building is not there yet. The child itself
     * may already run before sys_spawn clears the flag, and may act on itself.
     */
    if (target != src &&
        (target->state == PROC_STATE_EMBRYO || target->spawning)) {
        *err = -(i64) ESRCH;
        return NULL;
    }
    /* A NULL src is the kernel, which may control any process. */
    if (src && !proc_is_ancestor_locked(src, target)) {
        *err = -(i64) EPERM;
        return NULL;
    }

    if (generation)
        *generation = target->generation;
    return target;
}

void proc_spawn_begin(struct proc *p)
{
    assert(p);
    u64 flags = proc_table_lock_irqsave();
    DEBUG_ASSERT(p->state == PROC_STATE_EMBRYO);
    p->spawning = true;
    proc_table_unlock_irqrestore(flags);
}

void proc_spawn_end(struct proc *p, u32 generation)
{
    assert(p);
    u64 flags = proc_table_lock_irqsave();
    if (p->generation == generation)
        p->spawning = false;
    proc_table_unlock_irqrestore(flags);
}

struct proc *proc_find(u16 pid)
{
    u64 flags = proc_table_lock_irqsave();
    struct proc *p = proc_find_locked(pid);
    proc_table_unlock_irqrestore(flags);
    return p;
}

sz proc_collect_descendants_locked(struct proc *root,
                                   u32 root_generation,
                                   struct proc **out,
                                   u32 *out_generations,
                                   sz max)
{
    if (!root || !out || !out_generations || max == 0)
        return 0;

    if (root->state == PROC_STATE_FREE || root->generation != root_generation)
        return 0;

    sz count = 0;
    out[count] = root;
    out_generations[count] = root->generation;
    count++;

    bool added = true;
    while (added && count < max) {
        added = false;
        for (sz i = 0; i < PROC_MAX && count < max; i++) {
            struct proc *candidate = &proc_table[i];
            if (candidate->state == PROC_STATE_FREE)
                continue;

            bool is_descendant = false;
            for (sz j = 0; j < count; j++) {
                if (proc_child_matches_parent(candidate, out[j])) {
                    is_descendant = true;
                    break;
                }
            }
            if (!is_descendant)
                continue;

            bool already_listed = false;
            for (sz j = 0; j < count; j++) {
                if (out[j] == candidate) {
                    already_listed = true;
                    break;
                }
            }
            if (already_listed)
                continue;

            out[count] = candidate;
            out_generations[count] = candidate->generation;
            count++;
            added = true;
        }
    }
    return count;
}

void proc_for_each(proc_iter_cb_t cb, void *ctx)
{
    u64 flags = proc_table_lock_irqsave();
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state != PROC_STATE_FREE)
            cb(&proc_table[i], ctx);
    }
    proc_table_unlock_irqrestore(flags);
}

/* The first zombie that is parent's child by pid and generation, or NULL. After
 * pid reuse a pid match alone can be another parent's child.
 */
static struct proc *find_zombie_child_locked(struct proc *parent)
{
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state == PROC_STATE_ZOMBIE &&
            !proc_table[i].wait_claimed &&
            proc_child_matches_parent(&proc_table[i], parent))
            return &proc_table[i];
    }
    return NULL;
}

/* Check if parent has any non-FREE child (any state including ZOMBIE). */
static bool has_any_child_locked(struct proc *parent)
{
    for (sz i = 0; i < PROC_MAX; i++) {
        if (i == proc_slot(parent))
            continue;
        if (proc_table[i].state != PROC_STATE_FREE &&
            proc_child_matches_parent(&proc_table[i], parent))
            return true;
    }
    return false;
}

static bool proc_child_wait_ready(struct proc *parent)
{
    u64 flags = proc_table_lock_irqsave();
    bool ready =
        find_zombie_child_locked(parent) || !has_any_child_locked(parent);
    proc_table_unlock_irqrestore(flags);
    return ready;
}

i32 proc_wait_child_commit(struct proc *parent,
                           proc_wait_commit_fn commit,
                           void *ctx,
                           u16 *out_pid,
                           i32 *out_code)
{
    assert(parent);

    for (;;) {
        u64 flags = proc_table_lock_irqsave();
        struct proc *z = find_zombie_child_locked(parent);
        u16 pid = z ? z->pid : 0;
        u32 generation = z ? z->generation : 0;
        i32 code = z ? z->exit_code : 0;

        /* Claim z while its status is delivered, so another waiter on the same
         * parent neither delivers it too nor reaps it in between.
         */
        if (z)
            z->wait_claimed = true;
        bool has_any = has_any_child_locked(parent);
        proc_table_unlock_irqrestore(flags);

        if (!z && !has_any)
            return -(i32) ECHILD;
        if (!z) {
            /* Wait for a child to become a zombie or for the last one to go,
             * then look again.
             */
            wait_event(child_wqs[proc_slot(parent)],
                       proc_child_wait_ready(parent));
            continue;
        }

        /* Deliver before reaping: a delivery that fails keeps the zombie, so
         * its status is not lost.
         */
        if (commit) {
            i32 rc = commit(pid, code, ctx);
            if (rc < 0) {
                /* Release the claim, and pass the exit's single wakeup on so a
                 * sibling waiter can reap the zombie that is left.
                 */
                flags = proc_table_lock_irqsave();
                if (z->state == PROC_STATE_ZOMBIE &&
                    z->generation == generation)
                    z->wait_claimed = false;
                proc_table_unlock_irqrestore(flags);
                wake_up(&child_wqs[proc_slot(parent)], 1);
                return rc;
            }
        }

        /* Reap it if it is still this zombie; another thread may have reaped it
         * meanwhile, and then this one looks again.
         */
        flags = proc_table_lock_irqsave();
        bool reaped = z->state == PROC_STATE_ZOMBIE && z->pid == pid &&
                      z->generation == generation &&
                      proc_child_matches_parent(z, parent);
        if (reaped)
            proc_free_locked(z);
        has_any = has_any_child_locked(parent);
        proc_table_unlock_irqrestore(flags);
        if (!reaped)
            continue;

        /* A child's exit wakes one waiter. Reaping the last child changes every
         * other waiter's answer to ECHILD, so wake them all.
         */
        if (!has_any)
            wake_up(&child_wqs[proc_slot(parent)], I32_MAX);
        *out_pid = pid;
        *out_code = code;
        return 0;
    }
}

i32 proc_wait_child(struct proc *parent, u16 *out_pid, i32 *out_code)
{
    return proc_wait_child_commit(parent, NULL, NULL, out_pid, out_code);
}

struct result proc_map_user_page(struct proc *p, vaddr_t vaddr, u16 perms)
{
    assert(p);
    if (p->n_user_pages >= PROC_PAGES_MAX)
        return result_error(ENOMEM);

    struct option_byte_array ba = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
    if (ba.is_none)
        return result_error(ENOMEM);
    struct byte_array page_ba = option_byte_array_checked(ba);
    void *page = page_ba.dat;

    memset(page, 0, PAGE_SIZE);

    struct result_paddr_t pa_res = virt_to_phys((vaddr_t) page);
    if (pa_res.is_error) {
        kvalloc_free(page_ba);
        return result_error(pa_res.code);
    }
    paddr_t pa = result_paddr_t_checked(pa_res);

    struct result mr = paging_map_page(vaddr, pa, perms);
    if (mr.is_error) {
        kvalloc_free(page_ba);
        return mr;
    }

    p->user_pages[p->n_user_pages].paddr = pa;
    p->user_pages[p->n_user_pages].vaddr = vaddr;
    p->n_user_pages++;

    return result_ok();
}

bool proc_unmap_user_page(struct proc *p, vaddr_t vaddr)
{
    assert(p);
    for (sz i = 0; i < p->n_user_pages; i++) {
        if (p->user_pages[i].vaddr != vaddr)
            continue;

        /* A user page sits in an existing L0 table, so the unmap cannot need a
         * shatter. If it ever fails, leak the page rather than free it while it
         * is still mapped.
         */
        bool unmapped = !paging_unmap_page(vaddr).is_error;
        struct result_vaddr_t va = phys_to_virt(p->user_pages[i].paddr);
        if (unmapped && !va.is_error) {
            vaddr_t kva = result_vaddr_t_checked(va);
            kvalloc_free(byte_array_new((byte *) kva, PAGE_SIZE));
        }

        p->n_user_pages--;
        p->user_pages[i] = p->user_pages[p->n_user_pages];
        p->user_pages[p->n_user_pages].paddr = 0;
        p->user_pages[p->n_user_pages].vaddr = 0;
        return true;
    }
    return false;
}

void proc_free_user_pages(struct proc *p)
{
    assert(p);

    /* Unmap everything, then one shootdown for the whole teardown, then free:
     * no page returns to kvalloc while another hart can still reach it. A page
     * whose unmap failed stays mapped, so it is leaked rather than freed (see
     * proc_unmap_user_page); clearing its paddr marks it.
     */
    for (sz i = 0; i < p->n_user_pages; i++) {
        if (paging_unmap_page_nosync(p->user_pages[i].vaddr).is_error)
            p->user_pages[i].paddr = 0;
    }
    if (p->n_user_pages != 0) /* an empty or failed process mapped nothing */
        paging_flush_remote(0);
    for (sz i = 0; i < p->n_user_pages; i++) {
        if (p->user_pages[i].paddr == 0)
            continue;
        /* Convert paddr back to vaddr for kvalloc_free (identity-mapped). */
        struct result_vaddr_t va = phys_to_virt(p->user_pages[i].paddr);
        if (!va.is_error) {
            vaddr_t kva = result_vaddr_t_checked(va);
            kvalloc_free(byte_array_new((byte *) kva, PAGE_SIZE));
        }
    }
    p->n_user_pages = 0;
}

i32 proc_add_vma(struct proc *p, vaddr_t base, sz len, u16 perms)
{
    assert(p);
    if (len == 0)
        return -(i32) EINVAL;
    if ((uptr) base + (uptr) len < (uptr) base)
        return -(i32) EINVAL;
    u64 flags = proc_vma_write_begin(p);
    i32 rc = 0;
    sz n = p->n_vmas;
    if (n >= PROC_VMA_MAX) {
        rc = -(i32) ENOMEM;
    } else {
        proc_vma_store(&p->vmas[n], base, len, perms, true);
        __atomic_store_n(&p->n_vmas, n + 1, __ATOMIC_RELAXED);
    }
    proc_vma_write_end(p, flags);
    return rc;
}

bool proc_remove_vma(struct proc *p, vaddr_t base, sz len)
{
    assert(p);
    u64 flags = proc_vma_write_begin(p);
    bool removed = false;
    sz n = p->n_vmas;
    for (sz i = 0; i < n; i++) {
        struct vma *v = &p->vmas[i];
        if (!v->active || v->base != base || v->len != len)
            continue;

        /* Swap-delete: move the last entry into slot i. */
        const struct vma *last = &p->vmas[n - 1];
        proc_vma_store(v, last->base, last->len, last->perms, last->active);
        proc_vma_store(&p->vmas[n - 1], 0, 0, 0, false);
        __atomic_store_n(&p->n_vmas, n - 1, __ATOMIC_RELAXED);
        __atomic_store_n(&p->vma_cache_read, PROC_VMA_MAX, __ATOMIC_RELAXED);
        __atomic_store_n(&p->vma_cache_write, PROC_VMA_MAX, __ATOMIC_RELAXED);
        removed = true;
        break;
    }
    proc_vma_write_end(p, flags);
    return removed;
}

bool proc_vma_contains(struct proc *p, ptr addr, sz len)
{
    return proc_vma_check_access(p, addr, len, 0);
}

/* Whether VMA i of p covers [uaddr, uend) with required_perms; *covers says
 * whether it covers the range at all. Fields are read atomically, as writers
 * change them under the seqcount.
 */
static bool proc_vma_entry_allows(const struct proc *p,
                                  sz i,
                                  uptr uaddr,
                                  uptr uend,
                                  u16 required_perms,
                                  bool *covers)
{
    const struct vma *v = &p->vmas[i];
    *covers = false;
    if (!__atomic_load_n(&v->active, __ATOMIC_RELAXED))
        return false;
    uptr vbase = (uptr) __atomic_load_n(&v->base, __ATOMIC_RELAXED);
    uptr vend = vbase + (uptr) __atomic_load_n(&v->len, __ATOMIC_RELAXED);
    if (uaddr < vbase || uend > vend)
        return false;
    *covers = true;
    u16 perms = __atomic_load_n(&v->perms, __ATOMIC_RELAXED);
    return !required_perms || (perms & required_perms) == required_perms;
}

/* One pass over p's VMAs: the cached index first, then every entry.
 *
 * Returns the verdict and sets *hit to the covering index, or PROC_VMA_MAX;
 * *empty says whether the table had no entries.
 */
static bool proc_vma_scan(const struct proc *p,
                          uptr uaddr,
                          uptr uend,
                          u16 required_perms,
                          u8 cache,
                          u8 *hit,
                          bool *empty)
{
    sz n = __atomic_load_n(&p->n_vmas, __ATOMIC_RELAXED);
    if (n > PROC_VMA_MAX)
        n = PROC_VMA_MAX; /* a torn read; the seq check discards the pass */
    *empty = n == 0;
    *hit = PROC_VMA_MAX;
    bool covers;
    if (cache < n) {
        bool ok = proc_vma_entry_allows(p, cache, uaddr, uend, required_perms,
                                        &covers);
        if (covers) {
            *hit = cache;
            return ok;
        }
    }
    for (sz i = 0; i < n; i++) {
        bool ok =
            proc_vma_entry_allows(p, i, uaddr, uend, required_perms, &covers);
        if (covers) {
            *hit = (u8) i;
            return ok;
        }
    }
    return false;
}

/* Run one consistent pass for [addr, addr+len); *empty reports an empty table
 * read in that same pass.
 */
static bool proc_vma_check_snapshot(struct proc *p,
                                    ptr addr,
                                    sz len,
                                    u16 required_perms,
                                    bool *empty)
{
    uptr uaddr = (uptr) addr;
    uptr uend = uaddr + (uptr) len;
    *empty = false;
    if (uend < uaddr)
        return false; /* overflow */

    u8 *cache = (required_perms & VMA_PERM_WRITE) ? &p->vma_cache_write
                                                  : &p->vma_cache_read;
    u32 seq;
    bool ok;
    u8 hit;
    do {
        seq = seqcount_read_begin(&p->vma_seq);
        ok = proc_vma_scan(p, uaddr, uend, required_perms,
                           __atomic_load_n(cache, __ATOMIC_RELAXED), &hit,
                           empty);
    } while (seqcount_read_retry(&p->vma_seq, seq));

    /* Store only a change, so repeated hits do not keep dirtying the line other
     * harts read.
     */
    if (ok && __atomic_load_n(cache, __ATOMIC_RELAXED) != hit)
        __atomic_store_n(cache, hit, __ATOMIC_RELAXED);
    return ok;
}

bool proc_vma_check_access(struct proc *p, ptr addr, sz len, u16 required_perms)
{
    if (!p)
        return false;
    if (len == 0)
        return true; /* zero-length access is always valid */
    bool empty;
    return proc_vma_check_snapshot(p, addr, len, required_perms, &empty);
}

bool proc_vma_check_user(struct proc *p, ptr addr, sz len, u16 required_perms)
{
    if (!p || len == 0)
        return true;
    bool empty;
    bool ok = proc_vma_check_snapshot(p, addr, len, required_perms, &empty);
    return ok || empty;
}

void proc_reparent_children(struct proc *parent)
{
    assert(parent);
    bool need_wake_init = false;
    sz init_slot = PROC_MAX;

    u64 flags = proc_table_lock_irqsave();

    /* Find PID 1 (init). If init is missing or zombie, orphaned zombie children
     * will be auto-reaped below.
     */
    struct proc *init = NULL;
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state != PROC_STATE_FREE && proc_table[i].pid == 1) {
            init = &proc_table[i];
            init_slot = i;
            break;
        }
    }
    bool init_alive = init && init->state != PROC_STATE_ZOMBIE;

    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state == PROC_STATE_FREE)
            continue;
        if (!proc_child_matches_parent(&proc_table[i], parent))
            continue;
        if (&proc_table[i] == parent)
            continue;

        if (init_alive) {
            proc_table[i].parent_pid = 1;
            proc_table[i].parent_generation = init->generation;
            if (proc_table[i].state == PROC_STATE_ZOMBIE)
                need_wake_init = true;
        } else {
            /* No init: auto-reap zombie children. */
            if (proc_table[i].state == PROC_STATE_ZOMBIE)
                proc_free_locked(&proc_table[i]);
            else {
                proc_table[i].parent_pid = 0; /* true orphan */
                proc_table[i].parent_generation = 0;
            }
        }
    }
    proc_table_unlock_irqrestore(flags);

    /* Deferred wake: notify init's child wait queue if zombies were reparented.
     * Done outside proc_table_lock for lock ordering.
     */
    if (need_wake_init && init_slot < PROC_MAX)
        wake_up(&child_wqs[init_slot], I32_MAX);
}

static void proc_exit_impl(struct proc *p,
                           bool check_generation,
                           u32 generation,
                           i32 exit_code);

void proc_exit(struct proc *p, i32 exit_code)
{
    proc_exit_impl(p, false, 0, exit_code);
}

void proc_exit_generation(struct proc *p, u32 generation, i32 exit_code)
{
    proc_exit_impl(p, true, generation, exit_code);
}

static void proc_exit_impl(struct proc *p,
                           bool check_generation,
                           u32 generation,
                           i32 exit_code)
{
    if (!p)
        return;

    /* Idempotent under SMP: a concurrent SIGKILL via signal_send and a normal
     * sys_exit can both call proc_exit. The losing caller sees the proc already
     * in ZOMBIE / FREE and returns. The check runs under proc_table_lock so the
     * state read is not torn against proc_free_locked's transition.
     */
    {
        u64 flags = proc_table_lock_irqsave();
        bool already_exiting =
            p->magic != PROC_MAGIC || p->state == PROC_STATE_ZOMBIE ||
            p->state == PROC_STATE_FREE || p->state == PROC_STATE_EMBRYO ||
            p->is_exiting || (check_generation && p->generation != generation);
        if (already_exiting) {
            proc_table_unlock_irqrestore(flags);
            return;
        }

        /* Claim ownership of the teardown under the same lock so a second
         * caller (SIGKILL racing with sys_exit, or two threads calling exit
         * concurrently) cannot pass this guard and double-execute
         * futex_exit_robust_list / posix_timer_teardown_proc /
         * cap_space_teardown.
         */
        p->is_exiting = true;
        proc_table_unlock_irqrestore(flags);
    }

    p->exit_code = exit_code;

    /* Walk the robust futex list to unlock orphaned futexes before tearing down
     * the process. Must happen while the task link and user pages are still
     * valid (before detach and free).
     */
    futex_exit_robust_list(p);

    /* Disarm this process's POSIX timers before detaching the task link, so the
     * expiry callback cannot signal a dead process.
     */
    posix_timer_teardown_proc(p);

    /* Reparent children before going zombie. */
    proc_reparent_children(p);

    /* Drop every capability now rather than at reap, and close the cap space.
     * Each object's refcount then decides its lifetime: an fd passed to another
     * process, or an object a sibling's in-flight syscall still pins, stays,
     * and the rest go. Closing fds here also gives a child's pipe its EOF
     * before the parent waits for it. Only the close and revoke step needs
     * proc_table_lock, to keep each grantee from being reaped and its slot
     * reused while its fd lock is held; the drop step needs p's fd lock alone.
     * The reap's own teardown then returns at once.
     */
    u64 tflags = proc_table_lock_irqsave();
    bool closed_now = cap_space_close_locked(p);
    proc_table_unlock_irqrestore(tflags);
    if (closed_now)
        cap_space_drop_all(p);

    /* Determine parent status, detach task link, and transition to ZOMBIE under
     * a single lock hold to avoid TOCTOU and data races.
     */
    sz parent_slot = PROC_MAX;
    u64 flags = proc_table_lock_irqsave();

    /* Settle every other thread of p before detaching it, while proc_table_lock
     * keeps it attached: once detached, a thread's trap path ends it on its way
     * back to U-mode and the scheduler frees it, so p's exit must not touch it
     * after the detach. A thread that already exited but was never joined is
     * claimed here (EXITED -> REAPED, the same claim the join syscall makes)
     * and reaped after the unlock; nobody else frees it then. For the others
     * only the hart to IPI is noted, so one running user code traps soon.
     * Detachment is the order to end: the TERMINATING a store here would set
     * can be overwritten by the thread's own state writes.
     */
    struct sched_task *self = sched_current_task();
    struct sched_task *reap[PROC_THREAD_MAX];
    u32 kick_cpus[PROC_THREAD_MAX];
    u8 n_reap = 0;
    u8 n_kick = 0;
    for (u8 i = 0; i < PROC_THREAD_MAX; i++) {
        struct sched_task *t = p->tasks[i];
        if (!t)
            continue;
        if (t != self) {
            u8 prev = (u8) TD_JOIN_EXITED;
            if (__atomic_compare_exchange_n(
                    (u8 *) &t->td_join_state, &prev, (u8) TD_JOIN_REAPED, false,
                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                reap[n_reap++] = t;
            } else if (__atomic_load_n(&t->td_on_cpu, __ATOMIC_ACQUIRE)) {
                u32 cpu = __atomic_load_n(&t->td_last_cpu, __ATOMIC_RELAXED);
                if (cpu < MAX_CPUS)
                    kick_cpus[n_kick++] = cpu;
            }
        }
        proc_detach_task(p, t);
    }
    for (sz i = 0; i < PROC_MAX; i++) {
        if (proc_table[i].state != PROC_STATE_FREE &&
            proc_table[i].state != PROC_STATE_ZOMBIE &&
            proc_table[i].pid == p->parent_pid &&
            proc_table[i].generation == p->parent_generation) {
            parent_slot = i;
            break;
        }
    }

    proc_set_state(p, PROC_STATE_ZOMBIE);

    bool auto_reaped = (parent_slot == PROC_MAX);
    if (auto_reaped)
        proc_free_locked(p); /* orphan: auto-reap immediately */
    proc_table_unlock_irqrestore(flags);

    for (u8 i = 0; i < n_reap; i++)
        sched_reap_user_thread(reap[i]);
    for (u8 i = 0; i < n_kick; i++)
        ipi_send(kick_cpus[i], IPI_SCHED);

    /* p->thread_event_wq is on the proc slot, which has been freed and may
     * already have been recycled by another CPU when auto_reaped is true. Skip
     * the wake in that case: every thread of this proc was detached above, so
     * no in-process joiner can be waiting on this wq.
     */
    if (!auto_reaped)
        wake_up(&p->thread_event_wq, I32_MAX);

    /* Wake parent outside the lock to respect lock ordering. */
    if (parent_slot < PROC_MAX)
        wake_up(&child_wqs[parent_slot], 1);
}

#include __INC_TEST(proc)
