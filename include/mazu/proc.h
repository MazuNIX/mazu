/* SPDX-License-Identifier: MIT */
/*
 * User-space process management.
 *
 * Each process owns a set of user-mapped pages, a fixed capability table (see
 * struct cap_space) that backs POSIX file descriptors and other object handles,
 * and a bounded thread group. The process table is a small static array
 * (PROC_MAX entries).
 */

#ifndef MAZU_PROC_H
#define MAZU_PROC_H

#include <mazu/base.h>
#include <mazu/byte.h>
#include <mazu/cap.h>
#include <mazu/error.h>
#include <mazu/paging.h>
#include <mazu/seqcount.h>
#include <mazu/spinlock.h>
#include <mazu/uaccess.h>
#include <mazu/vfs.h>
#include <mazu/waitqueue.h>

/* PSE51 signal state.  31 signals (1-31) in a 32-bit bitmask. */
#define SIG_MAX 32
#define SIGQUEUE_MAX_PER_SIGNO 4

/* Internal ring capacity is one greater than the user-visible cap so that a
 * sigtimedwait consumer that has already dequeued a payload can always put it
 * back if copy_to_user faults after the lock was dropped, even if a concurrent
 * sigqueue producer filled the slot we vacated. Producers still cap at
 * SIGQUEUE_MAX_PER_SIGNO, so EAGAIN behavior is unchanged for user space.
 */
#define SIGQUEUE_RING_CAP (SIGQUEUE_MAX_PER_SIGNO + 1)
typedef void (*sig_handler_fn_t)(i32);
struct sigaction_entry {
    sig_handler_fn_t handler;
    u32 sa_mask;
};

struct signal_value_queue {
    u64 values[SIGQUEUE_RING_CAP];
    u8 head;
    u8 tail;
    u8 count;
};

/* Per-process signal state. The blocked mask and signal-frame chain live
 * per-thread (struct sched_task::td_sig); the disposition table stays
 * per-process per POSIX.
 *
 * Process-directed pending state has two distinct sources that must not be
 * conflated:
 *   - proc_pending_plain: kill()-style instances (no queued payload). One bit
 *     per signo records "at least one plain instance is in flight".
 *   - queued[signo].count: sigqueue()-style payload instances, FIFO.
 * The summary mask proc_pending is the OR of the two and is what the lockless
 * return-to-user fast path reads. Writers under sig_lock keep it in sync.
 * Consumers (signal_claim_proc_pending_locked, signal_deliver) take exactly one
 * source at a time so a plain pending instance cannot be silently dropped when
 * a queued instance for the same signo is consumed first.
 */
struct signal_state {
    struct sigaction_entry actions[SIG_MAX];
    u32 proc_pending;
    u32 proc_pending_plain;
    struct signal_value_queue queued[SIG_MAX];
};

#define PROC_MAX 16
#define PROC_PAGES_MAX 32
#define PROC_VMA_MAX 8

/* Maximum live tasks (threads) per process. The per-thread state migration
 * (sigmask / signal-frame chain / robust futex / errno TLS) has landed, so
 * PROC_THREAD_MAX > 1 is now safe. Bumping this number costs PROC_THREAD_MAX *
 * (USER_STACK_SIZE + PAGE_SIZE) of user VA inside the per-process slot, plus
 * PROC_THREAD_MAX pointers in struct proc::tasks[]; both are bounded.
 */
#define PROC_THREAD_MAX 4
#define PROC_FD_MAX (CAP_SPACE_SLOTS - PROC_THREAD_MAX)
#define PROC_FD_STDIN 0
#define PROC_FD_STDOUT 1
#define PROC_FD_STDERR 2
#define PROC_PATH_MAX 256

/* lseek whence values (POSIX). */
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

/* Magic number for struct proc (ASCII 'proc'). */
#define PROC_MAGIC 0x70726F63U

/* VMA permission flags (match PT_FLAG_* for convenience). */
#define VMA_PERM_READ BIT(0)
#define VMA_PERM_WRITE BIT(1)
#define VMA_PERM_EXEC BIT(3)

/* Virtual Memory Area: describes a contiguous user-space region with uniform
 * permissions. Used for user-pointer validation and W^X enforcement. Populated
 * during task creation (code + stack VMAs).
 */
struct vma {
    vaddr_t base;
    sz len;
    u16 perms; /* VMA_PERM_* flags */
    bool active;
};

enum proc_state {
    PROC_STATE_FREE = 0,
    PROC_STATE_EMBRYO,   /* allocated but not yet runnable */
    PROC_STATE_RUNNING,  /* actively executing or schedulable */
    PROC_STATE_SLEEPING, /* blocked on I/O or condition */
    PROC_STATE_STOPPED,  /* halted by signal/debugger */
    PROC_STATE_ZOMBIE,   /* exited, awaiting parent reap */
};

/* Per-process VA slot size: divide user address space equally among PROC_MAX
 * processes. Each slot contains code, data, and stack. Slot i occupies
 * [USER_CODE_BASE + i*PROC_SLOT_SIZE, USER_CODE_BASE + (i+1)*PROC_SLOT_SIZE).
 */
#define PROC_SLOT_SIZE \
    (((USER_STACK_TOP - USER_CODE_BASE) / PROC_MAX) & ~(0x1000UL - 1))

struct proc {
    u64 watchdog_heartbeat_ms;

    /* Bounded per-process task list. Slots are stable because each slot owns a
     * fixed user-stack VA band. All readers and writers must hold
     * proc_table_lock; there is no lock-free walk path today.
     */
    struct sched_task *tasks[PROC_THREAD_MAX];
    u8 n_tasks;
    u8 leader_idx;          /* slot of the elected thread-group leader. */
    u8 reserved_task_slots; /* bitmask of in-flight slot reservations. */
    u64 exited_cpu_time_us; /* CPU time retained from reaped worker threads. */
    struct wait_queue_head thread_event_wq; /* stable wake source for joins */

    /* Per-process VA window (set during proc_alloc based on PID slot). */
    vaddr_t va_code_base; /* start of code region */
    vaddr_t va_stack_top; /* top of stack (grows down) */

    sz cwd_len;
    sz n_user_pages;

    /* vmas[0..n_vmas) change only under vma_lock, inside a vma_seq write
     * section. proc_vma_check_access reads them without the lock and retries
     * when vma_seq moved under it; both sides access the fields atomically.
     * vma_lock is a leaf: it may be taken under proc_table_lock, and nothing is
     * taken while it is held, so it has no lockdep level. Every field read
     * without the lock lies in vma_seq..vma_cache_write, which proc_alloc
     * resets with atomic stores rather than its memset.
     */
    spinlock_t vma_lock;
    seqcount_t vma_seq;
    sz n_vmas;
    struct vma vmas[PROC_VMA_MAX];
    u8 vma_cache_read;
    u8 vma_cache_write;
    struct {
        paddr_t paddr;
        vaddr_t vaddr;
    } user_pages[PROC_PAGES_MAX];
    struct cap_space cap_space;
    u32 magic;
    u32 generation;
    enum proc_state state;

    /* Single-shot guard for proc_exit so a race between sys_exit and a
     * SIGKILL-driven exit on the same proc cannot double-execute the teardown
     * (futex_exit_robust_list, posix_timer_teardown_proc, cap_space_teardown).
     * Set under proc_table_lock; cleared implicitly by proc_alloc's memset on
     * slot reuse.
     */
    bool is_exiting;

    /* Set by sys_spawn until the child's first task is created and enqueued.
     * The child is RUNNING by then, but still under construction, so it does
     * not take signals yet. Cleared under proc_table_lock.
     */
    bool spawning;

    /* Set while a waiter delivers this zombie's status, so other waiters on the
     * parent skip it. Cleared if the delivery fails; proc_alloc clears it on
     * slot reuse. Under proc_table_lock.
     */
    bool wait_claimed;
    i32 exit_code;

    /* Per-process syscall whitelist. 0 = unrestricted. Two u64 words cover
     * syscall numbers 0..127.
     */
    u64 syscall_allow[2];
    spinlock_t fd_lock;
    spinlock_t sig_lock;
    struct signal_state sig_state;

    /* Robust futex list moved per-thread (struct sched_task::
     * td_robust_list_head / _futex_offset / _pending) so each thread unwinds
     * its own held futexes on exit, matching Linux semantics.
     */

    u16 pid;
    u16 parent_pid;
    u32 parent_generation;
    char name[32];
    char cwd[PROC_PATH_MAX];
};

struct_result(proc, struct proc *);

extern spinlock_t proc_table_lock;

/* Return a human-readable name for a process state. */
static inline struct str proc_state_name(enum proc_state s)
{
    switch (s) {
    case PROC_STATE_FREE:
        return STR("free");
    case PROC_STATE_EMBRYO:
        return STR("embryo");
    case PROC_STATE_RUNNING:
        return STR("running");
    case PROC_STATE_SLEEPING:
        return STR("sleeping");
    case PROC_STATE_STOPPED:
        return STR("stopped");
    case PROC_STATE_ZOMBIE:
        return STR("zombie");
    default:
        return STR("???");
    }
}

/* Return the thread-group leader, or NULL if the proc has no live threads
 * (post-detach during proc_exit). Cheap inline accessor. Callers that need the
 * leader to remain valid across a sleep must hold proc_table_lock for the
 * duration of the dereference, same as the previous direct read of p->task.
 */
static inline struct sched_task *proc_thread_group_leader(struct proc *p)
{
    if (!p || p->n_tasks == 0)
        return NULL;
    if (p->leader_idx >= PROC_THREAD_MAX)
        return NULL;
    return p->tasks[p->leader_idx];
}

/* Return the index of the given live task inside p->tasks[], or PROC_THREAD_MAX
 * if the task is not attached.
 */
static inline u8 proc_task_slot(struct proc *p, const struct sched_task *td)
{
    if (!p || !td)
        return PROC_THREAD_MAX;
    for (u8 i = 0; i < PROC_THREAD_MAX; i++) {
        if (p->tasks[i] == td)
            return i;
    }
    return PROC_THREAD_MAX;
}

/* Attach a task to the process.
 *
 * Returns false if the task list is full (today: if a task is already
 * attached). Caller must hold proc_table_lock.
 */
bool proc_attach_task(struct proc *p, struct sched_task *td);
bool proc_attach_task_slot(struct proc *p, struct sched_task *td, u8 slot);
bool proc_reserve_thread_slot(struct proc *p, u8 *out_slot);
void proc_release_thread_slot(struct proc *p, u8 slot);
void proc_release_thread_stack(struct proc *p, u8 slot);
i64 proc_reap_exited_thread_locked(struct proc *p, struct sched_task *td);
void proc_reap_exited_thread(struct proc *p, struct sched_task *td);

/* Detach the given task from the process. The task's ->proc field is cleared.
 * Caller must hold proc_table_lock.
 */
void proc_detach_task(struct proc *p, struct sched_task *td);

/* Initialize the process table.  Called once during boot. */
void proc_init(void);
u64 proc_table_lock_irqsave(void);
void proc_table_unlock_irqrestore(u64 flags);

u64 proc_fd_lock_irqsave(struct proc *p);
void proc_fd_unlock_irqrestore(struct proc *p, u64 flags);
u64 proc_sig_lock_irqsave(struct proc *p);
void proc_sig_unlock_irqrestore(struct proc *p, u64 flags);

/* Allocate a new process entry.  Returns NULL if the table is full. */
struct proc *proc_alloc(void);

/* Close a single file descriptor in a process. */
void proc_close_fd(struct proc *p, i32 fd);

/* Free a process entry back to the table. */
void proc_free(struct proc *p);

/* Look up a process by PID. */
struct proc *proc_find(u16 pid);

/* Look up a process by PID.  Caller must hold proc_table_lock. */
struct proc *proc_find_locked(u16 pid);

/* Look pid up for src to control: signal it, change its scheduling, or hand it
 * a capability. src may control itself and its descendants, followed through
 * parent pid and generation; a NULL src is the kernel and may control any
 * process. A child sys_spawn is still building counts as missing until it is
 * done, except to itself.
 *
 * Returns the process, with its generation in *generation if that is not NULL,
 * or NULL with *err set to ESRCH or EPERM. Caller holds proc_table_lock.
 */
struct proc *proc_find_controllable_locked(const struct proc *src,
                                           u16 pid,
                                           u32 *generation,
                                           i64 *err);

/* Snapshot the live descendant tree rooted at root/root_generation. Includes
 * root itself when still live. Caller holds proc_table_lock.
 *
 * Returns the number of entries written to out/out_generations (up to max).
 */
sz proc_collect_descendants_locked(struct proc *root,
                                   u32 root_generation,
                                   struct proc **out,
                                   u32 *out_generations,
                                   sz max);

/* Whether p exists as a process: past EMBRYO and not yet a ZOMBIE. Caller holds
 * proc_table_lock.
 */
static inline bool proc_is_built(const struct proc *p)
{
    return p->state != PROC_STATE_FREE && p->state != PROC_STATE_ZOMBIE &&
           p->state != PROC_STATE_EMBRYO;
}

/* Whether p is built, sys_spawn is done with it, and its exit has not begun, so
 * acting on it has an effect. Caller holds proc_table_lock.
 */
static inline bool proc_is_live(const struct proc *p)
{
    return proc_is_built(p) && !p->spawning && !p->is_exiting;
}

/* Mark p, fresh from proc_alloc and still EMBRYO, as under construction. The
 * flag is set under proc_table_lock, so a signaler that later sees p RUNNING
 * also sees it spawning.
 */
void proc_spawn_begin(struct proc *p);

/* p's first task is enqueued: let other processes signal it, hand it a
 * capability, or change its scheduling. The child may already have run, exited,
 * and been reaped, and its slot reused, so this clears the flag only while p is
 * still the incarnation with this generation.
 */
void proc_spawn_end(struct proc *p, u32 generation);

/* Whether child is parent's child: its recorded parent pid and generation both
 * match, so a reused pid alone does not count.
 */
static inline bool proc_child_matches_parent(const struct proc *child,
                                             const struct proc *parent)
{
    return child && parent && child != parent &&
           child->parent_pid == parent->pid &&
           child->parent_generation == parent->generation;
}

/* Iterate all active processes, calling cb for each. */
typedef void (*proc_iter_cb_t)(struct proc *p, void *ctx);
void proc_for_each(proc_iter_cb_t cb, void *ctx);

/* The attached, non-terminating thread with this TID, or NULL. The caller holds
 * proc_table_lock, which keeps the result attached until it is dropped.
 */
struct sched_task *proc_find_thread_locked(u32 tid);

/* Allocate a physical page, map it at vaddr with the given perms (PT_FLAG_*),
 * and record it in proc->user_pages for cleanup.
 */
__must_check struct result proc_map_user_page(struct proc *p,
                                              vaddr_t vaddr,
                                              u16 perms);
bool proc_unmap_user_page(struct proc *p, vaddr_t vaddr);

/* Unmap and free all user pages belonging to the process. */
void proc_free_user_pages(struct proc *p);

/* Register a VMA in the process.  Returns 0 on success, -ENOMEM if full. */
__must_check i32 proc_add_vma(struct proc *p, vaddr_t base, sz len, u16 perms);
bool proc_remove_vma(struct proc *p, vaddr_t base, sz len);

/* Check that [addr, addr+len) falls entirely within a registered VMA AND that
 * the VMA's perms satisfy required_perms. Pass 0 for required_perms to check
 * containment only.
 */
bool proc_vma_check_access(struct proc *p,
                           ptr addr,
                           sz len,
                           u16 required_perms);

/* proc_vma_check_access for a user access check: a process with no VMAs yet
 * (kernel-loaded and mock processes) passes, and that emptiness is read in the
 * same snapshot as the VMAs themselves.
 */
bool proc_vma_check_user(struct proc *p, ptr addr, sz len, u16 required_perms);

/* Transition a process to a new state with validity checking. DEBUG_ASSERT
 * fires on invalid transitions (e.g., FREE -> ZOMBIE).
 */
void proc_set_state(struct proc *p, enum proc_state new_state);

/* Delivers a picked zombie's pid and exit code before it is reaped, outside
 * proc_table_lock, so it may copy to user space. A negative errno keeps the
 * zombie for a later wait and is returned from proc_wait_child_commit.
 */
typedef i32 (*proc_wait_commit_fn)(u16 pid, i32 code, void *ctx);

/* Block the calling task until a child of 'parent' enters ZOMBIE state. On
 * success, *out_pid receives the child's PID and *out_code receives the child's
 * exit code. The zombie is reaped (transitioned to FREE) only after commit, if
 * not NULL, accepts it.
 * Returns 0 on success, -ECHILD if the process has no children, or commit's
 * error.
 */
i32 proc_wait_child_commit(struct proc *parent,
                           proc_wait_commit_fn commit,
                           void *ctx,
                           u16 *out_pid,
                           i32 *out_code);

/* proc_wait_child_commit with nothing to deliver. */
i32 proc_wait_child(struct proc *parent, u16 *out_pid, i32 *out_code);

/* Load a flat binary into process memory at USER_CODE_BASE. */
__must_check struct result proc_load_flat(struct proc *p,
                                          struct byte_view binary);

/* Load an ELF binary, mapping PT_LOAD segments at their vaddr. */
__must_check struct result proc_load_elf(struct proc *p,
                                         struct byte_view binary);

/* Reparent all live children of 'parent' to PID 1 (init). If PID 1 is missing,
 * zombie children are auto-reaped. Must be called before the parent transitions
 * to ZOMBIE. Acquires proc_table_lock internally.
 */
void proc_reparent_children(struct proc *parent);

/* Full process exit: reparent children, transition to ZOMBIE, notify parent or
 * auto-reap if orphaned. Idempotent: a second concurrent caller is a no-op.
 */
void proc_exit(struct proc *p, i32 exit_code);

/* proc_exit, but only if p is still the incarnation with this generation: a
 * caller that looked p up earlier must not end a process that reused the slot.
 */
void proc_exit_generation(struct proc *p, u32 generation, i32 exit_code);

#endif /* MAZU_PROC_H */
