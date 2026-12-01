/* SPDX-License-Identifier: MIT */
/* User-space memory access with sstatus.SUM toggling. */

#include <isr.h>
#include <mazu/asm.h>
#include <mazu/base.h>
#include <mazu/critical.h>
#include <mazu/paging.h>
#include <mazu/pcpu.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/uaccess.h>

/* Whether [addr, addr+len) does not wrap and lies in [lo, hi). */
static bool user_range_in_window(ptr addr, sz len, uptr lo, uptr hi)
{
    uptr uaddr = (uptr) addr;
    if (uaddr > (uptr) (U64_MAX - len))
        return false;
    return uaddr >= lo && uaddr + (uptr) len <= hi;
}

/* Common range check for user address validation.
 *
 * Returns false if the address wraps, lies outside the user VA range, or (when
 * VMAs are registered) falls outside a VMA with the required permissions.
 */
static bool user_addr_range_ok(ptr addr, sz len, u16 vma_perms)
{
    if (len == 0)
        return true;
    if (!user_range_in_window(addr, len, (uptr) USER_CODE_BASE,
                              (uptr) USER_STACK_TOP))
        return false;

    /* A user thread its exiting process has detached has no address space to
     * check against any more: its slot may already belong to a new process.
     * Kernel tasks, which never had a process, keep the window check.
     */
    struct sched_task *td = sched_current_task();
    if (!td)
        return true;
    struct proc *p = __atomic_load_n(&td->proc, __ATOMIC_ACQUIRE);
    if (td->td_user && !p)
        return false;
    if (!proc_vma_check_user(p, addr, len, vma_perms))
        return false;

    /* A syscall is preemptible, so p may have been detached, reaped, and its
     * slot reused since the load above: a freed or fresh table reads as empty
     * and passes. Exit detaches before it frees, so p still being attached here
     * means the table checked was p's own.
     */
    return !td->td_user || __atomic_load_n(&td->proc, __ATOMIC_ACQUIRE) == p;
}

static inline bool user_addr_single_page(ptr addr, sz len, u64 *page_out)
{
    if (len == 0)
        return true;

    u64 start = ALIGN_DOWN((u64) (uptr) addr, PAGE_SIZE);
    u64 last = (u64) (uptr) addr + (u64) len - 1;
    if (last < (u64) (uptr) addr)
        return false;
    u64 end = ALIGN_DOWN(last, PAGE_SIZE);
    if (page_out)
        *page_out = start;
    return start == end;
}

static bool user_addr_validate_cached_locked(ptr addr, sz len, bool writable)
{
    struct pcpu *pc = get_pcpu();
    u64 page;
    if (user_addr_single_page(addr, len, &page)) {
        u64 gen = paging_user_validation_gen();
        u64 *cached_page =
            writable ? &pc->uaccess_write_page : &pc->uaccess_read_page;
        u64 *cached_gen =
            writable ? &pc->uaccess_write_gen : &pc->uaccess_read_gen;
        if (*cached_gen == gen && *cached_page == page)
            return true;

        bool ok = writable ? paging_user_range_writable((vaddr_t) addr, len)
                           : paging_user_range_accessible((vaddr_t) addr, len);
        if (ok) {
            *cached_page = page;
            *cached_gen = gen;
        }
        return ok;
    }

    return writable ? paging_user_range_writable((vaddr_t) addr, len)
                    : paging_user_range_accessible((vaddr_t) addr, len);
}

/* Syscalls run with interrupts enabled and can migrate, so the per-hart page
 * cache is only read and written with interrupts off.
 */
static bool user_addr_validate_cached(ptr addr, sz len, bool writable)
{
    u16 perms = writable ? VMA_PERM_WRITE : VMA_PERM_READ;
    if (!user_addr_range_ok(addr, len, perms))
        return false;
    if (len == 0)
        return true;

    u64 irq = intr_disable();
    bool ok = user_addr_validate_cached_locked(addr, len, writable);
    intr_restore(irq);
    return ok;
}

bool user_addr_valid(ptr addr, sz len)
{
    return user_addr_validate_cached(addr, len, false);
}

bool user_addr_writable(ptr addr, sz len)
{
    return user_addr_validate_cached(addr, len, true);
}

/* Where a faulting uaccess_raw_copy resumes. */
extern const char uaccess_raw_copy_resume[];

/* Byte copy with sstatus.SUM set. It is assembly with no stack frame so that
 * the trap handler can resume at its return instruction whatever the copy was
 * doing: ra and sp are still the caller's. Resuming inside a compiled function
 * (or a memcpy it called) would continue with the wrong frame.
 */
static __naked void uaccess_raw_copy(void *dst __unused,
                                     const void *src __unused,
                                     sz len __unused)
{
    __asm__(
        "blez a2, uaccess_raw_copy_resume\n"
        "add a2, a0, a2\n" /* a2 = end of dst */
        "1: lbu t0, 0(a1)\n"
        "addi a1, a1, 1\n"
        "addi a0, a0, 1\n"
        "sb t0, -1(a0)\n"
        "bne a0, a2, 1b\n"
        ".globl uaccess_raw_copy_resume\n"
        "uaccess_raw_copy_resume:\n"
        "ret\n");
}

/* Copy len bytes under fault recovery, between a kernel buffer and a user range
 * the caller has validated. Faults are recovered in trap_dispatch through
 * uaccess_handle_page_fault(). The recovery state lives in the current task, so
 * the copy can be preempted and migrate without interrupts disabled for its
 * length; every caller runs in task context.
 *
 * Returns 0 or -EFAULT.
 */
static i64 uaccess_copy(void *dst, const void *src, sz len)
{
    struct sched_task *td = sched_current_task();
    ALWAYS_ASSERT(td);
    td->td_uaccess.faulted = false;
    td->td_uaccess.recover_sepc = (u64) (uptr) uaccess_raw_copy_resume;
    __atomic_store_n(&td->td_uaccess.active, true, __ATOMIC_RELEASE);

    /* Set SUM so S-mode can access U-mode pages. */
    uaccess_enable();
    uaccess_raw_copy(dst, src, len);

    bool faulted = td->td_uaccess.faulted;
    __atomic_store_n(&td->td_uaccess.active, false, __ATOMIC_RELEASE);
    td->td_uaccess.recover_sepc = 0;
    td->td_uaccess.faulted = false;
    uaccess_disable();
    return faulted ? -(i64) EFAULT : 0;
}

i64 copy_to_user(ptr udst, const void *src, sz len)
{
    if (!user_addr_writable(udst, len))
        return -(i64) EFAULT;
    return uaccess_copy((void *) udst, src, len);
}

i64 copy_from_user(void *dst, ptr usrc, sz len)
{
    if (!user_addr_valid(usrc, len))
        return -(i64) EFAULT;
    return uaccess_copy(dst, (const void *) usrc, len);
}

bool user_addr_in_proc_window(const struct proc *p, ptr addr, sz len)
{
    if (p)
        return user_range_in_window(addr, len, (uptr) p->va_code_base,
                                    (uptr) p->va_stack_top);
    return user_range_in_window(addr, len, (uptr) USER_CODE_BASE,
                                (uptr) USER_STACK_TOP);
}

/* Validate destination against page-table permissions (not VMAs). Used by the
 * loader to write into a child's address space during spawn. VMA permission is
 * deliberately skipped: the loader has already validated the address against
 * the child's VA window bounds, and the VMA records final (post-load)
 * permissions while PTEs have temporary R+W during load.
 */
bool user_addr_writable_proc(struct proc *p, ptr addr, sz len)
{
    if (len == 0)
        return true;
    return user_addr_in_proc_window(p, addr, len) &&
           paging_user_range_writable((vaddr_t) addr, len);
}

/* Like user_addr_writable_proc, for reading. */
static bool user_addr_valid_proc(struct proc *p, ptr addr, sz len)
{
    if (len == 0)
        return true;
    return user_addr_in_proc_window(p, addr, len) &&
           paging_user_range_accessible((vaddr_t) addr, len);
}

i64 copy_from_user_proc(struct proc *p, void *dst, ptr usrc, sz len)
{
    if (!p || !user_addr_valid_proc(p, usrc, len))
        return -(i64) EFAULT;
    return uaccess_copy(dst, (const void *) usrc, len);
}

i64 copy_to_user_proc(struct proc *p, ptr udst, const void *src, sz len)
{
    if (!user_addr_writable_proc(p, udst, len))
        return -(i64) EFAULT;
    return uaccess_copy((void *) udst, src, len);
}

bool uaccess_handle_page_fault(struct trap_frame *tf)
{
    /* A fault inside an interrupt handler that preempted a copy belongs to the
     * handler, not to the interrupted copy.
     */
    struct pcpu *pc = get_pcpu();
    struct sched_task *td = pc->curthread;
    if (!td || pc->irq_nest != 0 || !td->td_uaccess.active ||
        td->td_uaccess.recover_sepc == 0)
        return false;

    td->td_uaccess.faulted = true;
    td->td_uaccess.active = false;
    tf->sepc = td->td_uaccess.recover_sepc;

    /* Ensure SUM is cleared before returning to fault-recovery code. The trap
     * exit restores sstatus from tf, so clear it there as well as live.
     */
    tf->sstatus &= ~(u64) SSTATUS_SUM;
    uaccess_disable();
    return true;
}

#include __INC_TEST(uaccess)
