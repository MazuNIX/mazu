/* SPDX-License-Identifier: MIT */
/*
 * User-space memory access helpers.
 *
 * copy_to_user / copy_from_user toggle sstatus.SUM around the copy and validate
 * that the user pointer falls within the user-space address range.
 *
 * Returns 0 on success, -EFAULT on bounds violation.
 */

#ifndef MAZU_UACCESS_H
#define MAZU_UACCESS_H

#include <mazu/base.h>

struct trap_frame;

/* User-space address range. Any address outside this window is rejected.
 *
 * The window is the second GiB of the address space (Sv39 root index 1), which
 * the kernel never maps on QEMU virt: the first GiB holds the identity-mapped
 * PLIC, UART, and virtio windows, and DRAM starts at 0x80000000. paging_init
 * asserts that the window is empty. NULL and every small offset from it lie
 * below USER_CODE_BASE, so uaccess rejects them; the 64 KiB at the bottom of
 * the window are simply left unused.
 */
#define USER_CODE_BASE 0x40010000UL
#define USER_DATA_BASE 0x40020000UL
#define USER_STACK_TOP 0x80000000UL
static_assert(USER_CODE_BASE >> 30 == (USER_STACK_TOP - 1) >> 30,
              "user window must fit in one Sv39 root entry (1 GiB)");
#define USER_STACK_SIZE (4UL * PAGE_SIZE)

/* Check whether [uaddr, uaddr+len) is a valid user-accessible range.
 * Returns true if the range falls within the user address window and every
 * covered page has PTE_U set. Does not fault.
 */
bool user_addr_valid(ptr uaddr, sz len);

/* Check whether [uaddr, uaddr+len) is a valid user-writable range. Like
 * user_addr_valid but also verifies PTE_W on every covered page. Use for
 * destinations of copy_to_user / pipe_read pre-validation.
 */
bool user_addr_writable(ptr uaddr, sz len);

/* Copy 'len' bytes from kernel buffer 'src' to user address 'udst'.
 * Returns 0 on success, -EFAULT if udst is not a valid user address.
 */
__must_check i64 copy_to_user(ptr udst, const void *src, sz len);

/* Copy 'len' bytes from user address 'usrc' to kernel buffer 'dst'.
 * Returns 0 on success, -EFAULT if usrc is not a valid user address.
 */
__must_check i64 copy_from_user(void *dst, ptr usrc, sz len);

struct proc;

/* Whether [addr, addr+len) does not wrap and lies in p's own VA slot, or in the
 * whole user window when p is NULL. Checks no mapping.
 */
bool user_addr_in_proc_window(const struct proc *p, ptr addr, sz len);

/* Whether [uaddr, uaddr+len) lies in p's own VA slot (the whole user window
 * when p is NULL) and is mapped writable. For code acting on a process other
 * than the current task's, such as an exit run on behalf of a killer.
 */
bool user_addr_writable_proc(struct proc *p, ptr uaddr, sz len);

/* Copy from p's user memory, checked against p's own VA slot rather than the
 * current task's VMAs.
 *
 * Returns 0, or -EFAULT; p must not be NULL.
 */
__must_check i64 copy_from_user_proc(struct proc *p,
                                     void *dst,
                                     ptr usrc,
                                     sz len);

/* Copy 'len' bytes from kernel buffer 'src' to user address 'udst', validating
 * the destination against process 'p' instead of the calling task. Used by the
 * loader to write into a child process's VA space during spawn.
 *
 * Returns 0 on success, -EFAULT on validation failure.
 */
__must_check i64 copy_to_user_proc(struct proc *p,
                                   ptr udst,
                                   const void *src,
                                   sz len);

/* Trap-time uaccess fault handling.
 * Returns true if the fault was recognized as a recoverable uaccess fault and
 * tf was rewritten to continue at the copy routine's resume address.
 */
bool uaccess_handle_page_fault(struct trap_frame *tf);

#endif /* MAZU_UACCESS_H */
