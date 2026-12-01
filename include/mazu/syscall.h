/* SPDX-License-Identifier: MIT */
/*
 * Syscall dispatch. User code issues an ecall instruction with the numbers in
 * <mazu/abi.h>; the trap handler hands it to syscall_dispatch().
 */

#ifndef MAZU_SYSCALL_H
#define MAZU_SYSCALL_H

#include <mazu/abi.h>

#include <isr.h>

struct sched_task;

/* Per-syscall policy flags. Checked by the authorization gate in
 * syscall_dispatch() before the handler is invoked.
 */
#define SYSCALL_F_NEEDS_PROC BIT(0) /* requires td->proc != NULL */
#define SYSCALL_F_WRITE_FS BIT(1)   /* reserved: not yet enforced */

/* Dispatch a syscall from an ecall-from-U-mode trap. tf->a7 = syscall number,
 * tf->a0-a5 = arguments.
 * Returns the value to place in a0 (or negative error).
 */
i64 syscall_dispatch(struct trap_frame *tf, struct sched_task *td);

/* Security counters, read by /api/stats. */
struct syscall_security_stats {
    u64 nr_denied; /* total syscalls blocked by policy */
    u64 nr_enosys; /* invalid syscall numbers */
};
struct syscall_security_stats syscall_security_stats_get(void);

#endif /* MAZU_SYSCALL_H */
