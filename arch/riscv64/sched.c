/* SPDX-License-Identifier: MIT */
/*
 * RISC-V 64-bit stack-switch primitive. Task context switches go through the
 * trap frame (see kernel/sched/core.c); this file only moves a hart onto a new
 * stack.
 */

#include <mazu/base.h>

/* Switch sp to new_sp and call fn(arg).
 *
 * Used by sched_enter_secondary to move off the interrupt stack onto the idle
 * task's own stack before entering the idle loop. Task code must not run on the
 * interrupt stack: _trap_entry hands it to every non-nested S-mode trap.
 */
__naked __noreturn void sched_call_on_stack(u64 new_sp __unused,
                                            void (*fn)(void *) __unused,
                                            void *arg __unused)
{
    __asm__(
        "mv   sp, a0\n" /* sp = new_sp */
        "mv   a0, a2\n" /* a0 = arg (for fn) */
        "jalr a1\n"     /* call fn(arg) */
        "1: wfi\n"
        "j    1b\n");
}
