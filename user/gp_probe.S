/*
 * Trap-entry probe: enter the kernel with a forged gp and sp.
 *
 * Before the trap entry stopped trusting user registers, the kernel used the
 * user's gp as its per-CPU pointer and sp as its stack. This program loads gp =
 * 0x1234 and sp = a kernel address, issues SYS_GETPID, and checks that the
 * kernel returned a pid and left gp and sp exactly as the user set them. It
 * then takes a signal with gp = 0x4321 and checks that the handler runs with
 * that gp and that sigreturn restores it. Exits with the pid on success, or
 * with a negative step number on failure.
 */

#include <mazu/syscall.h>

#define SIGUSR1 10

    .section .text
    .globl _start
_start:
    mv   s0, sp              /* keep the real user stack */
    li   gp, 0x1234
    li   s1, 0x80200000      /* kernel image base */
    mv   sp, s1

    li   a7, SYS_GETPID
    ecall

    li   t0, 0x1234
    li   s2, -1
    bne  gp, t0, fail        /* user gp must survive the trap */
    li   s2, -2
    bne  sp, s1, fail        /* user sp must survive the trap */
    li   s2, -3
    blez a0, fail            /* getpid must return a pid */
    mv   sp, s0
    mv   s5, a0              /* pid */

    /* Signal round trip with a user-chosen gp. s4 points at a flag word on the
     * stack that the handler sets; the handler sees the interrupted registers,
     * so it can find it.
     */
    li   a7, SYS_SIGACTION
    li   a0, SIGUSR1
    lla  a1, handler
    li   a2, 0
    ecall
    li   s2, -4
    bltz a0, fail
    addi sp, sp, -16
    sd   zero, 0(sp)
    mv   s4, sp
    li   gp, 0x4321
    li   a7, SYS_KILL
    mv   a0, s5
    li   a1, SIGUSR1
    ecall                    /* delivered on the way back to U-mode */
    li   s2, -5
    bnez a0, fail
    li   s2, -6
    ld   t0, 0(s4)
    li   t1, 1
    bne  t0, t1, fail        /* the handler ran and saw gp = 0x4321 */
    li   s2, -7
    li   t0, 0x4321
    bne  gp, t0, fail        /* sigreturn restored the user gp */
    addi sp, sp, 16

    mv   a0, s5
    li   a7, SYS_EXIT        /* exit(pid) */
    ecall
1:  j    1b

handler:
    li   t0, 0x4321
    bne  gp, t0, 2f
    li   t0, 1
    sd   t0, 0(s4)
2:  ret                      /* returns through the signal trampoline */

fail:
    mv   sp, s0
    mv   a0, s2
    li   a7, SYS_EXIT
    ecall
3:  j    3b
