/*
 * Blocking-syscall probe: block from U-mode and check the user stack.
 *
 * A blocking syscall re-enables interrupts inside the kernel. Before each user
 * task had its own kernel stack, the nested trap that then switched the task
 * out wrote its frame just below the user sp. This program fills the 4 KiB
 * below sp with a pattern, then blocks two ways: SYS_NANOSLEEP(1 ms) 20 times
 * and SYS_THREAD_JOIN on a thread that sleeps 5 ms first, so the join waits on
 * a waitqueue. SYS_WAIT with no children also runs, but it fails with ECHILD
 * without blocking. It then checks the pattern and its callee-saved registers.
 * Exits 0 on success, or a negative step number.
 */

#include <mazu/syscall.h>

#define CANARY_BYTES 4096
#define SLEEPS 20

    .section .text
    .globl _start
_start:
    li   s0, 0x5a5aa5a5      /* pattern, also a callee-saved witness */
    li   s3, 0x0123456789abcdef

    /* Fill [sp - CANARY_BYTES, sp) with the pattern. */
    li   t1, CANARY_BYTES
    sub  t0, sp, t1
1:  sw   s0, 0(t0)
    addi t0, t0, 4
    bltu t0, sp, 1b

    li   s1, SLEEPS
2:  li   a7, SYS_NANOSLEEP
    lla  a0, one_ms
    li   a1, 0               /* no remainder */
    ecall
    li   s2, -1
    bnez a0, fail
    addi s1, s1, -1
    bnez s1, 2b

    li   a7, SYS_WAIT
    li   a0, 0               /* no status pointer */
    ecall
    li   s2, -2
    bgez a0, fail            /* no children: must fail */

    li   a7, SYS_THREAD_CREATE
    lla  a0, sleeper
    li   a1, 0
    ecall
    li   s2, -6
    bltz a0, fail
    li   a7, SYS_THREAD_JOIN /* blocks until the sleeper exits */
    li   a1, 0
    ecall
    li   s2, -7
    bnez a0, fail

    /* The pattern below sp and the callee-saved registers must be intact. */
    li   s2, -3
    li   t1, 0x5a5aa5a5
    bne  s0, t1, fail
    li   s2, -4
    li   t1, 0x0123456789abcdef
    bne  s3, t1, fail
    li   s2, -5
    li   t1, CANARY_BYTES
    sub  t0, sp, t1
3:  lw   t2, 0(t0)
    bne  t2, s0, fail
    addi t0, t0, 4
    bltu t0, sp, 3b

    li   a0, 0
    li   a7, SYS_EXIT
    ecall
4:  j    4b

fail:
    mv   a0, s2
    li   a7, SYS_EXIT
    ecall
5:  j    5b

/* Thread body: sleep 5 ms, then return through the thread-exit trampoline. */
sleeper:
    li   a7, SYS_NANOSLEEP
    lla  a0, five_ms
    li   a1, 0
    ecall
    ret

    .section .rodata
    .balign 8
one_ms:
    .dword 0                 /* tv_sec */
    .dword 1000000           /* tv_nsec */
five_ms:
    .dword 0
    .dword 5000000
