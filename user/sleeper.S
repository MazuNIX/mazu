/*
 * Long-lived process probe: hold a process slot for 15 s, then exit 0, or exit
 * 1 at once if the sleep fails.
 *
 * make check spawns several of these at once and keeps doing network I/O while
 * they live, so the highest process slots, whose stacks once overlapped the
 * virtio MMIO window, are in use while the NIC is busy.
 */

#include <mazu/syscall.h>

    .section .text
    .globl _start
_start:
    li   a7, SYS_NANOSLEEP
    lla  a0, hold
    li   a1, 0
    ecall
    snez a0, a0              /* 0 on success, 1 on any error */
    li   a7, SYS_EXIT
    ecall
1:  j    1b

    .section .rodata
    .balign 8
hold:
    .dword 15                /* tv_sec */
    .dword 0                 /* tv_nsec */
