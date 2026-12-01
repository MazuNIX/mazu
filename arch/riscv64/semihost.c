/* SPDX-License-Identifier: MIT */
/*
 * RISC-V 64-bit semihosting implementation.
 *
 * The RISC-V semihosting specification mandates a 3-instruction trap sequence
 * (slli/ebreak/srai) aligned to 16 bytes. QEMU recognizes this pattern as a
 * semihosting call rather than a plain breakpoint when started with
 * -semihosting-config enable=on,target=native.
 */

#include <mazu/base.h>
#include <semihost.h>

/* Semihosting operation numbers (ARM's, adopted by RISC-V). */
#define SEMIHOST_OP_OPEN 0x01
#define SEMIHOST_OP_WRITE 0x05
#define SEMIHOST_OP_GET_CMDLINE 0x15
#define SEMIHOST_OP_EXIT 0x18

/* ADP reason code for normal application exit. */
#define ADP_STOPPED_APPLICATION_EXIT 0x20026

/* Trap primitives
 *
 * Use extended asm with explicit register constraints so the compiler cannot
 * eliminate the parameter stores via dead-store elimination. The .align 4 (=
 * 16-byte) inside the asm satisfies the semihosting alignment requirement.
 */

static u64 semihost_call(u64 op, void *params)
{
    register u64 a0 __asm__("a0") = op;
    register u64 a1 __asm__("a1") = (u64) params;
    __asm__ volatile(
        ".align 4\n"
        ".option push\n"
        ".option norvc\n"
        "slli zero, zero, 0x1f\n"
        "ebreak\n"
        "srai zero, zero, 0x7\n"
        ".option pop\n"
        : "+r"(a0)
        : "r"(a1)
        : "memory");
    return a0;
}

static __noreturn void semihost_call_noreturn(u64 op, void *params)
{
    register u64 a0 __asm__("a0") = op;
    register u64 a1 __asm__("a1") = (u64) params;
    while (true) {
        __asm__ volatile(
            ".align 4\n"
            ".option push\n"
            ".option norvc\n"
            "slli zero, zero, 0x1f\n"
            "ebreak\n"
            "srai zero, zero, 0x7\n"
            ".option pop\n"
            : "+r"(a0)
            : "r"(a1)
            : "memory");
    }
}

/* Host file operations used by the console writer */

static i32 semihost_open(const char *path, i32 mode, sz path_len)
{
    u64 params[3] = {(u64) path, (u64) mode, (u64) path_len};
    return (i32) semihost_call(SEMIHOST_OP_OPEN, params);
}

/* SEMIHOST_OP_WRITE returns the bytes not written; return those written. */
static sz semihost_write(i32 fd, const void *buf, sz len)
{
    u64 params[3] = {(u64) fd, (u64) buf, (u64) len};
    sz not_written = (sz) semihost_call(SEMIHOST_OP_WRITE, params);
    return len - not_written;
}

/* Console output */

/* Lazily-opened stdout handle via semihosting ":tt" (mode 4 = write). */
static i32 semi_stdout_fd = -1;

static i32 semi_stdout(void)
{
    if (semi_stdout_fd < 0)
        semi_stdout_fd = semihost_open(":tt", 4, 3);
    return semi_stdout_fd;
}

/* Write a fat string to the host console using SEMIHOST_OP_WRITE
 * (length-based). Binary-safe - embedded NUL bytes are transmitted faithfully.
 */
void semihost_write_str(struct str s)
{
    i32 fd = semi_stdout();
    if (fd < 0 || s.len <= 0)
        return;
    semihost_write(fd, s.dat, s.len);
}

/* System operations */

__noreturn void semihost_exit(i32 code)
{
    u64 params[2] = {ADP_STOPPED_APPLICATION_EXIT, (u64) code};
    semihost_call_noreturn(SEMIHOST_OP_EXIT, params);
}

i32 semihost_get_cmdline(char *buf, sz len, sz *actual_len)
{
    u64 params[2] = {(u64) buf, (u64) len};
    i32 ret = (i32) semihost_call(SEMIHOST_OP_GET_CMDLINE, params);
    if (ret == 0 && actual_len)
        *actual_len = (sz) params[1];
    return ret;
}
