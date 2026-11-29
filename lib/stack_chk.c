/* SPDX-License-Identifier: MIT */
/*
 * Stack-protector support for GCC -fstack-protector-strong.
 *
 * __stack_chk_guard is the canary value placed between local variables and the
 * return address. __stack_chk_fail() is called when the canary is corrupted,
 * indicating a stack buffer overflow.
 *
 * The guard is drawn from the kernel CSPRNG (kernel/random.c) at the start of
 * kernel_init(), right after random_init_early() has seeded it from the device
 * tree rng-seed and boot timing jitter. It is one value for all harts and is
 * not re-keyed later. If the boot seed was weak, the "random" init task says so
 * in the boot log.
 */

#include <mazu/base.h>
#include <mazu/print.h>
#include <mazu/random.h>

/* The canary value. Must be initialized before any function with
 * stack-protector instrumentation is called. Set in stack_chk_init().
 */
u64 __stack_chk_guard;

/* Called by GCC-generated code when the stack canary is corrupted. */
__attribute__((noreturn)) void __stack_chk_fail(void)
{
    printk(KERN_ERR, STR("*** STACK SMASHING DETECTED ***\n"));
    printk(KERN_ERR, STR("Stack buffer overflow: canary corrupted, "
                         "halting.\n"));

    /* Hard halt: do not attempt cleanup as the stack may be corrupted. */
    __asm__ volatile("csrci sstatus, 2"); /* disable interrupts */
    while (true)
        __asm__ volatile("wfi");
    __builtin_unreachable();
}

/* Initialize the stack canary from the CSPRNG. Called very early in boot before
 * any stack-protected function runs.
 *
 * Must NOT be instrumented by -fstack-protector: the prologue would read the
 * uninitialized __stack_chk_guard (zero), the body sets it to a non-zero value,
 * and the epilogue would detect a mismatch - guaranteed boot panic.
 * random_u64() may be instrumented: its frame lives and dies while the guard is
 * still zero.
 */
__attribute__((no_stack_protector)) void stack_chk_init(void)
{
    u64 guard = random_u64();

    /* Ensure the guard is never zero (zero canaries are trivially predictable
     * and some GCC versions treat zero as uninitialized).
     */
    if (guard == 0)
        guard = 0xDEADBEEFCAFEBABEULL;

    __stack_chk_guard = guard;
}

#if CONFIG_SEMIHOSTING
#include __INC_TEST(stack_chk)
#endif
