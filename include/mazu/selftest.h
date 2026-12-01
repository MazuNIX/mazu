/* SPDX-License-Identifier: MIT */
#ifndef MAZU_SELFTEST_H
#define MAZU_SELFTEST_H

#include <mazu/base.h>

#if CONFIG_SEMIHOSTING

struct selftest {
    const char *name;
    i32 (*test_fn)(void); /* 0 = pass, nonzero = fail */
};

#define DEFINE_SELFTEST(sname, fn)       \
    static __used __section(".selftest") \
        __aligned(8) struct selftest __selftest_##sname = {#sname, fn}

i32 run_selftests(void);
void selftest_check_and_run(void);

#else /* !CONFIG_SEMIHOSTING */

/* Without semihosting __INC_TEST compiles no test file (see base.h), so nothing
 * registers a selftest. A macro, not an inline stub, so even -O0 emits nothing.
 */
#define selftest_check_and_run() ((void) 0)

#endif /* CONFIG_SEMIHOSTING */
#endif /* MAZU_SELFTEST_H */
