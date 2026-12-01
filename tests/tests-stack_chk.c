/* SPDX-License-Identifier: MIT */
#include <mazu/selftest.h>
#include "tests-common.h"

extern u64 __stack_chk_guard;

static i32 selftest_stack_chk_guard_initialized(void)
{
    /* After boot, __stack_chk_guard must be non-zero. */
    SELFTEST_ASSERT(__stack_chk_guard != 0, 1);
    return 0;
}
DEFINE_SELFTEST(stack_chk_guard_initialized,
                selftest_stack_chk_guard_initialized);
