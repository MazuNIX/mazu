/* SPDX-License-Identifier: MIT */
/* Self-tests for the /proc synthetic filesystem. */

#include <mazu/selftest.h>
#include <mazu/string.h>

#include "tests-common.h"

#if CONFIG_SCHED_DEADLINE
/* /proc/sched lists each EDF counter as a "key value" line. */
static i32 selftest_procfs_sched(void)
{
    byte tmp[256];
    struct byte_buf buf = byte_buf_new(tmp, 0, sizeof(tmp));
    struct result_vfs_file rf = procfs_open(NULL, STR("/sched"));
    SELFTEST_ASSERT(!rf.is_error, 6);
    struct vfs_file f = result_vfs_file_checked(rf);
    struct result_sz rr = procfs_read(NULL, &f, &buf, 0);
    SELFTEST_ASSERT(!rr.is_error, 1);
    struct str text = str_new((char *) tmp, result_sz_checked(rr));
    SELFTEST_ASSERT(str_has_prefix(text, STR("admitted ")), 2);
    SELFTEST_ASSERT(
        !str_find_substring(text, STR("\ndeadline_misses ")).is_none, 3);
    SELFTEST_ASSERT(!str_find_substring(text, STR("\nthrottles ")).is_none, 4);
    SELFTEST_ASSERT(!str_find_substring(text, STR("\nreplenishments ")).is_none,
                    5);
    return 0;
}
DEFINE_SELFTEST(procfs_sched, selftest_procfs_sched);
#endif
