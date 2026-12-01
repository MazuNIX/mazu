/* SPDX-License-Identifier: MIT */
/* Self-tests for the DAG-based initgraph system. */
#include <mazu/initgraph.h>
#include <mazu/selftest.h>

#include "tests-common.h"

/* Test stages and tasks. */

/* Test stages: private to this file, offset past production stages. */
#define TEST_STAGE_A (INITGRAPH_STAGE_COUNT + 0)
#define TEST_STAGE_B (INITGRAPH_STAGE_COUNT + 1)
#define TEST_STAGE_C (INITGRAPH_STAGE_COUNT + 2)

static_assert(TEST_STAGE_C < INITGRAPH_MAX_STAGES,
              "test stages exceed INITGRAPH_MAX_STAGES");

/* Lifecycle bits no production task carries, so a run with IG_TEST_FLAG sees
 * only this file's tasks and production boot passes never run them.
 */
#define IG_TEST_FLAG BIT(15)
#define IG_TEST_OTHER_FLAG BIT(14)

/* Execution log for verifying order and counts. */
static volatile i32 ig_test_order[8];
static volatile i32 ig_test_idx;

/* Reset the test log. */
static void ig_test_reset(void)
{
    ig_test_idx = 0;
    for (i32 i = 0; i < (i32) countof(ig_test_order); i++)
        ig_test_order[i] = -1;
}

static void ig_log(i32 v)
{
    if (ig_test_idx < (i32) countof(ig_test_order))
        ig_test_order[ig_test_idx++] = v;
}

/* Test init functions. */

static void ig_task_a(u32 lifecycle_flag __unused)
{
    ig_log(1);
}
/* Task A: no requires, entails TEST_STAGE_A.  Must run first. */
INIT_TASK("test_a",
          ig_task_a,
          INIT_REQUIRES_NONE,
          INIT_ENTAILS(TEST_STAGE_A),
          IG_TEST_FLAG);

static void ig_task_b(u32 lifecycle_flag __unused)
{
    ig_log(2);
}
/* Task B: requires TEST_STAGE_A, entails TEST_STAGE_B.  Runs after A. */
INIT_TASK("test_b",
          ig_task_b,
          INIT_REQUIRES(TEST_STAGE_A),
          INIT_ENTAILS(TEST_STAGE_B),
          IG_TEST_FLAG);

static void ig_task_c(u32 lifecycle_flag __unused)
{
    ig_log(3);
}
/* Task C: requires TEST_STAGE_B, entails TEST_STAGE_C.  Runs after B. */
INIT_TASK("test_c",
          ig_task_c,
          INIT_REQUIRES(TEST_STAGE_B),
          INIT_ENTAILS(TEST_STAGE_C),
          IG_TEST_FLAG);

/* Task D carries a different flag, so an IG_TEST_FLAG run must skip it. */
static void ig_task_d(u32 lifecycle_flag __unused)
{
    ig_log(99);
}
INIT_TASK("test_d",
          ig_task_d,
          INIT_REQUIRES_NONE,
          INIT_ENTAILS_NONE,
          IG_TEST_OTHER_FLAG);

/* Selftest: topological order and lifecycle filtering. */

static i32 test_initgraph_order(void)
{
    ig_test_reset();
    initgraph_run(IG_TEST_FLAG);

    /* The log must read exactly 1, 2, 3: each task ran once, in dependency
     * order, and D (99) was filtered out.
     */
    SELFTEST_ASSERT(ig_test_idx == 3, 1);
    SELFTEST_ASSERT(ig_test_order[0] == 1, 2);
    SELFTEST_ASSERT(ig_test_order[1] == 2, 3);
    SELFTEST_ASSERT(ig_test_order[2] == 3, 4);
    return 0;
}
DEFINE_SELFTEST(initgraph_order, test_initgraph_order);
