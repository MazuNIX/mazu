/* SPDX-License-Identifier: MIT */
#include <fdt.h>
#include <mazu/selftest.h>

#include "tests-common.h"

/* The buddy heap must manage nearly all of the dynamic region, not only the
 * largest power of two that fits in it.
 */
static i32 test_kvalloc_covers_region(void)
{
    struct kvalloc_stats st = kvalloc_stats_get();
    sz region_pages = global_kvalloc.region_len / PAGE_SIZE;

    SELFTEST_ASSERT(region_pages > 0, 1);
    SELFTEST_ASSERT(st.total_pages <= region_pages, 2);
    SELFTEST_ASSERT(st.total_pages * 100 >= region_pages * 95, 3);
    SELFTEST_ASSERT(st.free_pages <= st.total_pages, 4);

    /* paging_init clamps the configured region to DRAM and to below the DTB
     * before kvalloc sees it. Hold that clamp to the same bound so it cannot
     * quietly discard what the buddy heap no longer does. A configured length
     * past the end of DRAM is allowed, so bound by whichever ends first. The
     * QEMU virt machine with 1 GiB loses only the DTB and the page-table pool.
     */
    u64 dyn_end = (u64) CONFIG_KERN_DYN_PADDR + (u64) CONFIG_KERN_DYN_LEN;
    if (board_info.dram_size)
        dyn_end = MIN(dyn_end, board_info.dram_base + board_info.dram_size);
    sz expect_pages =
        (sz) ((dyn_end - (u64) CONFIG_KERN_DYN_PADDR) / PAGE_SIZE);
    SELFTEST_ASSERT(st.total_pages * 100 >= expect_pages * 95, 5);
    return 0;
}
DEFINE_SELFTEST(kvalloc_covers_region, test_kvalloc_covers_region);
