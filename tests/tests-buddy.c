/* SPDX-License-Identifier: MIT */
#include <mazu/kvalloc.h>
#include <mazu/selftest.h>

#include "tests-common.h"

static i32 test_buddy_alloc_free(void)
{
    /* Allocate a page, write to it, free it, allocate again - the buddy should
     * hand back the same page.
     */
    struct option_byte_array ba1 = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
    if (ba1.is_none)
        return 1;
    struct byte_array a1 = option_byte_array_checked(ba1);

    /* Write a pattern and verify. */
    byte *p = a1.dat;
    for (sz i = 0; i < PAGE_SIZE; i++)
        p[i] = (byte) (i & 0xFF);
    for (sz i = 0; i < PAGE_SIZE; i++) {
        if (p[i] != (byte) (i & 0xFF))
            return 1;
    }

    kvalloc_free(a1);

    /* Second allocation should succeed. */
    struct option_byte_array ba2 = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
    if (ba2.is_none)
        return 1;
    kvalloc_free(option_byte_array_checked(ba2));

    return 0;
}

DEFINE_SELFTEST(buddy_alloc_free, test_buddy_alloc_free);

/* A region that is not a power of two pages long must be managed in full: the
 * remainder past the largest power of two is seeded as smaller aligned blocks,
 * every page can be handed out, and freeing everything coalesces back to the
 * same blocks without merging with a buddy past the end.
 */
#define BUDDY_TEST_PAGES 13
static byte buddy_test_arena_mem[2048];

static i32 test_buddy_non_pow2_region(void)
{
    struct option_byte_array reg_opt = kvalloc_alloc(16 * PAGE_SIZE, PAGE_SIZE);
    SELFTEST_ASSERT(!reg_opt.is_none, 1);
    struct byte_array reg = option_byte_array_checked(reg_opt);

    struct byte_array arena_mem =
        byte_array_new(buddy_test_arena_mem, sizeof(buddy_test_arena_mem));
    byte_array_set(arena_mem, 0xA5); /* dirty, as real pages are */
    struct arena arn = arena_new(arena_mem);
    struct buddy *b =
        buddy_init(byte_array_new(reg.dat, BUDDY_TEST_PAGES * PAGE_SIZE), &arn);
    i32 rc = 0;
    if (!b) {
        rc = 2;
        goto out;
    }

    struct buddy_stats st = buddy_stats_get(b);
    if (st.total_pages != BUDDY_TEST_PAGES) {
        rc = 3;
        goto out;
    }
    if (st.free_pages != BUDDY_TEST_PAGES) {
        rc = 4;
        goto out;
    }

    /* Every page is reachable and lies inside the region. */
    byte *pages[BUDDY_TEST_PAGES];
    for (sz i = 0; i < BUDDY_TEST_PAGES; i++) {
        struct option_byte_array o = buddy_alloc(b, PAGE_SIZE);
        if (o.is_none) {
            rc = 5;
            goto out;
        }
        pages[i] = option_byte_array_checked(o).dat;
        if (pages[i] < reg.dat ||
            pages[i] + PAGE_SIZE > reg.dat + BUDDY_TEST_PAGES * PAGE_SIZE) {
            rc = 6;
            goto out;
        }
    }
    if (!buddy_alloc(b, PAGE_SIZE).is_none) {
        rc = 7;
        goto out;
    }
    for (sz i = 0; i < BUDDY_TEST_PAGES; i++)
        buddy_free(b, byte_array_new(pages[i], PAGE_SIZE));
    if (buddy_stats_get(b).free_pages != BUDDY_TEST_PAGES) {
        rc = 8;
        goto out;
    }

    /* 13 = 8 + 4 + 1: after full coalescing these exact blocks exist. */
    struct option_byte_array o8 = buddy_alloc(b, 8 * PAGE_SIZE);
    struct option_byte_array o4 = buddy_alloc(b, 4 * PAGE_SIZE);
    struct option_byte_array o1 = buddy_alloc(b, PAGE_SIZE);
    if (o8.is_none || o4.is_none || o1.is_none) {
        rc = 9;
        goto out;
    }
    if (buddy_stats_get(b).free_pages != 0) {
        rc = 10;
        goto out;
    }
    buddy_free(b, option_byte_array_checked(o1));
    buddy_free(b, option_byte_array_checked(o4));
    buddy_free(b, option_byte_array_checked(o8));
    if (buddy_stats_get(b).free_pages != BUDDY_TEST_PAGES)
        rc = 11;

out:
    kvalloc_free(reg);
    return rc;
}
DEFINE_SELFTEST(buddy_non_pow2_region, test_buddy_non_pow2_region);
