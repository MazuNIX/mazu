/* SPDX-License-Identifier: MIT */
/*
 * Kernel virtual address allocator (kvalloc).
 *
 * This allocator manages virtual memory for use by the kernel using the buddy
 * system.
 *
 * The kvalloc implements a typical alloc/free interface. Kernel subsystems can
 * get memory for their internal structures here. It's recommended that these
 * subsystems make infrequent allocations and manage the memory they need
 * internally.
 */

#include <mazu/arena.h>
#include <mazu/assert.h>
#include <mazu/base.h>
#include <mazu/buddy.h>
#include <mazu/error.h>
#include <mazu/kvalloc.h>
#include <mazu/paging.h>
#include <mazu/pcpu.h>
#include <mazu/spinlock.h>

struct kvalloc {
    struct buddy *virt_alloc; /* Manages virtual pages handed out by this
                               * allocator.
                               */
    sz region_len;            /* Bytes in the range handed to kvalloc_init. */
};

/* Cannot dynamically allocate memory for these structures because they are
 * needed to initialize kvalloc, the dynamic allocator.
 */

/* An instance of a buddy allocator requires some memory for the heads of its
 * free lists and for the bitmaps it uses. The bitmap holds one bit per page of
 * the managed region, so size it from the configured dynamic region, plus the
 * struct and a word of arena alignment slack.
 */
#define VIRT_ALLOC_BACKING_MEM_SIZE                                    \
    ((CONFIG_KERN_DYN_LEN / PAGE_SIZE + BYTE_WIDTH - 1) / BYTE_WIDTH + \
     sizeof(struct buddy) + 2 * sizeof(void *))
static byte virt_alloc_backing_mem[VIRT_ALLOC_BACKING_MEM_SIZE] __aligned(
    alignof(void *));

static struct kvalloc global_kvalloc;
static bool global_kvalloc_is_initialized = false;
static spinlock_t kvalloc_lock = SPINLOCK_INITIALIZER;

static inline void kvalloc_assert_thread_context(void)
{
    DEBUG_ASSERT(!in_interrupt_context());
}

struct result kvalloc_init(struct byte_array vaddrs)
{
    assert(!global_kvalloc_is_initialized);

    struct arena arn = arena_new(
        byte_array_new(virt_alloc_backing_mem, VIRT_ALLOC_BACKING_MEM_SIZE));
    global_kvalloc.virt_alloc = buddy_init(vaddrs, &arn);
    if (!global_kvalloc.virt_alloc)
        return result_error(ENOMEM);
    global_kvalloc.region_len = vaddrs.len;
    pr_info(STR("kvalloc: managing %ld of %ld pages\n"),
            buddy_stats_get(global_kvalloc.virt_alloc).total_pages,
            vaddrs.len / PAGE_SIZE);

    global_kvalloc_is_initialized = true;

    return result_ok();
}

struct option_byte_array kvalloc_alloc(sz n_bytes, sz align)
{
    assert(global_kvalloc_is_initialized);
    assert(align <= PAGE_SIZE);
    kvalloc_assert_thread_context();

    sz real_size = ALIGN_UP(n_bytes, PAGE_SIZE);

    u64 flags = spin_lock_irqsave(&kvalloc_lock);
    struct option_byte_array result =
        buddy_alloc(global_kvalloc.virt_alloc, real_size);
    spin_unlock_irqrestore(&kvalloc_lock, flags);

    return result;
}

void kvalloc_free(struct byte_array ba)
{
    assert(global_kvalloc_is_initialized);
    kvalloc_assert_thread_context();

    if (!ba.dat)
        return;

    ba.len = ALIGN_UP(ba.len, PAGE_SIZE);

    u64 flags = spin_lock_irqsave(&kvalloc_lock);
    buddy_free(global_kvalloc.virt_alloc, ba);
    spin_unlock_irqrestore(&kvalloc_lock, flags);
}

void *kvalloc_alloc_wrapper(void *a __unused, sz size, sz align)
{
    struct option_byte_array ba = kvalloc_alloc(size, align);
    if (ba.is_none)
        return NULL;
    return byte_array_ptr(option_byte_array_checked(ba));
}

void kvalloc_free_wrapper(void *a __unused, void *ptr, sz size)
{
    kvalloc_free(byte_array_new(ptr, size));
}

struct kvalloc_stats kvalloc_stats_get(void)
{
    assert(global_kvalloc_is_initialized);
    u64 flags = spin_lock_irqsave(&kvalloc_lock);
    struct buddy_stats bs = buddy_stats_get(global_kvalloc.virt_alloc);
    spin_unlock_irqrestore(&kvalloc_lock, flags);
    return (struct kvalloc_stats) {
        .total_pages = bs.total_pages,
        .free_pages = bs.free_pages,
    };
}

#include __INC_TEST(kvalloc)
