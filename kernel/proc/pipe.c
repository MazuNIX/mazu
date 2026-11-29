/* SPDX-License-Identifier: MIT */
/*
 * Kernel pipe implementation.
 *
 * Fixed-size (4 KiB) circular buffer with blocking read/write. Read blocks when
 * buffer empty and writers exist; returns 0 (EOF) when no writers remain. Write
 * blocks when buffer full and readers exist; returns -EPIPE when no readers
 * remain.
 *
 * The buffer uses head/tail indices with power-of-2 masking. Space used = tail
 * - head; space free = PIPE_BUF_SIZE - used.
 *
 * Pipe lifetime: allocated by sys_pipe, freed when the last close brings both
 * readers and writers to zero.
 */

#include <mazu/error.h>
#include <mazu/kvalloc.h>
#include <mazu/proc.h>
#include <mazu/string.h>

#include "pipe.h"

static inline sz pipe_used(struct pipe *p)
{
    return p->tail - p->head;
}

static inline sz pipe_space(struct pipe *p)
{
    return PIPE_BUF_SIZE - pipe_used(p);
}

/* Pipe headers are small, so carve them out of whole pages instead of giving
 * each one its own page. Pages come from kvalloc on demand and stay on the free
 * list for reuse, so the cache grows only to the peak pipe count. The ring is a
 * separate one-page kvalloc block. A struct holding both header and ring is
 * just over 4 KiB and would round up to an 8 KiB buddy block. This is not a
 * struct pool because a pool covers one fixed region and cannot grow.
 */
struct pipe_hdr_slot {
    struct pipe_hdr_slot *next;
};

static_assert(sizeof(struct pipe) <= PAGE_SIZE, "pipe header exceeds a page");
static_assert(PIPE_BUF_SIZE == PAGE_SIZE, "pipe ring is one kvalloc page");

static spinlock_t pipe_hdr_lock = SPINLOCK_INITIALIZER;
static struct pipe_hdr_slot *pipe_hdr_free_list;

static void pipe_hdr_push_locked(struct pipe_hdr_slot *slot)
{
    slot->next = pipe_hdr_free_list;
    pipe_hdr_free_list = slot;
}

static struct pipe *pipe_hdr_alloc(void)
{
    u64 flags = spin_lock_irqsave(&pipe_hdr_lock);
    struct pipe_hdr_slot *slot = pipe_hdr_free_list;
    if (slot)
        pipe_hdr_free_list = slot->next;
    spin_unlock_irqrestore(&pipe_hdr_lock, flags);
    if (slot)
        return (struct pipe *) slot;

    /* Refill outside the lock: kvalloc takes its own ALLOC-level lock. */
    struct option_byte_array ba = kvalloc_alloc(PAGE_SIZE, alignof(void *));
    if (ba.is_none)
        return NULL;
    byte *page = option_byte_array_checked(ba).dat;

    sz n = PAGE_SIZE / (sz) sizeof(struct pipe);
    flags = spin_lock_irqsave(&pipe_hdr_lock);
    for (sz i = 1; i < n; i++)
        pipe_hdr_push_locked(
            (struct pipe_hdr_slot *) (page + i * (sz) sizeof(struct pipe)));
    spin_unlock_irqrestore(&pipe_hdr_lock, flags);
    return (struct pipe *) page;
}

static void pipe_hdr_free(struct pipe *p)
{
#if __DEBUG__ > 0
    /* Poison the header so a late touch of a freed pipe faults. */
    memset(p, 0x6b, sizeof(*p));
#endif
    u64 flags = spin_lock_irqsave(&pipe_hdr_lock);
    pipe_hdr_push_locked((struct pipe_hdr_slot *) p);
    spin_unlock_irqrestore(&pipe_hdr_lock, flags);
}

static void pipe_free(struct pipe *p)
{
    kvalloc_free(byte_array_new(p->buf, PIPE_BUF_SIZE));
    pipe_hdr_free(p);
}

static void pipe_close_end(struct pipe *p, bool close_reader)
{
    u64 flags = spin_lock_irqsave(&p->lock);
    if (close_reader)
        p->readers--;
    else
        p->writers--;

    bool free_pipe = (p->readers == 0 && p->writers == 0);

    /* Wake the peer side only when this endpoint is the last of its kind but
     * the opposite side still has live references. Wake under p->lock: once it
     * drops, the peer's last close on another hart can see both counts at zero
     * and free the pipe. When free_pipe is true no task can be blocked on
     * either waitqueue, since a blocked reader or writer pins an fd that keeps
     * its count above zero.
     */
    if (!free_pipe && (close_reader ? p->readers == 0 : p->writers == 0))
        wake_up(close_reader ? &p->wr_wq : &p->rd_wq, 128);
    spin_unlock_irqrestore(&p->lock, flags);

    if (free_pipe)
        pipe_free(p);
}

struct pipe *pipe_alloc(void)
{
    struct option_byte_array ba = kvalloc_alloc(PIPE_BUF_SIZE, PAGE_SIZE);
    if (ba.is_none)
        return NULL;
    struct pipe *p = pipe_hdr_alloc();
    if (!p) {
        kvalloc_free(option_byte_array_checked(ba));
        return NULL;
    }

    memset(p, 0, sizeof(*p));
    p->buf = option_byte_array_checked(ba).dat;
    p->lock = (spinlock_t) SPINLOCK_INITIALIZER;
    p->readers = 1;
    p->writers = 1;
    init_waitqueue_head(&p->rd_wq);
    init_waitqueue_head(&p->wr_wq);
    return p;
}

i64 pipe_read(struct pipe *p, void *kbuf, sz len)
{
    if (len == 0)
        return 0;

    for (;;) {
        /* Block until data available or all writers closed. */
        wait_event(p->rd_wq, pipe_used(p) > 0 || p->writers == 0);

        u64 flags = spin_lock_irqsave(&p->lock);
        sz used = pipe_used(p);
        if (used > 0) {
            sz n = (len < used) ? len : used;
            for (sz i = 0; i < n; i++)
                ((u8 *) kbuf)[i] = p->buf[(p->head + i) & (PIPE_BUF_SIZE - 1)];
            p->head += n;
            spin_unlock_irqrestore(&p->lock, flags);
            wake_up(&p->wr_wq, 1);
            return (i64) n;
        }
        /* Empty: check for EOF. */
        bool eof = (p->writers == 0);
        spin_unlock_irqrestore(&p->lock, flags);
        if (eof)
            return 0;
        /* Spurious wakeup with concurrent reader: retry. */
    }
}

i64 pipe_write(struct pipe *p, const void *kbuf, sz len)
{
    if (len == 0)
        return 0;

    /* POSIX: writes <= PIPE_BUF are atomic - the entire message must appear
     * contiguously in the pipe, never interleaved with another writer's data.
     * Since sys_write caps pipe writes to PIPE_BUF_SIZE, every call here is in
     * the atomicity range. Block until the full len bytes of space are
     * available, then write in one shot under the lock.
     */
    for (;;) {
        wait_event(p->wr_wq, pipe_space(p) >= len || p->readers == 0);

        u64 flags = spin_lock_irqsave(&p->lock);
        if (p->readers == 0) {
            spin_unlock_irqrestore(&p->lock, flags);
            return -(i64) EPIPE;
        }
        if (pipe_space(p) >= len) {
            for (sz i = 0; i < len; i++)
                p->buf[(p->tail + i) & (PIPE_BUF_SIZE - 1)] =
                    ((const u8 *) kbuf)[i];
            p->tail += len;
            spin_unlock_irqrestore(&p->lock, flags);
            wake_up(&p->rd_wq, 1);
            return (i64) len;
        }
        spin_unlock_irqrestore(&p->lock, flags);

        /* Concurrent writer consumed space between wait_event and lock
         * acquisition - retry.
         */
    }
}

void pipe_close_read(struct pipe *p)
{
    pipe_close_end(p, true);
}

void pipe_close_write(struct pipe *p)
{
    pipe_close_end(p, false);
}

#include __INC_TEST(pipe)
