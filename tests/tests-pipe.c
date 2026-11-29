/* SPDX-License-Identifier: MIT */
#include <kernel/proc/pipe.h>
#include <mazu/ipi.h>
#include <mazu/kvalloc.h>
#include <mazu/pcpu.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>
#include <mazu/time.h>

#include "tests-common.h"

/* Helper: byte-by-byte comparison (no libc memcmp). */
static bool pipe_mem_eq(const void *a, const void *b, sz n)
{
    const u8 *pa = (const u8 *) a;
    const u8 *pb = (const u8 *) b;
    for (sz i = 0; i < n; i++) {
        if (pa[i] != pb[i])
            return false;
    }
    return true;
}

/* Test pipe_alloc creates a valid pipe. */
static i32 selftest_pipe_alloc(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);
    assert(p->readers == 1);
    assert(p->writers == 1);
    assert(pipe_used(p) == 0);

    pipe_close_read(p);
    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_alloc, selftest_pipe_alloc);

/* Test basic write then read. */
static i32 selftest_pipe_write_read(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    const char msg[] = "hello pipe";
    i64 written = pipe_write(p, msg, sizeof(msg));
    assert(written == (i64) sizeof(msg));

    char buf[32];
    i64 got = pipe_read(p, buf, sizeof(buf));
    assert(got == (i64) sizeof(msg));
    assert(pipe_mem_eq(buf, msg, sizeof(msg)));

    pipe_close_read(p);
    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_write_read, selftest_pipe_write_read);

/* Test pipe EOF: close write end, read returns 0. */
static i32 selftest_pipe_eof(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    /* Write some data first. */
    const char msg[] = "data";
    i64 written = pipe_write(p, msg, 4);
    assert(written == 4);

    /* Close write end. */
    pipe_close_write(p);

    /* Read should return the data. */
    char buf[16];
    i64 got = pipe_read(p, buf, sizeof(buf));
    assert(got == 4);
    assert(pipe_mem_eq(buf, msg, 4));

    /* Second read should return 0 (EOF). */
    got = pipe_read(p, buf, sizeof(buf));
    assert(got == 0);

    pipe_close_read(p);
    return 0;
}
DEFINE_SELFTEST(pipe_eof, selftest_pipe_eof);

/* Test pipe EPIPE: close read end, write returns -EPIPE. */
static i32 selftest_pipe_epipe(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    pipe_close_read(p);

    const char msg[] = "doomed";
    i64 written = pipe_write(p, msg, 6);
    assert(written == -(i64) EPIPE);

    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_epipe, selftest_pipe_epipe);

/* Test pipe fills to capacity. */
static i32 selftest_pipe_full(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    /* Fill the pipe completely. */
    u8 wbuf[256];
    memset(wbuf, 0xAB, sizeof(wbuf));
    sz total_written = 0;
    while (total_written < PIPE_BUF_SIZE) {
        sz chunk = PIPE_BUF_SIZE - total_written;
        if (chunk > sizeof(wbuf))
            chunk = sizeof(wbuf);
        i64 w = pipe_write(p, wbuf, chunk);
        assert(w > 0);
        total_written += (sz) w;
    }
    assert(total_written == PIPE_BUF_SIZE);

    /* Read it all back. */
    u8 rbuf[256];
    sz total_read = 0;
    while (total_read < PIPE_BUF_SIZE) {
        sz chunk = PIPE_BUF_SIZE - total_read;
        if (chunk > sizeof(rbuf))
            chunk = sizeof(rbuf);
        i64 r = pipe_read(p, rbuf, chunk);
        assert(r > 0);
        for (sz i = 0; i < (sz) r; i++)
            assert(rbuf[i] == 0xAB);
        total_read += (sz) r;
    }
    assert(total_read == PIPE_BUF_SIZE);

    pipe_close_read(p);
    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_full, selftest_pipe_full);

/* Test multiple writes then multiple reads. */
static i32 selftest_pipe_multi_write(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    /* Three writes. */
    i64 w1 = pipe_write(p, "AAA", 3);
    assert(w1 == 3);
    i64 w2 = pipe_write(p, "BB", 2);
    assert(w2 == 2);
    i64 w3 = pipe_write(p, "C", 1);
    assert(w3 == 1);

    /* Single read gets all 6 bytes. */
    char buf[16];
    i64 got = pipe_read(p, buf, sizeof(buf));
    assert(got == 6);
    assert(pipe_mem_eq(buf, "AAABBC", 6));

    pipe_close_read(p);
    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_multi_write, selftest_pipe_multi_write);

/* Test zero-length read returns immediately. */
static i32 selftest_pipe_zero_len(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    char buf[4];
    i64 r = pipe_read(p, buf, 0);
    assert(r == 0); /* zero-length read returns 0 immediately */

    pipe_close_read(p);
    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_zero_len, selftest_pipe_zero_len);

/* Test FD-level pipe via proc. */
static i32 selftest_pipe_fd_install(void)
{
    struct proc *pr = proc_alloc();
    assert(pr);

    struct pipe *p = pipe_alloc();
    assert(p);

    /* Install read end at FD 3, write end at FD 4. */
    assert(cap_open_pipe(pr, p, true, CAP_RIGHT_READ | CAP_RIGHT_GRANT, 3,
                         true) == 3);
    assert(cap_open_pipe(pr, p, false, CAP_RIGHT_WRITE | CAP_RIGHT_GRANT, 4,
                         true) == 4);

    /* Write via pipe, read via pipe. */
    const char msg[] = "fd-test";
    i64 w = pipe_write(p, msg, 7);
    assert(w == 7);

    char buf[16];
    i64 r = pipe_read(p, buf, sizeof(buf));
    assert(r == 7);
    assert(pipe_mem_eq(buf, msg, 7));

    /* Close both FDs (triggers pipe_close via proc_close_fd). */
    proc_close_fd(pr, 4);
    proc_close_fd(pr, 3);

    proc_free(pr);
    return 0;
}
DEFINE_SELFTEST(pipe_fd_install, selftest_pipe_fd_install);

/* Test wrap-around: write past the buffer boundary and read back. */
static i32 selftest_pipe_wraparound(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);

    /* Fill 3/4 of the buffer, read it all, then write again to wrap. */
    u8 fill[256];
    memset(fill, 0x42, sizeof(fill));

    sz quarter = PIPE_BUF_SIZE / 4;
    for (sz i = 0; i < 3; i++) {
        sz written = 0;
        while (written < quarter) {
            sz chunk = quarter - written;
            if (chunk > sizeof(fill))
                chunk = sizeof(fill);
            i64 w = pipe_write(p, fill, chunk);
            assert(w > 0);
            written += (sz) w;
        }
    }

    /* Read it all to advance head. */
    u8 drain[256];
    sz total_drained = 0;
    while (total_drained < 3 * quarter) {
        i64 r = pipe_read(p, drain, sizeof(drain));
        assert(r > 0);
        total_drained += (sz) r;
    }

    /* Now head is at 3/4.  Write 2 quarters to wrap around. */
    memset(fill, 0x77, sizeof(fill));
    sz written = 0;
    while (written < 2 * quarter) {
        sz chunk = 2 * quarter - written;
        if (chunk > sizeof(fill))
            chunk = sizeof(fill);
        i64 w = pipe_write(p, fill, chunk);
        assert(w > 0);
        written += (sz) w;
    }

    /* Read back the wrapped data. */
    u8 rbuf[256];
    sz total_read = 0;
    while (total_read < 2 * quarter) {
        i64 r = pipe_read(p, rbuf, sizeof(rbuf));
        assert(r > 0);
        for (sz i = 0; i < (sz) r; i++)
            assert(rbuf[i] == 0x77);
        total_read += (sz) r;
    }

    pipe_close_read(p);
    pipe_close_write(p);
    return 0;
}
DEFINE_SELFTEST(pipe_wraparound, selftest_pipe_wraparound);

/* Test dup refcount: closing original write FD doesn't signal EOF if a dup'd
 * copy still exists (i.e., writers refcount is accurate).
 */
static i32 selftest_pipe_dup_refcount(void)
{
    struct pipe *p = pipe_alloc();
    assert(p);
    assert(p->readers == 1);
    assert(p->writers == 1);

    /* Simulate dup of write end: bump writers. */
    u64 flags = spin_lock_irqsave(&p->lock);
    p->writers++;
    spin_unlock_irqrestore(&p->lock, flags);
    assert(p->writers == 2);

    /* Close one writer (the "original"). */
    pipe_close_write(p);
    assert(p->writers == 1);

    /* Pipe should NOT be dead: reader should still be able to receive data from
     * the remaining writer.
     */
    const char msg[] = "dup-ok";
    i64 w = pipe_write(p, msg, 6);
    assert(w == 6);

    char buf[16];
    i64 r = pipe_read(p, buf, sizeof(buf));
    assert(r == 6);
    assert(pipe_mem_eq(buf, msg, 6));

    /* Close remaining writer -> EOF. */
    pipe_close_write(p);

    r = pipe_read(p, buf, sizeof(buf));
    assert(r == 0); /* EOF */

    pipe_close_read(p);
    return 0;
}
DEFINE_SELFTEST(pipe_dup_refcount, selftest_pipe_dup_refcount);

/* A pipe costs one page for its 4 KiB ring plus a small header, not the
 * two-page buddy block a header-plus-ring struct rounds up to. The first pipe
 * warms any header cache. Measure a batch after it, so a single header-page
 * refill inside the batch cannot be mistaken for a two-page pipe.
 */
#define PIPE_FOOTPRINT_BATCH 8
static i32 selftest_pipe_footprint(void)
{
    struct pipe *warm = pipe_alloc();
    SELFTEST_ASSERT(warm, 1);
    struct pipe *batch[PIPE_FOOTPRINT_BATCH];
    sz before = kvalloc_stats_get().free_pages;
    sz got = 0;
    for (; got < PIPE_FOOTPRINT_BATCH; got++) {
        batch[got] = pipe_alloc();
        if (!batch[got])
            break;
    }
    sz after = kvalloc_stats_get().free_pages;

    for (sz i = 0; i < got; i++) {
        pipe_close_read(batch[i]);
        pipe_close_write(batch[i]);
    }
    pipe_close_read(warm);
    pipe_close_write(warm);

    SELFTEST_ASSERT(got == PIPE_FOOTPRINT_BATCH, 2);
    /* One ring page per pipe, plus at most one header-cache refill page. */
    SELFTEST_ASSERT(before - after <=
                        PIPE_FOOTPRINT_BATCH * (PIPE_BUF_SIZE / PAGE_SIZE) + 1,
                    3);
    return 0;
}
DEFINE_SELFTEST(pipe_footprint, selftest_pipe_footprint);

/* Close the two ends of one pipe from two harts at once, many times. The reader
 * close wakes the writer waitqueue; before the wake moved under p->lock, the
 * writer close on the other hart could free the pipe between that close's
 * unlock and its wake. Debug builds poison freed headers, so a late wake spins
 * on a poisoned lock or follows poisoned list pointers.
 */
#define PIPE_CLOSE_RACE_ITERS 10000
static struct pipe *volatile pipe_race_slot;
static volatile i32 pipe_race_seq;
static volatile i32 pipe_race_ack;
static volatile bool pipe_race_stop;
static volatile bool pipe_race_exited;

/* Spin until *v reaches target, yielding now and then so a peer on the same
 * hart still runs.
 *
 * Returns false after about two seconds.
 */
static bool pipe_race_wait(volatile i32 *v, i32 target)
{
    u64 deadline = time_rdtime() + time_ms_to_ticks(2000);
    for (u32 spins = 0; __atomic_load_n(v, __ATOMIC_ACQUIRE) < target;
         spins++) {
        if ((spins & 0xff) == 0xff)
            sched_yield_trap();
        if (time_rdtime() > deadline)
            return false;
    }
    return true;
}

static void pipe_race_closer(void *ctx __unused)
{
    i32 done = 0;
    while (!__atomic_load_n(&pipe_race_stop, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&pipe_race_seq, __ATOMIC_ACQUIRE) <= done)
            continue;
        pipe_close_write(pipe_race_slot);
        __atomic_store_n(&pipe_race_ack, ++done, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&pipe_race_exited, true, __ATOMIC_RELEASE);
}

static i32 selftest_pipe_close_race(void)
{
    if (nr_cpus_online < 2)
        return 0; /* the race needs a second hart */

    /* Warm the header cache so the page count below compares like with like. */
    struct pipe *warm = pipe_alloc();
    SELFTEST_ASSERT(warm, 1);
    pipe_close_read(warm);
    pipe_close_write(warm);

    pipe_race_slot = NULL;
    pipe_race_seq = 0;
    pipe_race_ack = 0;
    pipe_race_stop = false;
    pipe_race_exited = false;

    /* Pin the closer away from this hart, at NORMAL: it busy-waits, and the
     * selftest main task runs at IDLE.
     */
    struct result r = sched_create_task_pinned(
        pipe_race_closer, NULL, SCHED_PRIO_NORMAL, get_cpuid() == 0 ? 1 : 0);
    SELFTEST_ASSERT(!r.is_error, 2);
    /* Count pages while the closer is alive, so its stack is in both counts. */
    sz before = kvalloc_stats_get().free_pages;

    i32 rc = 0;
    for (i32 i = 0; i < PIPE_CLOSE_RACE_ITERS; i++) {
        struct pipe *p = pipe_alloc();
        if (!p) {
            rc = 3;
            break;
        }
        pipe_race_slot = p;
        __atomic_store_n(&pipe_race_seq, i + 1, __ATOMIC_RELEASE);
        pipe_close_read(p);
        if (!pipe_race_wait(&pipe_race_ack, i + 1)) {
            rc = 4;
            break;
        }
    }

    sz after = kvalloc_stats_get().free_pages;
    __atomic_store_n(&pipe_race_stop, true, __ATOMIC_RELEASE);
    SELFTEST_ASSERT(!selftest_poll_flag(&pipe_race_exited, 40, 50), 5);
    /* After a timeout the closer never took the last pipe's write end. */
    if (__atomic_load_n(&pipe_race_ack, __ATOMIC_ACQUIRE) <
        __atomic_load_n(&pipe_race_seq, __ATOMIC_ACQUIRE))
        pipe_close_write(pipe_race_slot);
    SELFTEST_ASSERT(rc == 0, rc);
    SELFTEST_ASSERT(after == before, 6);
    return 0;
}
DEFINE_SELFTEST(pipe_close_race, selftest_pipe_close_race);

/* The last writer's close wakes a reader blocked on another hart with EOF. */
static struct pipe *volatile pipe_eof_wake_pipe;
static volatile bool pipe_eof_wake_started;
static volatile bool pipe_eof_wake_done;
static volatile i64 pipe_eof_wake_rc;

static void pipe_eof_wake_reader(void *ctx __unused)
{
    byte c;
    __atomic_store_n(&pipe_eof_wake_started, true, __ATOMIC_RELEASE);
    pipe_eof_wake_rc = pipe_read(pipe_eof_wake_pipe, &c, 1);
    __atomic_store_n(&pipe_eof_wake_done, true, __ATOMIC_RELEASE);
}

static i32 selftest_pipe_close_wakes_blocked_reader(void)
{
    if (nr_cpus_online < 2)
        return 0;

    struct pipe *p = pipe_alloc();
    SELFTEST_ASSERT(p, 1);
    pipe_eof_wake_pipe = p;
    pipe_eof_wake_started = false;
    pipe_eof_wake_done = false;
    pipe_eof_wake_rc = -1;

    struct result r =
        sched_create_task_pinned(pipe_eof_wake_reader, NULL, SCHED_PRIO_NORMAL,
                                 get_cpuid() == 0 ? 1 : 0);
    SELFTEST_ASSERT(!r.is_error, 2);
    SELFTEST_ASSERT(!selftest_poll_flag(&pipe_eof_wake_started, 40, 50), 3);
    sleep_ms(time_ms_new(20)); /* let it block in pipe_read */
    SELFTEST_ASSERT(!pipe_eof_wake_done, 4);

    pipe_close_write(p);
    SELFTEST_ASSERT(!selftest_poll_flag(&pipe_eof_wake_done, 40, 50), 5);
    SELFTEST_ASSERT(pipe_eof_wake_rc == 0, 6);
    pipe_close_read(p);
    return 0;
}
DEFINE_SELFTEST(pipe_close_wakes_blocked_reader,
                selftest_pipe_close_wakes_blocked_reader);
