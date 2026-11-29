/* SPDX-License-Identifier: MIT */
/*
 * Sequence counter for data that is read far more often than it changes.
 *
 * Writers serialize among themselves (by a lock the caller holds, with
 * interrupts off so a reader on the same hart cannot run in the middle) and
 * bracket each change with seqcount_write_begin / seqcount_write_end. The count
 * is odd while a change is in progress. Readers never block a writer:
 *
 *     u32 seq;
 *     do {
 *         seq = seqcount_read_begin(&s);
 *         ...read the protected fields with relaxed atomic loads...
 *     } while (seqcount_read_retry(&s, seq));
 *
 * A reader acts on what it read only once seqcount_read_retry says no writer
 * was inside or finished one in between. The protected fields must still be
 * read and written with atomic accesses, so the reads are not C data races.
 */

#ifndef MAZU_SEQCOUNT_H
#define MAZU_SEQCOUNT_H

#include <mazu/barrier.h>
#include <mazu/base.h>

typedef struct {
    u32 seq;
} seqcount_t;

/* Wait out a change in progress and return the even count to check against. */
static inline u32 seqcount_read_begin(const seqcount_t *s)
{
    u32 seq;
    while ((seq = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE)) & 1)
        ;
    return seq;
}

/* Whether the reads since seqcount_read_begin returned seq may be torn. */
static inline bool seqcount_read_retry(const seqcount_t *s, u32 seq)
{
    smp_rmb();
    return __atomic_load_n(&s->seq, __ATOMIC_RELAXED) != seq;
}

static inline void seqcount_write_begin(seqcount_t *s)
{
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELAXED);
    smp_wmb();
}

static inline void seqcount_write_end(seqcount_t *s)
{
    smp_wmb();
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELAXED);
}

#endif /* MAZU_SEQCOUNT_H */
