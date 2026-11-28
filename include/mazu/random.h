/* SPDX-License-Identifier: MIT */
/*
 * Kernel random number generator (ChaCha20, fast key erasure).
 *
 * random_init_early() seeds the generator from boot timing jitter and the
 * device tree blob (which carries QEMU's /chosen/rng-seed). It runs before the
 * stack canary is set, so the canary can come from random_u64().
 *
 * random_add_event() stirs cheap timing samples from IRQ and packet paths into
 * per-hart accumulators. It takes no lock and is safe in trap context.
 *
 * random_bytes() and random_u64() take a leaf spinlock with interrupts off for
 * one ChaCha20 block. They may be called from any context, including with other
 * locks held, since they acquire no other lock.
 */

#ifndef MAZU_RANDOM_H
#define MAZU_RANDOM_H

#include <mazu/base.h>
#include <mazu/byte.h>

/* Seed the generator. Called once from kernel_init() before stack_chk_init().
 * Must not depend on the timer, the allocator, or printk.
 */
void random_init_early(void);

/* Fill 'out' with random bytes. */
void random_bytes(struct byte_array out);

/* Return 64 random bits. */
u64 random_u64(void);

/* Stir a timing sample, tagged with 'tag', into this hart's accumulator. */
void random_add_event(u64 tag);

/* SipHash-2-4 of 'data' under a secret boot-time key. Stable for the life of
 * the kernel, so equal inputs hash equally. For RFC 6528 ISNs and salting.
 */
u64 random_keyed_hash(struct byte_view data);

#endif /* MAZU_RANDOM_H */
