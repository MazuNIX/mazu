/* SPDX-License-Identifier: MIT */
/*
 * CPU mask API for IPI targeting and CPU set management.
 *
 * cpumask_t is a u64 bitmask -- bit N represents logical CPU N. Enforced by
 * static_assert(MAX_CPUS <= 64).
 *
 * The global mask of active CPUs is updated atomically as harts come online.
 * ipi_send_mask() converts a logical CPU mask to a physical hart mask for a
 * single batched SBI ecall.
 */

#ifndef MAZU_CPUMASK_H
#define MAZU_CPUMASK_H

#include <mazu/assert.h>
#include <mazu/base.h>
#include <mazu/pcpu.h>

typedef u64 cpumask_t;

static_assert(MAX_CPUS <= 64, "cpumask_t is u64; MAX_CPUS must be <= 64");

#define CPUMASK_NONE ((cpumask_t) 0)

/* Return the single-bit mask for cpu, or 0 if cpu is out of range. DEBUG_ASSERT
 * catches logical errors in debug builds; the runtime guard prevents undefined
 * behavior from shifting by >= 64.
 */
static inline cpumask_t cpumask_bit(u32 cpu)
{
    DEBUG_ASSERT(cpu < MAX_CPUS);
    if (cpu >= 64)
        return 0;
    return (cpumask_t) 1 << cpu;
}

static inline cpumask_t cpumask_andnot(cpumask_t a, cpumask_t b)
{
    return a & ~b;
}

/* Return index of lowest set bit, or MAX_CPUS if empty. */
static inline u32 cpumask_first(cpumask_t m)
{
    if (m == 0)
        return MAX_CPUS;
    return (u32) __builtin_ctzll(m);
}

/* Return next set bit after prev, or MAX_CPUS if none. */
static inline u32 cpumask_next(cpumask_t m, u32 prev)
{
    if (prev >= 63)
        return MAX_CPUS;
    m &= ~(((cpumask_t) 1 << (prev + 1)) - 1);
    return cpumask_first(m);
}

#define cpumask_for_each(mask, cpu)                     \
    for ((cpu) = cpumask_first(mask); (cpu) < MAX_CPUS; \
         (cpu) = cpumask_next((mask), (cpu)))

/* Global CPU state: active_cpus gains a hart's bit as it comes online. It is
 * accessed only through __atomic_* builtins.
 */
struct mp_state {
    cpumask_t active_cpus;
};

extern struct mp_state mp_state;

static inline void mp_set_cpu_active(u32 cpu)
{
    cpumask_t bit = cpumask_bit(cpu);
    if (bit)
        __atomic_fetch_or(&mp_state.active_cpus, bit, __ATOMIC_RELEASE);
}

static inline cpumask_t mp_get_active_cpus(void)
{
    return __atomic_load_n(&mp_state.active_cpus, __ATOMIC_ACQUIRE);
}

#endif /* MAZU_CPUMASK_H */
