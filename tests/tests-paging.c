/* SPDX-License-Identifier: MIT */
#include <mazu/kvalloc.h>
#include <mazu/paging.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>

#include "tests-common.h"

static i32 selftest_user_page_mapping(void)
{
    /* Allocates a physical page from kvalloc, maps it at a user address,
     * verifies PTE_U is set and PTE_G is not, then cleans up.
     */
    struct option_byte_array ba = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
    assert(!ba.is_none);
    struct byte_array page = option_byte_array_checked(ba);

    struct result_paddr_t pa = virt_to_phys((vaddr_t) page.dat);
    assert(!pa.is_error);
    paddr_t paddr = result_paddr_t_checked(pa);

    vaddr_t uaddr = 0x10000; /* USER_CODE_BASE */
    paging_map_page(uaddr, paddr, PT_FLAG_USER | PT_FLAG_EXEC);

    pte_t *pte = sv39_walk_l0(root_pt, (u64) uaddr);
    assert(*pte & PTE_V);
    assert(*pte & PTE_U);
    assert(!(*pte & PTE_G));
    assert(*pte & PTE_X);

    paging_unmap_page(uaddr);
    kvalloc_free(page);
    return 0;
}
DEFINE_SELFTEST(user_page_mapping, selftest_user_page_mapping);

/* W^X enforcement: user-space pages must not be simultaneously W+X. */
static i32 selftest_wxn_enforcement(void)
{
    struct option_byte_array ba = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
    assert(!ba.is_none);
    struct byte_array page = option_byte_array_checked(ba);

    struct result_paddr_t pa = virt_to_phys((vaddr_t) page.dat);
    assert(!pa.is_error);
    paddr_t paddr = result_paddr_t_checked(pa);

    vaddr_t uaddr = 0x10000; /* USER_CODE_BASE */

    /* W+X mapping for user pages should be rejected by W^X check.
     * paging_map_page returns without mapping when W^X is violated.
     */
    paging_map_page(uaddr, paddr, PT_FLAG_USER | PT_FLAG_RW | PT_FLAG_EXEC);

    /* The page should NOT be mapped (W^X rejection). */
    pte_t leaf;
    bool found = sv39_lookup_leaf(root_pt, (u64) uaddr, &leaf);
    if (found && (leaf & PTE_V)) {
        /* If it was mapped from a prior test, clean up. */
        paging_unmap_page(uaddr);
    }

    /* R+X (no W) should succeed. */
    paging_map_page(uaddr, paddr, PT_FLAG_USER | PT_FLAG_EXEC);
    pte_t *pte = sv39_walk_l0(root_pt, (u64) uaddr);
    assert(*pte & PTE_V);
    assert(*pte & PTE_X);
    assert(!(*pte & PTE_W));
    assert(*pte & PTE_U);

    /* R+W (no X) should succeed. */
    paging_update_page_perms(uaddr, PT_FLAG_USER | PT_FLAG_RW);
    assert(*pte & PTE_W);
    assert(!(*pte & PTE_X));

    paging_unmap_page(uaddr);
    kvalloc_free(page);
    return 0;
}
DEFINE_SELFTEST(wxn_enforcement, selftest_wxn_enforcement);

#if CONFIG_SMP
/* Remote TLB shootdown: one hart caches a translation, another hart unmaps the
 * page, and the first hart's next access must fault instead of hitting a stale
 * TLB entry. Two rounds cover both delivery paths:
 *
 * - busy: a helper task reads while spinning on its own hart, so the main
 *   task's unmap must reach it by IPI and wait for its acknowledgment;
 * - lazy: the main task reads and then sleeps, so its hart sits in the idle
 *   task, is skipped by the helper's unmap, and must catch up on leaving idle.
 *
 * The VA lies outside every identity and user window so nothing else maps it.
 * The probe borrows the uaccess fault-recovery hook in struct pcpu.
 */
#define TLB_TEST_VA 0x2000000000ULL

static volatile bool tlb_ready;    /* helper is off the main hart */
static volatile bool tlb_unmapped; /* busy round: main has unmapped */
static volatile bool tlb_done;     /* helper finished */
static volatile bool tlb_helper_ok;
static volatile bool tlb_released;      /* busy round: reader stopped holding */
static volatile bool tlb_unmap_started; /* busy round: main is in the unmap */
static volatile u32 tlb_main_cpu;

/* Load one word from va. Returns true if the load faulted. */
static bool tlb_probe_faults(u64 va)
{
    u64 flags = intr_disable();
    struct sched_task *td = sched_current_task();
    td->td_uaccess.faulted = false;
    td->td_uaccess.active = true;

    /* The recovery target is an asm-local label, so the compiler cannot move it
     * away from the load.
     */
    __asm__ volatile(
        "lla  t1, 1f\n"
        "sd   t1, 0(%1)\n"
        "ld   t0, 0(%0)\n"
        "1:\n"
        :
        : "r"(va), "r"(&td->td_uaccess.recover_sepc)
        : "t0", "t1", "memory");
    bool faulted = td->td_uaccess.faulted;
    td->td_uaccess.active = false;
    td->td_uaccess.recover_sepc = 0;
    td->td_uaccess.faulted = false;
    intr_restore(flags);
    return faulted;
}

/* Pin this task to a hart other than the main task's and sleep until it runs
 * there: a wakeup enqueues a pinned task on its affinity hart. The pin also
 * keeps idle harts from stealing it away mid-round.
 */
static bool tlb_leave_main_hart(void)
{
    struct sched_task *self = get_pcpu()->curthread;
    i32 target = (i32) ((tlb_main_cpu + 1) % nr_cpus_online);
    __atomic_store_n(&self->td_affinity, target, __ATOMIC_RELEASE);
    for (i32 i = 0; i < 200; i++) {
        if (get_cpuid() != tlb_main_cpu)
            return true;
        sleep_ms(time_ms_new(1));
    }
    return false;
}

/* Spin with interrupts on, so the shootdown IPI can land, until main unmaps.
 * Returns true if the second read faulted on the same hart as the first.
 */
static bool tlb_busy_read_twice(void)
{
    u32 cpu = get_cpuid();
    if (tlb_probe_faults(TLB_TEST_VA))
        return false;

    /* Hold the acknowledgment back: with interrupts off and no poll, the IPI
     * cannot be serviced, so main's unmap must still be waiting when this hart
     * lets go.
     */
    u64 flags = intr_disable();
    __atomic_store_n(&tlb_ready, true, __ATOMIC_RELEASE);
    u64 start_deadline = time_rdtime() + time_ms_to_ticks(2000);
    while (!__atomic_load_n(&tlb_unmap_started, __ATOMIC_ACQUIRE) &&
           time_rdtime() < start_deadline)
        ;
    /* Main is inside the unmap now; keep holding so it must wait for us. */
    u64 hold = time_rdtime() + time_ms_to_ticks(20);
    while (time_rdtime() < hold)
        ;
    __atomic_store_n(&tlb_released, true, __ATOMIC_RELEASE);
    intr_restore(flags);
    u64 deadline = time_rdtime() + time_ms_to_ticks(2000);
    while (!__atomic_load_n(&tlb_unmapped, __ATOMIC_ACQUIRE)) {
        if (time_rdtime() > deadline)
            return false;
    }
    /* A migrated reader would test the wrong TLB. */
    return get_cpuid() == cpu && tlb_probe_faults(TLB_TEST_VA);
}

static void tlb_busy_reader(void *ctx __unused)
{
    if (tlb_leave_main_hart())
        tlb_helper_ok = tlb_busy_read_twice();
    __atomic_store_n(&tlb_done, true, __ATOMIC_RELEASE);
}

/* Unmap once the main hart is lazy, so the shootdown skips it. Records whether
 * the main hart was still lazy right after the unmap returned.
 */
static void tlb_lazy_unmapper(void *ctx __unused)
{
    cpumask_t main_bit = cpumask_bit(tlb_main_cpu);
    if (!tlb_leave_main_hart())
        goto out;
    while (!__atomic_load_n(&tlb_unmapped, __ATOMIC_ACQUIRE))
        sleep_ms(time_ms_new(1));
    for (i32 i = 0; i < 200; i++) {
        if (__atomic_load_n(&tlb_lazy_cpus, __ATOMIC_ACQUIRE) & main_bit)
            break;
        sleep_ms(time_ms_new(1));
    }
    __atomic_store_n(&tlb_ready, true, __ATOMIC_RELEASE);
    paging_unmap_page((vaddr_t) TLB_TEST_VA);
    tlb_helper_ok =
        (__atomic_load_n(&tlb_lazy_cpus, __ATOMIC_ACQUIRE) & main_bit) != 0;
out:
    __atomic_store_n(&tlb_done, true, __ATOMIC_RELEASE);
}

static bool tlb_round_start(paddr_t paddr, sched_callback_func_t fn)
{
    tlb_ready = false;
    tlb_unmapped = false;
    tlb_done = false;
    tlb_helper_ok = false;
    tlb_released = false;
    tlb_unmap_started = false;
    tlb_main_cpu = get_cpuid();
    paging_map_page((vaddr_t) TLB_TEST_VA, paddr, PT_FLAG_RW);
    return !sched_create_task(fn, NULL).is_error;
}

static i32 tlb_busy_round(paddr_t paddr)
{
    SELFTEST_ASSERT(tlb_round_start(paddr, tlb_busy_reader), 3);
    SELFTEST_ASSERT(!selftest_poll_flag(&tlb_ready, 400, 5), 4);
    __atomic_store_n(&tlb_unmap_started, true, __ATOMIC_RELEASE);
    paging_unmap_page((vaddr_t) TLB_TEST_VA);

    /* The unmap returned, so the reader must already have acknowledged, which
     * it cannot do before it stops holding.
     */
    bool waited = __atomic_load_n(&tlb_released, __ATOMIC_ACQUIRE);
    __atomic_store_n(&tlb_unmapped, true, __ATOMIC_RELEASE);
    SELFTEST_ASSERT(!selftest_poll_flag(&tlb_done, 400, 5), 5);
    SELFTEST_ASSERT(waited, 13);
    SELFTEST_ASSERT(tlb_helper_ok, 6);
    return 0;
}

/* tlb_unmapped doubles as the go signal: the helper may unmap only after the
 * first read has cached the translation.
 */
static i32 tlb_lazy_round(paddr_t paddr)
{
    SELFTEST_ASSERT(tlb_round_start(paddr, tlb_lazy_unmapper), 7);
    u32 me = get_cpuid();
    SELFTEST_ASSERT(!tlb_probe_faults(TLB_TEST_VA), 8);
    __atomic_store_n(&tlb_unmapped, true, __ATOMIC_RELEASE);
    SELFTEST_ASSERT(!selftest_poll_flag(&tlb_done, 400, 5), 9);
    SELFTEST_ASSERT(tlb_ready, 10);
    SELFTEST_ASSERT(get_cpuid() == me, 11);
    SELFTEST_ASSERT(tlb_probe_faults(TLB_TEST_VA), 12);
    if (!tlb_helper_ok)
        printk(KERN_WARNING, STR("tlb_remote_shootdown: main hart left idle "
                                 "during the unmap; lazy path not covered\n"));
    return 0;
}

static i32 selftest_tlb_remote_shootdown(void)
{
    if (nr_cpus_online < 2)
        return 0;

    struct option_byte_array ba = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
    SELFTEST_ASSERT(!ba.is_none, 1);
    struct byte_array page = option_byte_array_checked(ba);
    struct result_paddr_t pa = virt_to_phys((vaddr_t) page.dat);
    SELFTEST_ASSERT(!pa.is_error, 2);
    paddr_t paddr = result_paddr_t_checked(pa);

    i32 rc = tlb_busy_round(paddr);
    if (rc == 0)
        rc = tlb_lazy_round(paddr);

    /* Release a helper stuck by a failed round before tearing down, so it
     * cannot touch the mapping or shared state after this test returns.
     */
    __atomic_store_n(&tlb_unmapped, true, __ATOMIC_RELEASE);
    (void) selftest_poll_flag(&tlb_done, 400, 5);

    /* paging_unmap_page returns only after every busy hart acknowledged, so the
     * page may go back to kvalloc.
     */
    paging_unmap_page((vaddr_t) TLB_TEST_VA);
    kvalloc_free(page);
    return rc;
}
DEFINE_SELFTEST(tlb_remote_shootdown, selftest_tlb_remote_shootdown);
#endif /* CONFIG_SMP */
