/* SPDX-License-Identifier: MIT */
#include <mazu/kvalloc.h>
#include <mazu/paging.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>
#include <mazu/uaccess.h>

#include "tests-common.h"

/* L0 PTE for a mapped test address, without creating tables. */
static pte_t *pt_test_pte(vaddr_t va)
{
    pte_t *pte;
    assert(!sv39_walk_l0(root_pt, (u64) va, false, &pte).is_error);
    assert(pte);
    return pte;
}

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

    vaddr_t uaddr = USER_CODE_BASE;
    assert(
        !paging_map_page(uaddr, paddr, PT_FLAG_USER | PT_FLAG_EXEC).is_error);

    pte_t *pte = pt_test_pte(uaddr);
    assert(*pte & PTE_V);
    assert(*pte & PTE_U);
    assert(!(*pte & PTE_G));
    assert(*pte & PTE_X);

    assert(!paging_unmap_page(uaddr).is_error);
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

    vaddr_t uaddr = USER_CODE_BASE;

    /* Start from an unmapped address, so the check below proves that a rejected
     * W+X request installs nothing.
     */
    (void) paging_unmap_page(uaddr);
    pte_t leaf;
    assert(!sv39_lookup_leaf(root_pt, (u64) uaddr, &leaf) || !(leaf & PTE_V));

    /* W+X mapping for user pages should be rejected by W^X check, with EINVAL
     * and without mapping anything.
     */
    struct result wx =
        paging_map_page(uaddr, paddr, PT_FLAG_USER | PT_FLAG_RW | PT_FLAG_EXEC);
    assert(wx.is_error && wx.code == EINVAL);
    bool found = sv39_lookup_leaf(root_pt, (u64) uaddr, &leaf);
    assert(!found || !(leaf & PTE_V));

    /* R+X (no W) should succeed. */
    assert(
        !paging_map_page(uaddr, paddr, PT_FLAG_USER | PT_FLAG_EXEC).is_error);
    pte_t *pte = pt_test_pte(uaddr);
    assert(*pte & PTE_V);
    assert(*pte & PTE_X);
    assert(!(*pte & PTE_W));
    assert(*pte & PTE_U);

    /* R+W (no X) should succeed. */
    paging_update_page_perms(uaddr, PT_FLAG_USER | PT_FLAG_RW);
    assert(*pte & PTE_W);
    assert(!(*pte & PTE_X));

    assert(!paging_unmap_page(uaddr).is_error);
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
    if (paging_map_page((vaddr_t) TLB_TEST_VA, paddr, PT_FLAG_RW).is_error)
        return false;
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
    SELFTEST_ASSERT(!paging_unmap_page((vaddr_t) TLB_TEST_VA).is_error, 14);
    kvalloc_free(page);
    return rc;
}
DEFINE_SELFTEST(tlb_remote_shootdown, selftest_tlb_remote_shootdown);
#endif /* CONFIG_SMP */

/* Unmapping an address that has no tables must not allocate any. */
static i32 selftest_pt_unmap_no_alloc(void)
{
    sz before = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);
    /* vpn2 = 255 is outside every identity, user, and test window. */
    SELFTEST_ASSERT(!paging_unmap_page((vaddr_t) 0x3fc0000000ULL).is_error, 1);
    SELFTEST_ASSERT(__atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED) == before,
                    2);
    return 0;
}
DEFINE_SELFTEST(pt_unmap_no_alloc, selftest_pt_unmap_no_alloc);


/* Create and destroy 100 kernel tasks whose stacks fall in distinct 2 MiB
 * regions. Before each task, task-sized fillers are allocated until the next
 * block of that size lands in a new region; that block is freed so the task
 * takes it. Each task records its guard address, and the test counts how many
 * distinct regions the guards actually spanned. Every new region shatters a
 * superpage for the guard hole, far past the old 32-page pool.
 */
#define PT_TASKS 100

static u64 pt_task_guard[PT_TASKS];
static volatile bool pt_task_release;
static volatile i32 pt_task_started;
static volatile i32 pt_task_finished;
static byte *pt_filler_head; /* fillers chained through their first word */

static void pt_task_cb(void *ctx)
{
    sz idx = (sz) (uptr) ctx;
    pt_task_guard[idx] = (u64) (uptr) get_pcpu()->curthread->guard;
    __atomic_add_fetch(&pt_task_started, 1, __ATOMIC_RELEASE);
    /* Rare wakeups: the main task runs at idle priority. */
    while (!__atomic_load_n(&pt_task_release, __ATOMIC_ACQUIRE))
        sleep_ms(time_ms_new(100));
    __atomic_add_fetch(&pt_task_finished, 1, __ATOMIC_RELEASE);
}

static u64 pt_guard_region(byte *task_mem)
{
    return ALIGN_DOWN(
        (u64) (uptr) task_mem + offsetof(struct sched_task, guard),
        SV39_SUPERPAGE);
}

/* Allocate fillers until a task-sized block would put the guard outside every
 * region in [0, n).
 *
 * Returns false if memory runs out first.
 */
static bool pt_fill_to_new_region(sz n)
{
    for (i32 tries = 0; tries < 1024; tries++) {
        struct option_byte_array ba = kvalloc_alloc(sizeof(struct sched_task),
                                                    alignof(struct sched_task));
        if (ba.is_none)
            return false;
        byte *mem = option_byte_array_checked(ba).dat;
        u64 r = pt_guard_region(mem);
        bool seen = false;
        for (sz j = 0; j < n && !seen; j++)
            seen = ALIGN_DOWN(pt_task_guard[j], SV39_SUPERPAGE) == r;
        if (!seen) {
            kvalloc_free(option_byte_array_checked(ba));
            return true;
        }
        *(byte **) mem = pt_filler_head;
        pt_filler_head = mem;
    }
    return false;
}

static void pt_free_fillers(void)
{
    while (pt_filler_head) {
        byte *mem = pt_filler_head;
        pt_filler_head = *(byte **) mem;
        kvalloc_free(byte_array_new(mem, sizeof(struct sched_task)));
    }
}

static sz pt_task_distinct_regions(sz n)
{
    sz distinct = 0;
    for (sz i = 0; i < n; i++) {
        u64 r = ALIGN_DOWN(pt_task_guard[i], SV39_SUPERPAGE);
        bool seen = false;
        for (sz j = 0; j < i && !seen; j++)
            seen = ALIGN_DOWN(pt_task_guard[j], SV39_SUPERPAGE) == r;
        distinct += !seen;
    }
    return distinct;
}

/* Number of recorded guards that are mapped again, i.e. whose task has been
 * finalized.
 */
static sz pt_task_guards_mapped(sz n)
{
    sz mapped = 0;
    for (sz i = 0; i < n; i++) {
        pte_t leaf;
        mapped += sv39_lookup_leaf(root_pt, pt_task_guard[i], &leaf);
    }
    return mapped;
}

static i32 selftest_pt_task_regions(void)
{
    pt_task_release = false;
    pt_task_started = 0;
    pt_task_finished = 0;
    pt_filler_head = NULL;
    sz before = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);

    sz n = 0;
    i32 rc = 0;
    for (; n < PT_TASKS; n++) {
        pt_task_guard[n] = 0;
        if (!pt_fill_to_new_region(n) ||
            sched_create_task(pt_task_cb, (void *) (uptr) n).is_error)
            break;
        /* The guard address is known once the task has run. */
        if (selftest_poll_count(&pt_task_started, (i32) n + 1, 400, 1)) {
            n++;
            break;
        }
    }
    if (n != PT_TASKS || pt_task_started != (i32) n)
        rc = 1;
    sz distinct = pt_task_distinct_regions(n);
    sz peak = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);

    /* Destroy: release the tasks and wait until they have been reaped, which
     * sched_task_finalize_free makes visible by mapping the guard page back
     * before the memory returns to kvalloc. Each hart parks its most recent
     * dead task in a one-slot deferred-free queue until the next exit there, so
     * up to one task per hart may still be pending.
     */
    __atomic_store_n(&pt_task_release, true, __ATOMIC_RELEASE);
    if (selftest_poll_count(&pt_task_finished, pt_task_started, 400, 5) && !rc)
        rc = 2;
    bool reaped = false;
    for (i32 i = 0; i < 400 && !reaped; i++) {
        reaped = pt_task_guards_mapped(n) + nr_cpus_online >= n;
        if (!reaped)
            sleep_ms(time_ms_new(5));
    }
    if (!reaped && !rc)
        rc = 3;
    sz after = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);
    pt_free_fillers();
    SELFTEST_ASSERT(rc == 0, rc);

    /* Every stack must have landed in its own region, or the test proves less
     * than it claims about pool pressure.
     */
    SELFTEST_ASSERT(distinct == PT_TASKS, 4);

    /* Bounded: at most one new L0 per region the stacks touched, and tearing
     * the tasks down allocates nothing.
     */
    SELFTEST_ASSERT(peak - before <= distinct, 5);
    SELFTEST_ASSERT(after == peak, 6);
    return 0;
}
DEFINE_SELFTEST(pt_task_regions, selftest_pt_task_regions);

/* Page-table pool pressure: punch one guard-style hole in each of 100 distinct
 * 2 MiB regions, as task stacks spread across the heap would. Each hole
 * shatters a superpage and needs its own L0 table, three times the size of the
 * boot pool. Usage must grow by at most one table per region, and a second pass
 * over the same regions must not grow it at all. Defined after pt_task_regions
 * so that test does its own shattering.
 */
#define PT_GATE_REGIONS 100

static struct byte_array pt_gate_blocks[PT_GATE_REGIONS];

static i32 pt_gate_punch_holes(sz n)
{
    for (sz i = 0; i < n; i++) {
        /* Disjoint 2 MiB blocks start in distinct 2 MiB regions. */
        vaddr_t va = (vaddr_t) pt_gate_blocks[i].dat;
        SELFTEST_ASSERT(!paging_unmap_page(va).is_error, 2);
        SELFTEST_ASSERT(!paging_map_page(va, (paddr_t) va, PT_FLAG_RW).is_error,
                        3);
    }
    return 0;
}

static i32 selftest_pt_pool_distinct_regions(void)
{
    sz n = 0;
    for (; n < PT_GATE_REGIONS; n++) {
        struct option_byte_array ba = kvalloc_alloc(SV39_SUPERPAGE, PAGE_SIZE);
        if (ba.is_none)
            break;
        pt_gate_blocks[n] = option_byte_array_checked(ba);
    }

    sz before = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);
    i32 rc = n == PT_GATE_REGIONS ? pt_gate_punch_holes(n) : 1;
    sz after_first = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);
    if (rc == 0)
        rc = pt_gate_punch_holes(n);
    sz after_second = __atomic_load_n(&pt_pages_used, __ATOMIC_RELAXED);

    for (sz i = 0; i < n; i++)
        kvalloc_free(pt_gate_blocks[i]);
    SELFTEST_ASSERT(rc == 0, rc);
    SELFTEST_ASSERT(after_first - before <= PT_GATE_REGIONS, 4);
    SELFTEST_ASSERT(after_second == after_first, 5);
    return 0;
}
DEFINE_SELFTEST(pt_pool_distinct_regions, selftest_pt_pool_distinct_regions);

/* W^X for the kernel image: text must not be writable, rodata must be neither
 * writable nor executable, and data must not be executable.
 */
static const u8 kimage_rodata_probe[32] = {1};
static u64 kimage_data_probe = 1;

static i32 selftest_kernel_image_wx(void)
{
    pte_t leaf;
    SELFTEST_ASSERT(sv39_lookup_leaf(root_pt, (u64) (uptr) &paging_init, &leaf),
                    1);
    SELFTEST_ASSERT((leaf & PTE_X) && !(leaf & PTE_W), 2);

    u64 ro = ALIGN_DOWN((u64) (uptr) kimage_rodata_probe, PAGE_SIZE);
    SELFTEST_ASSERT(sv39_lookup_leaf(root_pt, ro, &leaf), 3);
    SELFTEST_ASSERT((leaf & PTE_R) && !(leaf & (PTE_W | PTE_X)), 4);

    /* The store keeps the compiler from promoting the probe to rodata. */
    __atomic_add_fetch(&kimage_data_probe, 1, __ATOMIC_RELAXED);
    u64 rw = ALIGN_DOWN((u64) (uptr) &kimage_data_probe, PAGE_SIZE);
    SELFTEST_ASSERT(sv39_lookup_leaf(root_pt, rw, &leaf), 5);
    SELFTEST_ASSERT((leaf & PTE_W) && !(leaf & PTE_X), 6);

    /* The selftest table itself is read-only after link. */
    u64 st = ALIGN_DOWN((u64) (uptr) &__selftest_user_page_mapping, PAGE_SIZE);
    SELFTEST_ASSERT(sv39_lookup_leaf(root_pt, st, &leaf), 7);
    SELFTEST_ASSERT(!(leaf & (PTE_W | PTE_X)), 8);
    return 0;
}
DEFINE_SELFTEST(kernel_image_wx, selftest_kernel_image_wx);

/* Every process's address range must lie outside every kernel mapping (TODO
 * X11): a user stack or guard page placed over an identity-mapped device window
 * would replace the kernel's view of those registers. Allocates every free
 * process slot and walks its real [va_code_base, va_stack_top) in the live page
 * table, at 2 MiB steps plus each stack and guard page, for any kernel (non-U)
 * leaf.
 */
static bool user_va_has_kernel_leaf(u64 va)
{
    pte_t leaf;
    return sv39_lookup_leaf(root_pt, va, &leaf) && (leaf & PTE_V) &&
           !(leaf & PTE_U);
}

static i32 user_range_check(u64 lo, u64 hi)
{
    if (lo < USER_CODE_BASE || hi > USER_STACK_TOP || lo >= hi)
        return 2;
    for (u64 va = ALIGN_DOWN(lo, SV39_SUPERPAGE); va < hi; va += SV39_SUPERPAGE)
        if (user_va_has_kernel_leaf(MAX(va, lo)))
            return 3;
    for (u64 k = 1; k <= USER_STACK_SIZE / PAGE_SIZE + 1; k++)
        if (user_va_has_kernel_leaf(hi - k * PAGE_SIZE))
            return 4;
    return 0;
}

static i32 test_user_slots_avoid_kernel_maps(void)
{
    struct proc *procs[PROC_MAX];
    u32 n = 0;
    while (n < PROC_MAX && (procs[n] = proc_alloc()) != NULL)
        n++;
    i32 rc = n > 0 ? 0 : 1;

    /* Slots already in use are not returned by proc_alloc; check every slot's
     * layout from the formula proc_alloc uses as well.
     */
    for (u64 i = 0; i < PROC_MAX && rc == 0; i++)
        rc = user_range_check(USER_CODE_BASE + i * PROC_SLOT_SIZE,
                              USER_CODE_BASE + (i + 1) * PROC_SLOT_SIZE);
    for (u32 i = 0; i < n && rc == 0; i++)
        rc = user_range_check((u64) procs[i]->va_code_base,
                              (u64) procs[i]->va_stack_top);
    for (u32 i = 0; i < n; i++)
        proc_free(procs[i]);
    SELFTEST_ASSERT(rc == 0, rc);
    return 0;
}
DEFINE_SELFTEST(user_slots_avoid_kernel_maps,
                test_user_slots_avoid_kernel_maps);
