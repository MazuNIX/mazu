/* SPDX-License-Identifier: MIT */
/*
 * RISC-V 64-bit paging - Sv39 three-level identity-mapped page tables.
 *
 * Builds identity-mapped (virt == phys) Sv39 page tables using 2 MiB
 * superpages. Page-table pages are stolen from the front of the dynamic region
 * before kvalloc_init.
 *
 * The software addr_mapping table is retained so that virt_to_phys /
 * phys_to_virt work for DMA address conversion.
 */

/* Page table code converts physical addresses to pointers throughout. */

#include <fdt.h>
#include <mazu/asm.h>
#include <mazu/assert.h>
#include <mazu/byte.h>
#include <mazu/cpumask.h>
#include <mazu/critical.h>
#include <mazu/ipi.h>
#include <mazu/kvalloc.h>
#include <mazu/paging.h>
#include <mazu/print.h>
#include <mazu/spinlock.h>
#include <mazu/uaccess.h>

/* Sv39 PTE format */

typedef u64 pte_t;

#define PTE_V BIT(0) /* valid */
#define PTE_R BIT(1) /* read */
#define PTE_W BIT(2) /* write */
#define PTE_X BIT(3) /* execute */
#define PTE_U BIT(4) /* user-accessible */
#define PTE_G BIT(5) /* global (no ASID flush needed) */
#define PTE_A BIT(6) /* accessed */
#define PTE_D BIT(7) /* dirty */

#define PTE_PPN_SHIFT 10
#define PT_ENTRIES 512
#define SV39_SUPERPAGE 0x200000ULL /* 2 MiB */
#define SATP_MODE_SV39 (8ULL << 60)

/* Kernel leaf PTE flags.  A and D pre-set to avoid hardware faults. */
#define PTE_KERN_RX (PTE_V | PTE_R | PTE_X | PTE_G | PTE_A | PTE_D)
#define PTE_KERN_R (PTE_V | PTE_R | PTE_G | PTE_A | PTE_D)
#define PTE_KERN_RW (PTE_V | PTE_R | PTE_W | PTE_G | PTE_A | PTE_D)

/* Kernel image layout from kernel.ld, each boundary 4 KiB aligned. */
extern byte _text_start[];
extern byte _etext[];
extern byte _rodata_end[]; /* also the start of .data */

static inline pte_t pte_make(u64 paddr, u64 flags)
{
    assert(paddr < (1ULL << 56));
    assert(IS_ALIGNED(paddr, PAGE_SIZE));
    return ((paddr >> 12) << PTE_PPN_SHIFT) | flags;
}

static inline u64 pte_ppn_addr(pte_t pte)
{
    /* Mask the 44-bit PPN field so reserved/PBMT/N bits [63:54] never leak into
     * the reconstructed physical address.
     */
    return (((pte >> PTE_PPN_SHIFT) & 0xFFFFFFFFFFFULL) << 12);
}

static inline bool pte_is_leaf(pte_t pte)
{
    return (pte & PTE_V) && (pte & (PTE_R | PTE_W | PTE_X));
}

/* Sv39 virtual address decomposition. */
static inline u64 vpn2(u64 va)
{
    return (va >> 30) & 0x1FF;
}
static inline u64 vpn1(u64 va)
{
    return (va >> 21) & 0x1FF;
}
static inline u64 vpn0(u64 va)
{
    return (va >> 12) & 0x1FF;
}

/* Page-table page pool
 *
 * The first PT_POOL_PAGES pages come from the front of the dynamic region,
 * stolen before kvalloc_init. They cover the boot mapping (~4 pages) and early
 * shattering without touching the heap. Later page-table pages come from
 * kvalloc, so the number of tables is bounded only by the address space they
 * map: one L0 per 2 MiB region that is ever shattered or holds user pages.
 * Tables are never freed; kernel L0s hold live identity entries and user L0s
 * are reused when a process slot is reused.
 */

#define PT_POOL_PAGES 32

static u64 pt_pool_base;
static u64 pt_pool_cursor;
static u64 pt_pool_end;
static sz pt_pages_used; /* pool plus heap; written under pt_lock */
static spinlock_t pt_lock = SPINLOCK_INITIALIZER;
static u64 user_validation_gen = 1;

/* Return a zeroed page-table page, or NULL if both the boot pool and kvalloc
 * are exhausted. The heap fallback is reached only after paging_init has
 * returned and kvalloc_init has run, since boot needs a handful of pages.
 */
static pte_t *pt_alloc_page(void)
{
    pte_t *page;
    if (pt_pool_cursor + PAGE_SIZE <= pt_pool_end) {
        page = (pte_t *) pt_pool_cursor;
        pt_pool_cursor += PAGE_SIZE;
    } else {
        struct option_byte_array ba = kvalloc_alloc(PAGE_SIZE, PAGE_SIZE);
        if (ba.is_none)
            return NULL;
        page = (pte_t *) option_byte_array_checked(ba).dat;
    }
    for (u64 i = 0; i < PT_ENTRIES; i++)
        page[i] = 0;
    __atomic_add_fetch(&pt_pages_used, 1, __ATOMIC_RELAXED);
    return page;
}

/* Root page table (L2), set during paging_init. */
static pte_t *root_pt;

/* Page table manipulation */

/* Ensure vpn[2] slot in the root table points to an L1 table.
 *
 * Returns false if no page-table page is available.
 */
static bool sv39_ensure_l1(pte_t *root, u64 idx)
{
    if (!(root[idx] & PTE_V)) {
        pte_t *l1 = pt_alloc_page();
        if (!l1)
            return false;
        root[idx] = pte_make((u64) l1, PTE_V);
    }
    return true;
}

/* Install a 2 MiB superpage identity mapping (vaddr == paddr). Boot only. */
static void sv39_map_2m(pte_t *root, u64 addr, u64 flags)
{
    assert(IS_ALIGNED(addr, SV39_SUPERPAGE));
    u64 i2 = vpn2(addr);
    bool l1_ok = sv39_ensure_l1(root, i2); /* boot pool: cannot be empty */
    ALWAYS_ASSERT(l1_ok);
    pte_t *l1 = (pte_t *) pte_ppn_addr(root[i2]);
    l1[vpn1(addr)] = pte_make(addr, flags);
}

/* Leaf flags for one 4 KiB page of the kernel image region: text is RX, rodata
 * (with the linker tables that follow it) is R, and data, bss, the embedded
 * rootfs, and the slack up to the dynamic region are RW.
 */
static u64 kern_image_flags(u64 addr)
{
    if (addr >= (u64) (uptr) _text_start && addr < (u64) (uptr) _etext)
        return PTE_KERN_RX;
    if (addr >= (u64) (uptr) _etext && addr < (u64) (uptr) _rodata_end)
        return PTE_KERN_R;
    return PTE_KERN_RW;
}

/* Map one 2 MiB superpage of the kernel image region. A superpage whose pages
 * all share one permission stays a superpage; one that straddles a section
 * boundary gets an L0 table with per-page permissions. Boot only.
 */
static bool sv39_shatter_2m(pte_t *l1_entry);

static void sv39_map_kern_image_2m(pte_t *root, u64 base)
{
    u64 flags = kern_image_flags(base);
    bool uniform = true;
    for (u64 a = base; a < base + SV39_SUPERPAGE && uniform; a += PAGE_SIZE)
        uniform = kern_image_flags(a) == flags;
    if (uniform) {
        sv39_map_2m(root, base, flags);
        return;
    }

    /* Map the superpage, shatter it, then give each page its own flags. The L0
     * must come from the boot pool: kvalloc is not initialized yet.
     */
    ALWAYS_ASSERT(pt_pool_cursor + PAGE_SIZE <= pt_pool_end);
    sv39_map_2m(root, base, PTE_KERN_RW);
    pte_t *l1 = (pte_t *) pte_ppn_addr(root[vpn2(base)]);
    bool shattered = sv39_shatter_2m(&l1[vpn1(base)]); /* boot pool */
    ALWAYS_ASSERT(shattered);
    pte_t *l0 = (pte_t *) pte_ppn_addr(l1[vpn1(base)]);
    for (u64 k = 0; k < PT_ENTRIES; k++) {
        u64 a = base + k * PAGE_SIZE;
        l0[k] = pte_make(a, kern_image_flags(a));
    }
}

/* Shatter a 2 MiB superpage into 512 individual 4 KiB PTEs.
 *
 * Returns false if no page-table page is available, leaving the superpage
 * intact.
 */
static bool sv39_shatter_2m(pte_t *l1_entry)
{
    assert(pte_is_leaf(*l1_entry));
    u64 base = pte_ppn_addr(*l1_entry);
    u64 flags = *l1_entry & ((1ULL << PTE_PPN_SHIFT) - 1);
    pte_t *l0 = pt_alloc_page();
    if (!l0)
        return false;
    for (u64 k = 0; k < PT_ENTRIES; k++)
        l0[k] = pte_make(base + k * PAGE_SIZE, flags);
    *l1_entry = pte_make((u64) l0, PTE_V);

    /* The L1 entry turned from a leaf into a non-leaf PTE, and only an
     * sfence.vma with rs1 = x0 is guaranteed to drop cached non-leaf state, so
     * flush the whole local TLB. Other harts may keep the 2 MiB entry for now:
     * the new L0 maps the same frames with the same permissions, and every
     * caller ends with paging_flush_remote() once it has changed the 4 KiB PTE
     * it shattered for.
     */
    __asm__ volatile("sfence.vma zero, zero" ::: "memory");
    return true;
}

/* Walk to the L0 PTE for a 4 KiB page and store it in *out. A 2 MiB superpage
 * covering vaddr is shattered, since a single page inside it cannot change
 * otherwise. Missing L1 or L0 tables are created only when 'create' is set;
 * without it, *out is NULL for an address with no tables.
 *
 * Returns ENOMEM when a needed page-table page cannot be allocated.
 */
static struct result sv39_walk_l0(pte_t *root,
                                  u64 vaddr,
                                  bool create,
                                  pte_t **out)
{
    u64 i2 = vpn2(vaddr);
    u64 i1 = vpn1(vaddr);
    *out = NULL;

    if (!(root[i2] & PTE_V)) {
        if (!create)
            return result_ok();
        if (!sv39_ensure_l1(root, i2))
            return result_error(ENOMEM);
    }
    pte_t *l1 = (pte_t *) pte_ppn_addr(root[i2]);

    if (pte_is_leaf(l1[i1])) {
        if (!sv39_shatter_2m(&l1[i1]))
            return result_error(ENOMEM);
    } else if (!(l1[i1] & PTE_V)) {
        if (!create)
            return result_ok();
        /* Allocate an L0 table for a fresh user-space mapping range. */
        pte_t *l0 = pt_alloc_page();
        if (!l0)
            return result_error(ENOMEM);
        l1[i1] = pte_make((u64) l0, PTE_V);
    }

    pte_t *l0 = (pte_t *) pte_ppn_addr(l1[i1]);
    *out = &l0[vpn0(vaddr)];
    return result_ok();
}

/* Lookup the leaf PTE (L1 superpage or L0 page) for vaddr without allocating
 * any page-table pages.
 */
static bool sv39_lookup_leaf(pte_t *root, u64 vaddr, pte_t *leaf)
{
    u64 i2 = vpn2(vaddr);
    u64 i1 = vpn1(vaddr);

    pte_t e2 = root[i2];
    if (!(e2 & PTE_V))
        return false;

    pte_t *l1 = (pte_t *) pte_ppn_addr(e2);
    pte_t e1 = l1[i1];
    if (!(e1 & PTE_V))
        return false;

    if (pte_is_leaf(e1)) {
        *leaf = e1;
        return true;
    }

    pte_t *l0 = (pte_t *) pte_ppn_addr(e1);
    pte_t e0 = l0[vpn0(vaddr)];
    if (!(e0 & PTE_V) || !pte_is_leaf(e0))
        return false;

    *leaf = e0;
    return true;
}

/* Write satp and flush TLB.  Interrupts disabled across the transition. */
static void sv39_activate(pte_t *root)
{
    u64 satp_val = SATP_MODE_SV39 | ((u64) root >> 12);
    disable_interrupts();
    __asm__ volatile(
        /* Flush stale TLB entries from prior boot stages (OpenSBI). */
        "sfence.vma zero, zero\n"
        "csrw satp, %0\n"
        "sfence.vma zero, zero\n"
        :
        : "r"(satp_val)
        : "memory");
    enable_interrupts();
}

/* Flush a single TLB entry. */
static inline void sfence_vma_page(u64 vaddr)
{
    __asm__ volatile("sfence.vma %0, zero" : : "r"(vaddr) : "memory");
}

/* Remote TLB shootdown
 *
 * A requester bumps tlb_flush_seq after its PTE store, sends IPI_TLB to every
 * other active hart, and spins until each target's tlb_flush_ack reaches the
 * new sequence. A target records the sequence it observed before it flushes, so
 * an ack implies the flush covered every PTE store ordered before that
 * sequence.
 *
 * Lazy harts: a hart sitting in wfi in its idle loop touches no memory, so it
 * sets its bit in tlb_lazy_cpus just before wfi and is neither interrupted nor
 * waited for. It clears the bit and catches up as soon as wfi returns, and the
 * timer, external, and IPI entry points and sched_schedule() go busy first, so
 * no code on that hart runs with a skipped shootdown outstanding. The sequence
 * increment and the lazy-mask read on the requester side, and the lazy-bit
 * clear and sequence read on the idle side, are all seq_cst, so either the
 * requester sees the hart as busy and waits for it, or the hart sees the new
 * sequence when it leaves idle.
 *
 * Deadlock avoidance: a requester may hold interrupts off, so it may itself be
 * the target of another hart's request. The requester's ack wait, the spin_lock
 * contention loop, and other interrupts-off busy-waits call paging_tlb_poll(),
 * which services a pending request without taking the trap.
 */
#if CONFIG_SMP
static u64 tlb_flush_seq;
static u64 tlb_flush_ack[MAX_CPUS];
static cpumask_t tlb_lazy_cpus;

void paging_tlb_flush_ack(void)
{
    /* Interrupts off so a nested IPI cannot store a newer ack that this frame
     * then overwrites with an older one.
     */
    u64 flags = intr_disable();
    u64 seq = __atomic_load_n(&tlb_flush_seq, __ATOMIC_SEQ_CST);
    __asm__ volatile("sfence.vma zero, zero" ::: "memory");
    __atomic_store_n(&tlb_flush_ack[get_cpuid()], seq, __ATOMIC_RELEASE);
    intr_restore(flags);
}

void paging_tlb_poll(void)
{
    u64 seq = __atomic_load_n(&tlb_flush_seq, __ATOMIC_RELAXED);

    /* Zero until the first shootdown, which cannot happen before every active
     * hart has a valid gp, so get_cpuid() is safe past this check.
     */
    if (seq == 0)
        return;
    if (__atomic_load_n(&tlb_flush_ack[get_cpuid()], __ATOMIC_RELAXED) != seq)
        paging_tlb_flush_ack();
}

bool paging_tlb_set_lazy(bool lazy)
{
    cpumask_t bit = cpumask_bit(get_cpuid());
    bool was_lazy =
        (__atomic_load_n(&tlb_lazy_cpus, __ATOMIC_RELAXED) & bit) != 0;
    if (lazy == was_lazy)
        return was_lazy;
    if (lazy) {
        __atomic_fetch_or(&tlb_lazy_cpus, bit, __ATOMIC_SEQ_CST);
        return was_lazy;
    }
    __atomic_fetch_and(&tlb_lazy_cpus, ~bit, __ATOMIC_SEQ_CST);

    /* A request that skipped this hart bumped tlb_flush_seq before reading the
     * lazy mask, and the clear above precedes this sequence read (both
     * seq_cst), so the read sees any such request. With no request since this
     * hart's last ack there is nothing to flush, which spares every idle-hart
     * interrupt a full TLB flush.
     */
    u64 seq = __atomic_load_n(&tlb_flush_seq, __ATOMIC_SEQ_CST);
    if (seq != 0 &&
        __atomic_load_n(&tlb_flush_ack[get_cpuid()], __ATOMIC_RELAXED) != seq)
        paging_tlb_flush_ack();
    return was_lazy;
}

void paging_flush_remote(vaddr_t vaddr)
{
    /* Interrupts off pin the caller to one hart, so the local flush below and
     * the target mask cover every hart. The caller's own earlier local flush is
     * not enough: it may have migrated since, and the hart it runs on now is
     * excluded from the targets. Targets flush their whole TLB, and vaddr = 0
     * asks for a whole local flush too.
     */
    u64 flags = intr_disable();
    if (vaddr)
        sfence_vma_page((u64) vaddr);
    else
        __asm__ volatile("sfence.vma zero, zero" ::: "memory");
    cpumask_t targets =
        cpumask_andnot(mp_get_active_cpus(), cpumask_bit(get_cpuid()));
    if (targets != CPUMASK_NONE) {
        u64 seq = __atomic_add_fetch(&tlb_flush_seq, 1, __ATOMIC_SEQ_CST);
        targets = cpumask_andnot(
            targets, __atomic_load_n(&tlb_lazy_cpus, __ATOMIC_SEQ_CST));
        ipi_send_mask(targets, IPI_TLB);
        u32 cpu;
        cpumask_for_each(targets, cpu)
        {
            while (__atomic_load_n(&tlb_flush_ack[cpu], __ATOMIC_ACQUIRE) < seq)
                paging_tlb_poll();
        }
    }
    intr_restore(flags);
}
#endif /* CONFIG_SMP */

/* Virtual <-> physical address mapping table (software, for DMA) */

#define NUM_ADDR_MAPPINGS 32
static struct addr_mapping global_addr_mappings[NUM_ADDR_MAPPINGS];
static bool global_addr_mappings_used[NUM_ADDR_MAPPINGS];

static inline bool intervals_overlap(sz a1, sz b1, sz a2, sz b2)
{
    return a1 < b2 && a2 < b1;
}

static struct result add_addr_mapping(struct addr_mapping new_mapping)
{
    for (i32 i = 0; i < NUM_ADDR_MAPPINGS; i++) {
        if (global_addr_mappings_used[i]) {
            struct addr_mapping *m = &global_addr_mappings[i];
            if (intervals_overlap(new_mapping.vbase,
                                  new_mapping.vbase + new_mapping.len, m->vbase,
                                  m->vbase + m->len))
                return result_error(EINVAL);
        }
    }

    for (i32 i = 0; i < NUM_ADDR_MAPPINGS; i++) {
        if (!global_addr_mappings_used[i]) {
            global_addr_mappings[i] = new_mapping;
            global_addr_mappings_used[i] = true;
            return result_ok();
        }
    }

    return result_error(ENOMEM);
}

/* Find the addr_mapping containing 'addr' in the given field (vbase or pbase).
 */
static struct addr_mapping *find_mapping(u64 addr, bool by_virt)
{
    struct addr_mapping *match = NULL;
    for (i32 i = 0; i < NUM_ADDR_MAPPINGS; i++) {
        if (!global_addr_mappings_used[i])
            continue;
        struct addr_mapping *m = &global_addr_mappings[i];
        u64 base = by_virt ? (u64) m->vbase : (u64) m->pbase;
        if (IN_RANGE(addr, base, m->len)) {
            assert(!match); /* at most one mapping per address */
            match = m;
        }
    }
    return match;
}

struct result_vaddr_t phys_to_virt(paddr_t paddr)
{
    if (!paddr)
        return result_vaddr_t_ok(0);
    struct addr_mapping *m = find_mapping((u64) paddr, false);
    if (m)
        return result_vaddr_t_ok(m->vbase + (paddr - m->pbase));
    return result_vaddr_t_error(EINVAL);
}

struct result_paddr_t virt_to_phys(vaddr_t vaddr)
{
    if (!vaddr)
        return result_paddr_t_ok(0);
    struct addr_mapping *m = find_mapping((u64) vaddr, true);
    if (m)
        return result_paddr_t_ok(m->pbase + (vaddr - m->vbase));
    return result_paddr_t_error(EINVAL);
}

/* Public paging interface */

struct byte_array paging_init(struct addr_mapping code_addrs,
                              struct addr_mapping dyn_addrs)
{
    /* The configured dynamic region may run past the end of DRAM, and OpenSBI
     * places the DTB near the top of DRAM. Clamp the region to whichever ends
     * first so kvalloc never hands out missing or occupied memory.
     */
    u64 dyn_limit = (u64) dyn_addrs.pbase + (u64) dyn_addrs.len;
    if (board_info.dram_size)
        dyn_limit = MIN(dyn_limit, board_info.dram_base + board_info.dram_size);
    u64 fdt_end = _fdt_addr + board_info.fdt_size;
    if (_fdt_addr && _fdt_addr < dyn_limit && fdt_end > (u64) dyn_addrs.pbase) {
        /* The page tables are carved from the front of the region, so a DTB
         * there cannot be skipped; only cutting the tail at it is supported.
         */
        ALWAYS_ASSERT(_fdt_addr > (u64) dyn_addrs.pbase);
        dyn_limit = ALIGN_DOWN(_fdt_addr, (u64) PAGE_SIZE);
    }
    assert(dyn_limit > (u64) dyn_addrs.pbase);
    dyn_addrs.len = (sz) (dyn_limit - (u64) dyn_addrs.pbase);

    /* Register identity mappings in the software table. */
    code_addrs.perms = PT_FLAG_RW;
    dyn_addrs.perms = PT_FLAG_RW;

    assert(!add_addr_mapping(code_addrs).is_error);
    assert(!add_addr_mapping(dyn_addrs).is_error);

    /* Reserve page-table pages from the front of the dynamic region. */
    pt_pool_base = (u64) dyn_addrs.vbase;
    pt_pool_cursor = pt_pool_base;
    pt_pool_end = pt_pool_base + (u64) PT_POOL_PAGES * PAGE_SIZE;
    assert(pt_pool_end <= (u64) dyn_addrs.vbase + (u64) dyn_addrs.len);

    root_pt = pt_alloc_page();
    assert(root_pt);

    /* Map the kernel image region W^X: text RX, rodata R, the rest RW. Only
     * superpages that straddle a section boundary are split into 4 KiB pages,
     * which with the current layout is just the first one.
     */
    u64 code_base = ALIGN_DOWN((u64) code_addrs.pbase, SV39_SUPERPAGE);
    u64 code_end =
        ALIGN_UP((u64) code_addrs.pbase + (u64) code_addrs.len, SV39_SUPERPAGE);
    assert((u64) (uptr) _text_start >= code_base);
    assert((u64) (uptr) _rodata_end <= code_end);
    assert((u64) (uptr) _etext <= (u64) (uptr) _rodata_end);
    assert(IS_ALIGNED((u64) (uptr) _etext, PAGE_SIZE));
    assert(IS_ALIGNED((u64) (uptr) _rodata_end, PAGE_SIZE));
    for (u64 a = code_base; a < code_end; a += SV39_SUPERPAGE)
        sv39_map_kern_image_2m(root_pt, a);

    /* Map the dynamic region with 2 MiB superpages. */
    u64 dyn_base = ALIGN_DOWN((u64) dyn_addrs.pbase, SV39_SUPERPAGE);

    /* A superpage shared with the image is already mapped, RW past _rodata_end;
     * remapping it as one RW leaf would drop its W^X split.
     */
    assert((u64) (uptr) _rodata_end <= (u64) dyn_addrs.pbase);
    dyn_base = MAX(dyn_base, code_end);
    u64 dyn_end =
        ALIGN_UP((u64) dyn_addrs.pbase + (u64) dyn_addrs.len, SV39_SUPERPAGE);
    for (u64 a = dyn_base; a < dyn_end; a += SV39_SUPERPAGE)
        sv39_map_2m(root_pt, a, PTE_KERN_RW);

    /* Map MMIO space for the PLIC, UART, and VirtIO windows. */
    u64 plic = board_info.plic_base ? board_info.plic_base : 0x0c000000UL;
    u64 plic_sp = ALIGN_DOWN(plic, SV39_SUPERPAGE);
    sv39_map_2m(root_pt, plic_sp, PTE_KERN_RW);
    sv39_map_2m(root_pt, plic_sp + SV39_SUPERPAGE, PTE_KERN_RW);

    u64 uart = board_info.uart_base ? board_info.uart_base : 0x10000000UL;
    u64 uart_sp = ALIGN_DOWN(uart, SV39_SUPERPAGE);
    sv39_map_2m(root_pt, uart_sp, PTE_KERN_RW);

    /* VirtIO slots - map if they fall on a different 2 MiB page. Track mapped
     * superpages to avoid duplicate L1 entries.
     */
    for (u32 i = 0; i < board_info.virtio_count; i++) {
        u64 vio = ALIGN_DOWN(board_info.virtio_base[i], SV39_SUPERPAGE);
        if (vio == uart_sp || vio == plic_sp || vio == plic_sp + SV39_SUPERPAGE)
            continue;
        /* Skip if this superpage overlaps the code or dynamic regions. */
        if (vio >= code_base && vio < code_end)
            continue;
        if (vio >= dyn_base && vio < dyn_end)
            continue;
        /* Skip if a prior VirtIO slot already mapped this superpage. */
        bool dup = false;
        for (u32 j = 0; j < i; j++) {
            if (ALIGN_DOWN(board_info.virtio_base[j], SV39_SUPERPAGE) == vio) {
                dup = true;
                break;
            }
        }
        if (!dup)
            sv39_map_2m(root_pt, vio, PTE_KERN_RW);
    }

    /* Activate Sv39 translation. */
    sv39_activate(root_pt);

    printk(KERN_INFO, STR("Sv39 paging enabled (identity map, %ld PT pages)\n"),
           (sz) ((pt_pool_cursor - pt_pool_base) / PAGE_SIZE));

    /* User processes get the whole second GiB (see uaccess.h). No kernel
     * mapping may share it: a user stack or guard page would otherwise replace
     * an identity-mapped device window.
     */
    ALWAYS_ASSERT(!(root_pt[vpn2(USER_CODE_BASE)] & PTE_V));

    /* Return dynamic region past the PT page pool. */
    u64 trimmed = pt_pool_end;
    sz trimmed_len =
        (sz) ((u64) dyn_addrs.vbase + (u64) dyn_addrs.len - trimmed);
    return byte_array_new((byte *) trimmed, trimmed_len);
}

struct result paging_unmap_page_nosync(vaddr_t vaddr)
{
    assert(root_pt);
    assert(IS_ALIGNED(vaddr, PAGE_SIZE));
    u64 flags = spin_lock_irqsave(&pt_lock);
    pte_t *pte;
    struct result r = sv39_walk_l0(root_pt, (u64) vaddr, false, &pte);
    if (pte)
        *pte = 0;
    __atomic_add_fetch(&user_validation_gen, 1, __ATOMIC_RELAXED);
    spin_unlock(&pt_lock);
    if (!r.is_error)
        sfence_vma_page((u64) vaddr);
    intr_restore(flags);
    return r;
}

struct result paging_unmap_page(vaddr_t vaddr)
{
    struct result r = paging_unmap_page_nosync(vaddr);

    /* Callers free the backing page or run a guarded stack next, so no hart may
     * keep a stale translation. Flush even if the PTE was already clear: a
     * concurrent unmap may still be waiting for its acknowledgments.
     */
    paging_flush_remote(vaddr);
    return r;
}

/* W^X enforcement: user-space pages must not be simultaneously writable and
 * executable.
 * Returns true if the combination is rejected.
 */
static bool wxn_reject(vaddr_t vaddr, u16 perms)
{
    if ((perms & PT_FLAG_USER) && (perms & PT_FLAG_RW) &&
        (perms & PT_FLAG_EXEC)) {
        printk(KERN_ERR, STR("paging: W^X violation at 0x%lx\n"), (u64) vaddr);
        return true;
    }
    return false;
}

/* Translate PT_FLAG_* permission bits into Sv39 PTE flags. */
static u64 perms_to_pte_flags(u16 perms)
{
    u64 flags = PTE_V | PTE_R | PTE_A | PTE_D;
    if (perms & PT_FLAG_USER)
        flags |= PTE_U;
    else
        flags |= PTE_G;
    if (perms & PT_FLAG_RW)
        flags |= PTE_W;
    if (perms & PT_FLAG_EXEC)
        flags |= PTE_X;
    return flags;
}

struct result paging_map_page(vaddr_t vaddr, paddr_t paddr, u16 perms)
{
    assert(root_pt);
    assert(IS_ALIGNED(vaddr, PAGE_SIZE));
    assert(IS_ALIGNED(paddr, PAGE_SIZE));

    if (wxn_reject(vaddr, perms))
        return result_error(EINVAL);

    u64 flags = spin_lock_irqsave(&pt_lock);
    pte_t *pte;
    struct result r = sv39_walk_l0(root_pt, (u64) vaddr, true, &pte);
    if (r.is_error) {
        spin_unlock_irqrestore(&pt_lock, flags);
        return r;
    }
    *pte = pte_make((u64) paddr, perms_to_pte_flags(perms));
    __atomic_add_fetch(&user_validation_gen, 1, __ATOMIC_RELAXED);
    spin_unlock(&pt_lock);
    sfence_vma_page((u64) vaddr);
    intr_restore(flags);

    /* Replacing a live mapping leaves the old one cached on other harts, and
     * without Svvptc a hart may also cache the invalid PTE a restored guard
     * page had, so every change is shot down.
     */
    paging_flush_remote(vaddr);
    return result_ok();
}

void paging_update_page_perms(vaddr_t vaddr, u16 perms)
{
    assert(root_pt);
    assert(IS_ALIGNED(vaddr, PAGE_SIZE));

    if (wxn_reject(vaddr, perms))
        return;

    u64 flags = spin_lock_irqsave(&pt_lock);
    pte_t *pte;
    struct result r = sv39_walk_l0(root_pt, (u64) vaddr, false, &pte);
    if (r.is_error || !pte || !(*pte & PTE_V)) {
        spin_unlock_irqrestore(&pt_lock, flags);
        return; /* page not mapped */
    }

    *pte = pte_make(pte_ppn_addr(*pte), perms_to_pte_flags(perms));
    __atomic_add_fetch(&user_validation_gen, 1, __ATOMIC_RELAXED);
    spin_unlock(&pt_lock);
    sfence_vma_page((u64) vaddr);
    intr_restore(flags);
    /* A W^X downgrade must reach every hart before the page runs as code. */
    paging_flush_remote(vaddr);
}

/* Check that every page in [vaddr, vaddr+len) has the required PTE flags. */
static bool paging_user_range_check(vaddr_t vaddr, sz len, u64 required)
{
    if (len == 0)
        return true;
    if (!root_pt)
        return false;

    u64 start = (u64) vaddr;
    u64 end = start + (u64) len;
    if (end < start)
        return false;

    u64 page = ALIGN_DOWN(start, PAGE_SIZE);
    while (page < end) {
        pte_t leaf;
        if (!sv39_lookup_leaf(root_pt, page, &leaf))
            return false;
        if ((leaf & required) != required)
            return false;
        page += PAGE_SIZE;
    }
    return true;
}

bool paging_user_range_accessible(vaddr_t vaddr, sz len)
{
    return paging_user_range_check(vaddr, len, PTE_U);
}

bool paging_user_range_writable(vaddr_t vaddr, sz len)
{
    return paging_user_range_check(vaddr, len, PTE_U | PTE_W);
}

u64 paging_user_validation_gen(void)
{
    return __atomic_load_n(&user_validation_gen, __ATOMIC_RELAXED);
}

#if CONFIG_SEMIHOSTING
#include __INC_TEST(paging)
#endif
