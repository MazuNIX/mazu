/* SPDX-License-Identifier: MIT */
#ifndef MAZU_PAGING_H
#define MAZU_PAGING_H

#include <mazu/base.h>
#include <mazu/byte.h>
#include <mazu/error.h>

/* Permission bits stored in addr_mapping.perms. Arch-specific paging code maps
 * these to the appropriate page-table entry flags (e.g. Sv39 for RISC-V).
 */
#define PT_FLAG_RW BIT(1)
#define PT_FLAG_USER BIT(2)
#define PT_FLAG_EXEC BIT(3)

typedef ptr vaddr_t;
typedef ptr paddr_t;

struct_result(vaddr_t, vaddr_t);
struct_result(paddr_t, paddr_t);

/* Specifies a linear mapping between a contiguous region of virtual and of
 * physical memory.
 */
struct addr_mapping {
    u16 perms; /* PT_FLAG_* permission bits */
    vaddr_t vbase;
    paddr_t pbase;
    sz len;
};

/* To call this function, the beginning of the address range specified by
 * 'dyn_addrs' must already be mapped. This is because this function will use
 * memory starting at 'dyn_addrs.vbase' for page table pages. Not all of the
 * 'dyn_addrs.len' bytes will be used for page table pages, so not all of them
 * need to be mapped before calling this function.
 *
 * Returns a contiguous region of virtual addresses that can be dynamically
 * allocated by the kernel.
 */
struct byte_array paging_init(struct addr_mapping code_addrs,
                              struct addr_mapping dyn_addrs);

/* Unmap a single 4 KiB page. Shatters the enclosing 2 MiB superpage if needed
 * but never creates tables for an unmapped range. On success it returns only
 * after every hart has dropped its translation, so the caller may free the
 * backing page.
 *
 * Returns ENOMEM, leaving the page mapped, if a shatter needs a page-table page
 * that cannot be allocated.
 */
struct result paging_unmap_page(vaddr_t vaddr);

/* Unmap and flush only this hart. The caller must call paging_flush_remote()
 * before freeing the backing page; batch teardown uses this to pay one
 * shootdown for many pages. Same errors as paging_unmap_page().
 */
struct result paging_unmap_page_nosync(vaddr_t vaddr);

/* Map a single 4 KiB page with the given permissions (PT_FLAG_* bits),
 * shattering a covering superpage or creating tables on demand.
 *
 * Returns ENOMEM if a page-table page cannot be allocated and EINVAL for a user
 * W+X request. Cannot fail when the page's L0 table already exists, as when
 * restoring a guard page that was unmapped earlier.
 */
struct result paging_map_page(vaddr_t vaddr, paddr_t paddr, u16 perms);

/* Update the permission flags of an already-mapped 4 KiB page without changing
 * the physical address. Used by the loader to transition code pages from R+W
 * (loading) to R+X (execution) for W^X compliance.
 */
void paging_update_page_perms(vaddr_t vaddr, u16 perms);

#if CONFIG_SMP
/* Flush vaddr on this hart (the whole local TLB if vaddr is 0) and the whole
 * TLB of every other active hart, and return only after each busy hart has
 * acknowledged. Harts in their idle task are skipped and catch up before they
 * run anything else. Safe with interrupts disabled. Callers must not hold a
 * lock that another hart busy-waits on with interrupts off unless that loop
 * calls paging_tlb_poll().
 */
void paging_flush_remote(vaddr_t vaddr);

/* Flush this hart's TLB and acknowledge every shootdown requested so far.
 * Called from the IPI_TLB handler.
 */
void paging_tlb_flush_ack(void);

/* Service a pending shootdown without taking the trap. Busy-wait loops that may
 * run with interrupts disabled call this so a requester never waits on a hart
 * that is waiting on it.
 */
void paging_tlb_poll(void);

/* Mark this hart lazy (true) or busy (false) and return the previous state. The
 * idle loop is lazy only across wfi; sched_schedule() and the interrupt entry
 * points go busy, the latter restoring the old state on exit. Going busy first
 * catches up on any shootdown that skipped this hart.
 */
bool paging_tlb_set_lazy(bool lazy);
#else
static inline void paging_flush_remote(vaddr_t vaddr __unused) {}
static inline void paging_tlb_poll(void) {}
static inline bool paging_tlb_set_lazy(bool lazy __unused)
{
    return false;
}
#endif

/* Return true iff every page touched by [vaddr, vaddr + len) is mapped as a
 * user-accessible leaf PTE (PTE_U set).
 */
bool paging_user_range_accessible(vaddr_t vaddr, sz len);

/* Return true iff every page touched by [vaddr, vaddr + len) is mapped as a
 * user-accessible AND writable leaf PTE (PTE_U | PTE_W set).
 */
bool paging_user_range_writable(vaddr_t vaddr, sz len);

/* Monotonic generation bumped whenever user-visible mappings or permissions
 * change. Used to invalidate fast-path uaccess validation caches.
 */
u64 paging_user_validation_gen(void);

/* Translate between physical and virtual addresses. The translations are based
 * on the address mappings that were created by calls to 'paging_init'.
 */
struct result_paddr_t virt_to_phys(vaddr_t vaddr);
struct result_vaddr_t phys_to_virt(paddr_t paddr);

#endif /* MAZU_PAGING_H */
