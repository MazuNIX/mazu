/* SPDX-License-Identifier: MIT */
/*
 * virtio-mmio transport shared by the network and block drivers: register
 * layout, ring structures, and the initialization steps (virtio spec §3.1).
 */
#ifndef MAZU_VIRTIO_MMIO_H
#define MAZU_VIRTIO_MMIO_H

#include <fdt.h>
#include <mazu/asm.h>
#include <mazu/assert.h>
#include <mazu/barrier.h>
#include <mazu/base.h>
#include <mazu/kvalloc.h>
#include <mazu/paging.h>
#include <mazu/print.h>

/* virtio-mmio register offsets (common to v1 and v2) */

#define VMIO_MAGIC 0x000
#define VMIO_VERSION 0x004
#define VMIO_DEVICE_ID 0x008
#define VMIO_DEV_FEAT 0x010
#define VMIO_DEV_FEAT_SEL 0x014
#define VMIO_DRV_FEAT 0x020
#define VMIO_DRV_FEAT_SEL 0x024
#define VMIO_GUEST_PAGE_SZ 0x028 /* v1 only */
#define VMIO_QUEUE_SEL 0x030
#define VMIO_QUEUE_NUM_MAX 0x034
#define VMIO_QUEUE_NUM 0x038
#define VMIO_QUEUE_ALIGN 0x03c /* v1 only */
#define VMIO_QUEUE_PFN 0x040   /* v1 only */
#define VMIO_QUEUE_READY 0x044 /* v2 only */
#define VMIO_QUEUE_NOTIFY 0x050
#define VMIO_INT_STATUS 0x060
#define VMIO_INT_ACK 0x064
#define VMIO_STATUS 0x070
#define VMIO_QUEUE_DESC_LO 0x080  /* v2 only */
#define VMIO_QUEUE_DESC_HI 0x084  /* v2 only */
#define VMIO_QUEUE_AVAIL_LO 0x090 /* v2 only */
#define VMIO_QUEUE_AVAIL_HI 0x094 /* v2 only */
#define VMIO_QUEUE_USED_LO 0x0a0  /* v2 only */
#define VMIO_QUEUE_USED_HI 0x0a4  /* v2 only */
#define VMIO_CONFIG 0x100

#define VMIO_MAGIC_VALUE 0x74726976UL
#define VMIO_VERSION_LEGACY 1
#define VMIO_VERSION_MODERN 2
#define VMIO_DEVICE_ID_NET 1
#define VMIO_DEVICE_ID_BLK 2

#define VMIO_PAGE_SIZE 4096UL

/* QEMU virt machine: 8 slots, stride 0x1000, base 0x10001000, IRQ base 1. */
#define VMIO_BASE_ADDR 0x10001000UL
#define VMIO_SLOT_STRIDE 0x1000UL
#define VMIO_NUM_SLOTS 8
#define VMIO_IRQ_BASE 1

/* Virtqueue memory fences -- use generic barrier taxonomy from barrier.h.
 *
 *   dma_wmb() - descriptor writes visible before bumping avail->idx.
 *   io_wmb()  - DRAM writes visible before MMIO doorbell store.
 *   dma_rmb() - used->idx read ordered before used_ring element reads.
 *
 * Legacy aliases retained for grep-ability; prefer the generic names.
 */
#define virtio_wmb() dma_wmb()
#define virtio_kick() io_wmb()
#define virtio_rmb() dma_rmb()

/* Device status bits */

#define VIRTIO_STATUS_RESET 0
#define VIRTIO_STATUS_ACKNOWLEDGE BIT(0)
#define VIRTIO_STATUS_DRIVER BIT(1)
#define VIRTIO_STATUS_DRIVER_OK BIT(2)
#define VIRTIO_STATUS_FEATURES_OK BIT(3)
#define VIRTIO_STATUS_FAILED BIT(7)

/* Shared initialization helpers */

/* Reset a virtio-mmio device and wait until the status register clears. */
static inline void vmio_reset(u64 base)
{
    mmio_write32(base + VMIO_STATUS, VIRTIO_STATUS_RESET);
    while (mmio_read32(base + VMIO_STATUS) != 0)
        ;
}

/* Set ACKNOWLEDGE | DRIVER status bits (steps 2-3 of virtio init). */
static inline void vmio_set_driver(u64 base)
{
    mmio_write32(base + VMIO_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
    mmio_write32(base + VMIO_STATUS,
                 VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);
}

/* Write the 64-bit physical address of a v2 queue region to MMIO regs. */
static inline void vmio_write_queue_addr(u64 base, u32 lo_reg, u64 paddr)
{
    mmio_write32(base + lo_reg, (u32) (paddr & 0xffffffffUL));
    mmio_write32(base + lo_reg + 4, (u32) (paddr >> 32));
}

/* Feature bits */

/* Word 1 (device_feature_select = 1); bit 32 of the full feature set */
#define VIRTIO_F_VERSION_1 BIT(0) /* word-1 bit 0 = overall bit 32 */

/* Virtqueue descriptor flags */

#define VIRTQ_DESC_F_NEXT BIT(0)  /* descriptor chain continues */
#define VIRTQ_DESC_F_WRITE BIT(1) /* device-writable (RX buffers) */

/* ISR register bits */

#define VIRTIO_ISR_QUEUE_INT BIT(0) /* virtqueue interrupt */

/* Virtqueue descriptor */

struct virtq_desc {
    u64 addr; /* physical address */
    u32 len;
    u16 flags;
    u16 next;
} __packed;

static_assert(sizeof(struct virtq_desc) == 16, "unexpected virtq_desc size");

/* Virtqueue available ring */

/* Only the fixed header; ring[] is accessed via pointer arithmetic. */
struct virtq_avail {
    u16 flags;
    u16 idx;
    /* u16 ring[queue_size] follows */
} __packed;

/* Virtqueue used ring */

struct virtq_used_elem {
    u32 id;  /* descriptor chain head index */
    u32 len; /* bytes written by device */
} __packed;

struct virtq_used {
    u16 flags;
    u16 idx;
    /* struct virtq_used_elem ring[queue_size] follows */
} __packed;

/* A virtqueue as the driver sees it. */
struct vmio_vq {
    struct virtq_desc *desc;
    struct virtq_avail *avail;
    struct virtq_used *used;
    u16 *avail_ring;
    struct virtq_used_elem *used_ring;
    u16 size, last_used_idx;
};

/* Allocate one zeroed block holding the three rings of a queue of 'size'
 * entries: descriptors, then the available ring, then the used ring. A legacy
 * device is given only the block's page frame, so its used ring must start on
 * the next page; a modern one takes each address and needs only 4-byte
 * alignment. Each ring ends in a 16-bit event word (virtio spec §2.7), which
 * stays unused unless EVENT_IDX is negotiated.
 */
static inline struct result vmio_vq_alloc(u16 size,
                                          u32 version,
                                          struct vmio_vq *vq)
{
    sz desc_bytes = (sz) size * sizeof(struct virtq_desc);
    sz avail_bytes = sizeof(struct virtq_avail) + ((sz) size + 1) * sizeof(u16);
    sz used_align =
        version == VMIO_VERSION_MODERN ? (sz) 4 : (sz) VMIO_PAGE_SIZE;
    sz used_off = ALIGN_UP(desc_bytes + avail_bytes, used_align);
    sz used_bytes = sizeof(struct virtq_used) +
                    (sz) size * sizeof(struct virtq_used_elem) + sizeof(u16);

    struct option_byte_array mem_opt =
        kvalloc_alloc(used_off + used_bytes, (sz) VMIO_PAGE_SIZE);
    if (mem_opt.is_none)
        return result_error(ENOMEM);

    struct byte_array mem = option_byte_array_checked(mem_opt);
    byte_array_set(mem, 0);
    byte *base = byte_array_ptr(mem);

    vq->desc = (struct virtq_desc *) base;
    vq->avail = (struct virtq_avail *) (base + desc_bytes);
    vq->used = (struct virtq_used *) (base + used_off);
    vq->avail_ring = (u16 *) ((byte *) vq->avail + sizeof(struct virtq_avail));
    vq->used_ring = (struct virtq_used_elem *) ((byte *) vq->used +
                                                sizeof(struct virtq_used));
    vq->size = size;
    vq->last_used_idx = 0;

    return result_ok();
}

/* Free the rings vmio_vq_alloc gave vq, and clear it. The device must no longer
 * hold their addresses, so reset it first. A queue without rings is left alone.
 */
static inline void vmio_vq_free(struct vmio_vq *vq)
{
    if (!vq->desc)
        return;
    byte *end = (byte *) (vq->used_ring + vq->size) + sizeof(u16);
    kvalloc_free(
        byte_array_new((byte *) vq->desc, (sz) (end - (byte *) vq->desc)));
    *vq = (struct vmio_vq) {0};
}

/* Add bits to the device status. A driver must not clear status bits it or the
 * device has set (virtio spec §2.1.1).
 */
static inline void vmio_add_status(u64 base, u32 bits)
{
    mmio_write32(base + VMIO_STATUS, mmio_read32(base + VMIO_STATUS) | bits);
}

/* Mark the device as failed to initialize. */
static inline void vmio_fail(u64 base)
{
    vmio_add_status(base, VIRTIO_STATUS_FAILED);
}

/* Negotiate features after vmio_set_driver. features0 names the word-0 feature
 * bits the driver requires and accepts; it accepts no others. A modern device
 * must also offer VIRTIO_F_VERSION_1 and keep FEATURES_OK set; a legacy one is
 * told the guest page size, which it needs before queue setup. Marks the device
 * failed and returns ENODEV when negotiation does not succeed.
 */
static inline struct result vmio_negotiate(u64 base, u32 version, u32 features0)
{
    mmio_write32(base + VMIO_DEV_FEAT_SEL, 0);
    if ((mmio_read32(base + VMIO_DEV_FEAT) & features0) != features0)
        goto fail;
    mmio_write32(base + VMIO_DRV_FEAT_SEL, 0);
    mmio_write32(base + VMIO_DRV_FEAT, features0);

    if (version != VMIO_VERSION_MODERN) {
        mmio_write32(base + VMIO_GUEST_PAGE_SZ, (u32) VMIO_PAGE_SIZE);
        return result_ok();
    }

    mmio_write32(base + VMIO_DEV_FEAT_SEL, 1);
    if (!(mmio_read32(base + VMIO_DEV_FEAT) & VIRTIO_F_VERSION_1))
        goto fail;
    mmio_write32(base + VMIO_DRV_FEAT_SEL, 1);
    mmio_write32(base + VMIO_DRV_FEAT, VIRTIO_F_VERSION_1);
    vmio_add_status(base, VIRTIO_STATUS_FEATURES_OK);
    if (!(mmio_read32(base + VMIO_STATUS) & VIRTIO_STATUS_FEATURES_OK))
        goto fail;
    return result_ok();

fail:
    vmio_fail(base);
    return result_error(ENODEV);
}

/* Allocate queue queue_idx and hand its rings to the device. The size is the
 * device's maximum capped at max_size; it must be a power of two (virtio spec
 * §2.7, and the drivers mask ring indexes with it) and at least min_size. On
 * success *vq describes the queue; on failure the device is marked failed.
 */
static inline struct result vmio_setup_queue(u64 base,
                                             u32 version,
                                             u16 queue_idx,
                                             u16 min_size,
                                             u16 max_size,
                                             struct vmio_vq *vq)
{
    struct result res = result_error(ENODEV);

    mmio_write32(base + VMIO_QUEUE_SEL, queue_idx);
    u32 dev_max = mmio_read32(base + VMIO_QUEUE_NUM_MAX);
    u16 size = (u16) MIN(dev_max, (u32) max_size);
    if (size < min_size || (size & (size - 1)) != 0) {
        printk(KERN_ERR,
               STR("virtio-mmio: unusable queue size %u (need a power of two, "
                   "at least %u)\n"),
               (u32) size, (u32) min_size);
        goto fail;
    }

    res = vmio_vq_alloc(size, version, vq);
    if (res.is_error)
        goto fail;
    mmio_write32(base + VMIO_QUEUE_NUM, size);

    struct result_paddr_t desc_r = virt_to_phys((vaddr_t) vq->desc);
    struct result_paddr_t avail_r = virt_to_phys((vaddr_t) vq->avail);
    struct result_paddr_t used_r = virt_to_phys((vaddr_t) vq->used);
    if (desc_r.is_error || avail_r.is_error || used_r.is_error) {
        res = result_error(EINVAL);
        goto fail;
    }
    u64 desc_pa = (u64) result_paddr_t_checked(desc_r);

    if (version == VMIO_VERSION_MODERN) {
        vmio_write_queue_addr(base, VMIO_QUEUE_DESC_LO, desc_pa);
        vmio_write_queue_addr(base, VMIO_QUEUE_AVAIL_LO,
                              (u64) result_paddr_t_checked(avail_r));
        vmio_write_queue_addr(base, VMIO_QUEUE_USED_LO,
                              (u64) result_paddr_t_checked(used_r));
        mmio_write32(base + VMIO_QUEUE_READY, 1);
    } else {
        /* A legacy device takes the page frame number of the block. */
        assert(IS_ALIGNED((sz) desc_pa, (sz) VMIO_PAGE_SIZE));
        mmio_write32(base + VMIO_QUEUE_ALIGN, (u32) VMIO_PAGE_SIZE);
        mmio_write32(base + VMIO_QUEUE_PFN, (u32) (desc_pa / VMIO_PAGE_SIZE));
    }

    return result_ok();

fail:
    vmio_fail(base);
    return res;
}

/* Tell the device the driver is ready: it may now use the queues. */
static inline void vmio_driver_ok(u64 base)
{
    vmio_add_status(base, VIRTIO_STATUS_DRIVER_OK);
}

/* Iterate FDT-discovered slots, then fall back to hardcoded QEMU-virt scan.
 * Calls probe_fn(base, irq) for each candidate; stops on the first success.
 */
typedef struct result (*vmio_probe_fn_t)(u64 base, u32 irq);

static inline struct result vmio_scan_slots(vmio_probe_fn_t probe_fn)
{
    /* Try FDT-discovered virtio-mmio slots first. */
    for (u32 i = 0; i < board_info.virtio_count; i++) {
        struct result res =
            probe_fn(board_info.virtio_base[i], board_info.virtio_irq[i]);
        if (!res.is_error)
            return result_ok();
    }

    /* Fall back to hardcoded QEMU-virt slot scan. */
    for (sz i = 0; i < VMIO_NUM_SLOTS; i++) {
        u64 base = VMIO_BASE_ADDR + (u64) i * VMIO_SLOT_STRIDE;
        u32 irq = VMIO_IRQ_BASE + (u32) i;
        struct result res = probe_fn(base, irq);
        if (!res.is_error)
            return result_ok();
    }

    return result_error(ENODEV);
}

#endif /* MAZU_VIRTIO_MMIO_H */
