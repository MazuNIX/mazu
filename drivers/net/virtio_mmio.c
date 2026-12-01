/* SPDX-License-Identifier: MIT */
/*
 * RISC-V 64-bit virtio-mmio network driver.
 *
 * Supports both virtio-mmio version 1 (legacy, v0.9.5) and version 2 (modern,
 * v1.0). QEMU's -device virtio-net-device,netdev=net0 presents version 1 by
 * default on the RISC-V virt machine.
 *
 * QEMU virt machine virtio-mmio memory map (8 slots):
 *   slot 0: base 0x10001000, PLIC IRQ 1
 *   ...
 *   slot 7: base 0x10008000, PLIC IRQ 8
 *
 * QEMU assigns devices to the highest available slot; -device virtio-net-device
 * typically appears at slot 7 (0x10008000, IRQ 8).
 */

#include <fdt.h>
#include <mazu/asm.h>
#include <mazu/assert.h>
#include <mazu/base.h>
#include <mazu/byte.h>
#include <mazu/irqdesc.h>
#include <mazu/kvalloc.h>
#include <mazu/net/ethernet.h>
#include <mazu/net/mac_addr.h>
#include <mazu/net/netdev.h>
#include <mazu/net/send_buf.h>
#include <mazu/paging.h>
#include <mazu/print.h>
#include <mazu/spinlock.h>

#include "../virtio_mmio.h"

/* Device feature, word 0: the MAC address is in config space. */
#define VIRTIO_NET_F_MAC BIT(5)

/* Virtqueue sizing */

/* Virtio spec §2.7 requires queue sizes to be powers of two. Using a bitmask
 * instead of modulo avoids integer division on every enqueue/dequeue.
 */
#define VIRTQ_SIZE 256
static_assert((VIRTQ_SIZE & (VIRTQ_SIZE - 1)) == 0,
              "VIRTQ_SIZE must be a power of two");

#define VIRTQ_RX_BUF_SIZE 2048
#define VIRTQ_TX_BUF_SIZE 2048

/* Standard Ethernet payload size. The TX buffer could carry larger frames, but
 * the MTU also bounds TCP segments, which must fit the TCP send arena.
 */
#define VIRTIO_NET_MTU 1500
#define VIRTQ_RX 0
#define VIRTQ_TX 1

/* virtio_net_hdr sizes: 10 bytes in legacy mode (no num_buffers field), 12
 * bytes in modern mode (VIRTIO_F_VERSION_1 negotiated).
 */
#define VIRTQ_HDR_SIZE_LEGACY 10
#define VIRTQ_HDR_SIZE_MODERN 12

/* Data structures */

struct vq {
    struct vmio_vq ring;
    u16 free_head; /* TX only: head of the free descriptor list */
};

struct virtio_mmio_dev {
    u64 base;
    sz hdr_size; /* 10 (legacy) or 12 (modern) */
    struct mac_addr mac_addr;
    struct vq rx;
    struct vq tx;
    spinlock_t tx_lock; /* protects TX free list, avail ring, and drain */
    byte (*rx_bufs)[VIRTQ_RX_BUF_SIZE];
    byte (*tx_bufs)[VIRTQ_TX_BUF_SIZE];
};

static void vq_init_tx_free_list(struct vq *vq)
{
    for (u16 i = 0; i < vq->ring.size - 1; i++)
        vq->ring.desc[i].next = i + 1;
    vq->ring.desc[vq->ring.size - 1].next = 0xffff;
    vq->free_head = 0;
}

/* RX queue pre-population */

static struct result virtio_mmio_populate_rx(struct virtio_mmio_dev *dev)
{
    struct vq *vq = &dev->rx;

    for (u16 i = 0; i < vq->ring.size; i++) {
        struct result_paddr_t pr = virt_to_phys((vaddr_t) dev->rx_bufs[i]);
        if (pr.is_error)
            return result_error(pr.code);

        vq->ring.desc[i].addr = (u64) result_paddr_t_checked(pr);
        vq->ring.desc[i].len = VIRTQ_RX_BUF_SIZE;
        vq->ring.desc[i].flags = VIRTQ_DESC_F_WRITE;
        vq->ring.desc[i].next = 0;
        vq->ring.avail_ring[i] = i;
    }

    virtio_wmb();
    vq->ring.avail->idx = vq->ring.size;
    virtio_kick();
    mmio_write32(dev->base + VMIO_QUEUE_NOTIFY, VIRTQ_RX);

    return result_ok();
}

/* TX path */

static void vq_tx_drain(struct virtio_mmio_dev *dev)
{
    struct vq *vq = &dev->tx;

    virtio_rmb();
    while (vq->ring.last_used_idx != vq->ring.used->idx) {
        u16 pos = vq->ring.last_used_idx & (vq->ring.size - 1);
        u16 id = (u16) vq->ring.used_ring[pos].id;
        vq->ring.last_used_idx++;

        if (id >= vq->ring.size)
            continue;

        vq->ring.desc[id].next = vq->free_head;
        vq->free_head = id;
    }
}

static struct result virtio_mmio_send_frame(struct netdev *netdev,
                                            struct send_buf sb)
{
    assert(netdev);
    assert(netdev->private_data);
    struct virtio_mmio_dev *dev = netdev->private_data;
    struct vq *vq = &dev->tx;

    u64 flags = spin_lock_irqsave(&dev->tx_lock);

    vq_tx_drain(dev);

    if (vq->free_head == 0xffff) {
        spin_unlock_irqrestore(&dev->tx_lock, flags);
        return result_error(ENOBUFS);
    }

    sz pkt_len = send_buf_total_length(sb);
    sz total_len = dev->hdr_size + pkt_len;
    if (total_len > VIRTQ_TX_BUF_SIZE) {
        spin_unlock_irqrestore(&dev->tx_lock, flags);
        return result_error(EINVAL);
    }

    u16 desc_idx = vq->free_head;
    vq->free_head = vq->ring.desc[desc_idx].next;

    /* Build: zero virtio_net_hdr (hdr_size bytes) followed by payload. */
    byte *tx_buf = dev->tx_bufs[desc_idx];
    byte_array_set(byte_array_new(tx_buf, dev->hdr_size), 0);

    struct byte_buf payload = byte_buf_new(tx_buf + dev->hdr_size, 0, pkt_len);
    struct result res = send_buf_assemble(sb, &payload);
    if (res.is_error) {
        vq->ring.desc[desc_idx].next = vq->free_head;
        vq->free_head = desc_idx;
        spin_unlock_irqrestore(&dev->tx_lock, flags);
        return res;
    }

    struct result_paddr_t paddr_r = virt_to_phys((vaddr_t) tx_buf);
    if (paddr_r.is_error) {
        vq->ring.desc[desc_idx].next = vq->free_head;
        vq->free_head = desc_idx;
        spin_unlock_irqrestore(&dev->tx_lock, flags);
        return result_error(paddr_r.code);
    }

    vq->ring.desc[desc_idx].addr = (u64) result_paddr_t_checked(paddr_r);
    vq->ring.desc[desc_idx].len = (u32) total_len;
    vq->ring.desc[desc_idx].flags = 0;
    vq->ring.desc[desc_idx].next = 0;

    u16 avail_pos = vq->ring.avail->idx & (vq->ring.size - 1);
    vq->ring.avail_ring[avail_pos] = desc_idx;

    virtio_wmb();
    vq->ring.avail->idx++;
    virtio_kick();
    mmio_write32(dev->base + VMIO_QUEUE_NOTIFY, VIRTQ_TX);

    spin_unlock_irqrestore(&dev->tx_lock, flags);
    return result_ok();
}

/* RX path */

static void vq_rx_drain(struct virtio_mmio_dev *dev, struct netdev *netdev)
{
    struct vq *vq = &dev->rx;
    u16 start_idx = vq->ring.avail->idx;

    virtio_rmb();

    while (vq->ring.last_used_idx != vq->ring.used->idx) {
        u16 pos = vq->ring.last_used_idx & (vq->ring.size - 1);
        u16 desc_idx = (u16) vq->ring.used_ring[pos].id;
        u32 written = vq->ring.used_ring[pos].len;
        vq->ring.last_used_idx++;

        if (desc_idx >= vq->ring.size)
            continue;
        if (written > VIRTQ_RX_BUF_SIZE)
            written = VIRTQ_RX_BUF_SIZE;

        if ((sz) written > dev->hdr_size) {
            byte *buf = dev->rx_bufs[desc_idx];
            netdev_intr_receive(netdev,
                                byte_view_new(buf + dev->hdr_size,
                                              (sz) written - dev->hdr_size));
        }

        vq->ring.avail_ring[vq->ring.avail->idx & (vq->ring.size - 1)] =
            desc_idx;
        virtio_wmb();
        vq->ring.avail->idx++;
    }

    if (vq->ring.avail->idx != start_idx) {
        virtio_kick();
        mmio_write32(dev->base + VMIO_QUEUE_NOTIFY, VIRTQ_RX);
    }
}

/* Interrupt handler */

static int virtio_mmio_isr(int irq __unused, void *arg)
{
    assert(arg);
    struct netdev *netdev = arg;
    struct virtio_mmio_dev *dev = netdev->private_data;

    u32 isr = mmio_read32(dev->base + VMIO_INT_STATUS);
    if (!isr)
        return IRQ_NONE;
    mmio_write32(dev->base + VMIO_INT_ACK, isr);

    if (!(isr & VIRTIO_ISR_QUEUE_INT))
        return IRQ_HANDLED; /* Configuration change interrupt. */

    spin_lock(&dev->tx_lock);
    vq_tx_drain(dev);
    spin_unlock(&dev->tx_lock);

    vq_rx_drain(dev, netdev);

    return IRQ_HANDLED;
}

/* Probe a single MMIO slot */

static struct result vmio_probe_slot(u64 base, u32 irq)
{
    u32 magic = mmio_read32(base + VMIO_MAGIC);
    u32 version = mmio_read32(base + VMIO_VERSION);
    u32 dev_id = mmio_read32(base + VMIO_DEVICE_ID);

    if (magic != (u32) VMIO_MAGIC_VALUE)
        return result_error(ENODEV);
    if (version != VMIO_VERSION_LEGACY && version != VMIO_VERSION_MODERN)
        return result_error(ENODEV);
    if (dev_id != VMIO_DEVICE_ID_NET)
        return result_error(ENODEV);

    /* Allocate device struct and I/O buffers. */
    struct option_byte_array dev_m = kvalloc_alloc(
        sizeof(struct virtio_mmio_dev), alignof(struct virtio_mmio_dev));
    if (dev_m.is_none)
        return result_error(ENOMEM);
    struct byte_array dev_a = option_byte_array_checked(dev_m);
    byte_array_set(dev_a, 0);
    struct virtio_mmio_dev *dev = byte_array_ptr(dev_a);

    struct result res;

    dev->base = base;
    dev->hdr_size = (version == VMIO_VERSION_MODERN) ? VIRTQ_HDR_SIZE_MODERN
                                                     : VIRTQ_HDR_SIZE_LEGACY;

    struct option_byte_array rx_m =
        kvalloc_alloc((sz) VIRTQ_SIZE * VIRTQ_RX_BUF_SIZE, 64);
    struct option_byte_array tx_m =
        kvalloc_alloc((sz) VIRTQ_SIZE * VIRTQ_TX_BUF_SIZE, 64);
    struct option_byte_array nd_m =
        kvalloc_alloc(sizeof(struct netdev), alignof(struct netdev));
    if (rx_m.is_none || tx_m.is_none || nd_m.is_none) {
        res = result_error(ENOMEM);
        goto err_free_bufs;
    }
    struct byte_array rx_a = option_byte_array_checked(rx_m);
    struct byte_array tx_a = option_byte_array_checked(tx_m);
    byte_array_set(rx_a, 0);
    byte_array_set(tx_a, 0);
    dev->rx_bufs = byte_array_ptr(rx_a);
    dev->tx_bufs = byte_array_ptr(tx_a);
    struct netdev *netdev = byte_array_ptr(option_byte_array_checked(nd_m));

    /* Virtio initialization sequence. */

    /* Step 1: reset. */
    vmio_reset(base);

    /* Step 2-3: ACKNOWLEDGE + DRIVER. */
    vmio_set_driver(base);

    /* Steps 4-5: feature negotiation. */
    res = vmio_negotiate(base, version, VIRTIO_NET_F_MAC);
    if (res.is_error)
        goto err_free_bufs;

    /* Step 6: read MAC from device config space. */
    for (sz i = 0; i < 6; i++)
        dev->mac_addr.addr[i] = mmio_read8(base + VMIO_CONFIG + i);

    /* Step 7: configure virtqueues. */
    res =
        vmio_setup_queue(base, version, VIRTQ_RX, 1, VIRTQ_SIZE, &dev->rx.ring);
    if (res.is_error)
        goto err_free_bufs;
    res =
        vmio_setup_queue(base, version, VIRTQ_TX, 1, VIRTQ_SIZE, &dev->tx.ring);
    if (res.is_error)
        goto err_free_bufs;

    vq_init_tx_free_list(&dev->tx);

    /* Step 8: pre-populate RX descriptors. */
    res = virtio_mmio_populate_rx(dev);
    if (res.is_error)
        goto err_free_bufs;

    /* Step 9: set DRIVER_OK. The device may now access the posted buffers. */
    vmio_driver_ok(base);

    /* Log. */
    static byte mac_fmt[MAC_ADDR_FMT_BUF_SIZE];
    struct arena mac_arn = arena_new(byte_array_new(mac_fmt, countof(mac_fmt)));
    printk(KERN_INFO, STR("virtio-mmio net v%u: MAC %s (MMIO=0x%lx IRQ=%u)\n"),
           (u64) version, mac_addr_format(dev->mac_addr, &mac_arn), base,
           (u64) irq);

    /* Publish the device to the network stack before wiring up interrupts. */
    netdev->mac_addr = dev->mac_addr;
    netdev->ip_addr = IPV4_ADDR_ANY;
    netdev->link_type = NETDEV_LINK_TYPE_ETHERNET;
    netdev->send_frame = virtio_mmio_send_frame;
    /* netdev_register_device() subtracts the Ethernet header from this. */
    netdev->mtu = MIN(VIRTQ_TX_BUF_SIZE - dev->hdr_size,
                      VIRTIO_NET_MTU + sizeof(struct ethernet_frame_header));
    netdev->private_data = dev;

    res = netdev_register_device(netdev);
    if (res.is_error)
        goto err_free_bufs;

    res = request_irq((int) irq, virtio_mmio_isr, netdev, "virtio-net");
    if (res.is_error)
        goto err_unregister_netdev;

    printk(KERN_INFO, STR("virtio-mmio net: ready\n"));
    return result_ok();

err_unregister_netdev:
    netdev_unregister_device(netdev);
err_free_bufs:
    /* A device given a queue holds its ring addresses until reset. */
    if (dev->rx.ring.desc) {
        vmio_reset(base);
        vmio_vq_free(&dev->rx.ring);
        vmio_vq_free(&dev->tx.ring);
    }
    if (!rx_m.is_none)
        kvalloc_free(option_byte_array_checked(rx_m));
    if (!tx_m.is_none)
        kvalloc_free(option_byte_array_checked(tx_m));
    if (!nd_m.is_none)
        kvalloc_free(option_byte_array_checked(nd_m));
    kvalloc_free(dev_a);
    return res;
}

/* Public entry point called from arch_net_probe() in arch.c. */

struct result virtio_mmio_net_probe(void)
{
    return vmio_scan_slots(vmio_probe_slot);
}
