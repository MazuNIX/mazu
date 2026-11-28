/* SPDX-License-Identifier: MIT */
/*
 * Flattened Device Tree (FDT) parser.
 *
 * Minimal read-only in-place FDT walker that extracts board-level info (PLIC,
 * UART, VirtIO, CLINT, memory, timebase) from the DTB passed by OpenSBI in a1.
 * Falls back to QEMU-virt defaults when parsing fails.
 */

#ifndef MAZU_FDT_H
#define MAZU_FDT_H

#include <mazu/base.h>
#include <mazu/byte.h>

#define FDT_MAX_VIRTIO_SLOTS 8

/* Secondaries that lose the entry.c hart lottery spin on __boot_ap[hartid],
 * which has this many slots. A hart above it can still start through SBI HSM,
 * but cannot be released from the lottery.
 */
#define BOOT_AP_SLOTS 128

/* Hart IDs recorded from /cpus. */
#define FDT_MAX_HARTS BOOT_AP_SLOTS

struct fdt_board_info {
    u64 dram_base;
    u64 dram_size;
    u64 uart_base;
    u64 plic_base;
    u32 plic_nr_sources;
    u64 clint_base;
    u64 virtio_base[FDT_MAX_VIRTIO_SLOTS];
    u32 virtio_irq[FDT_MAX_VIRTIO_SLOTS];
    u32 virtio_count;
    u32 nr_harts;               /* enabled cpu@ nodes recorded */
    u32 hartids[FDT_MAX_HARTS]; /* hart IDs from cpu@ reg, in FDT order */
    u64 timebase_freq;
    u32 fdt_size; /* totalsize from the DTB header */
};

/* Parse the FDT at fdt_addr. Fills 'info' with discovered values; unrecognized
 * fields are left at zero.
 * Returns 0 on success, -1 on invalid header or unsupported version.
 */
int fdt_parse(const void *fdt_addr, struct fdt_board_info *info);

/* Global board info populated during early boot. */
extern struct fdt_board_info board_info;

/* FDT physical address saved by _start before BSS zeroing. */
extern u64 _fdt_addr;

/* Structure-block tokens (devicetree specification, section 5.4.1). */
#define FDT_BEGIN_NODE 0x00000001U
#define FDT_END_NODE 0x00000002U
#define FDT_PROP 0x00000003U
#define FDT_NOP 0x00000004U
#define FDT_END 0x00000009U

/* Read a big-endian u32 from an unaligned FDT byte offset. */
static inline u32 fdt32(const void *p)
{
    const u8 *b = p;
    return ((u32) b[0] << 24) | ((u32) b[1] << 16) | ((u32) b[2] << 8) |
           (u32) b[3];
}

/* Locate an "rng-seed" property of at least min_len bytes in the first len
 * bytes of the blob, returning its value in place or an empty array. Works on a
 * raw blob, before fdt_parse runs; the caller may wipe the value after use.
 */
struct byte_array fdt_find_rng_seed(u8 *fdt, u32 len, u32 min_len);

#endif /* MAZU_FDT_H */
