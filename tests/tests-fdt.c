/* SPDX-License-Identifier: MIT */
/* FDT parser selftests: hart ID discovery from /cpus. */

#include <mazu/pcpu.h>

#include "tests-common.h"

/* Minimal FDT writer for building test blobs in a static buffer. */
struct fdt_writer {
    u8 *buf;
    u32 cap;
    u32 len;
    bool overflow;
};

static void fdtw_u32(struct fdt_writer *w, u32 v)
{
    if (w->len + 4 > w->cap) {
        w->overflow = true;
        return;
    }
    w->buf[w->len++] = (u8) (v >> 24);
    w->buf[w->len++] = (u8) (v >> 16);
    w->buf[w->len++] = (u8) (v >> 8);
    w->buf[w->len++] = (u8) v;
}

/* Append n bytes, then zero-pad to a 4-byte boundary. */
static void fdtw_bytes(struct fdt_writer *w, const void *data, u32 n)
{
    u32 padded = (u32) ALIGN_UP(n, 4);
    if (w->len + padded > w->cap) {
        w->overflow = true;
        return;
    }
    const u8 *src = data;
    for (u32 i = 0; i < padded; i++)
        w->buf[w->len++] = i < n ? src[i] : 0;
}

static void fdtw_begin(struct fdt_writer *w, struct str name)
{
    fdtw_u32(w, FDT_BEGIN_NODE);
    /* Node names are NUL-terminated in the blob; fdtw_bytes zero-pads. */
    u8 tmp[32] = {0};
    u32 n = (u32) name.len < sizeof(tmp) - 1 ? (u32) name.len : 0;
    for (u32 i = 0; i < n; i++)
        tmp[i] = (u8) name.dat[i];
    fdtw_bytes(w, tmp, n + 1);
}

static void fdtw_end(struct fdt_writer *w)
{
    fdtw_u32(w, FDT_END_NODE);
}

static void fdtw_prop(struct fdt_writer *w,
                      u32 nameoff,
                      const void *data,
                      u32 len)
{
    fdtw_u32(w, FDT_PROP);
    fdtw_u32(w, len);
    fdtw_u32(w, nameoff);
    fdtw_bytes(w, data, len);
}

static void fdtw_prop_u32(struct fdt_writer *w, u32 nameoff, u32 v)
{
    u8 be[4] = {(u8) (v >> 24), (u8) (v >> 16), (u8) (v >> 8), (u8) v};
    fdtw_prop(w, nameoff, be, 4);
}

/* String block offsets; keep in sync with fdt_test_strings. */
#define TS_ADDR_CELLS 0  /* "#address-cells" */
#define TS_SIZE_CELLS 15 /* "#size-cells" */
#define TS_REG 27        /* "reg" */
#define TS_STATUS 31     /* "status" */
#define TS_COMPAT 38     /* "compatible" */
static const char fdt_test_strings[] =
    "#address-cells\0#size-cells\0reg\0status\0compatible";

/* One cpu@ node with reg = hartid, an optional status, and an
 * interrupt-controller child so has_reg is reset before the cpu node ends.
 */
static void fdtw_cpu(struct fdt_writer *w,
                     struct str name,
                     u32 hartid,
                     const char *status,
                     u32 status_len)
{
    fdtw_begin(w, name);
    fdtw_prop_u32(w, TS_REG, hartid);
    if (status)
        fdtw_prop(w, TS_STATUS, status, status_len);
    fdtw_begin(w, STR("interrupt-controller"));
    fdtw_prop(w, TS_COMPAT, "riscv,cpu-intc", sizeof("riscv,cpu-intc"));
    fdtw_end(w);
    fdtw_end(w);
}

static u8 fdt_test_blob[1024] __aligned(8);
static struct fdt_board_info fdt_test_info;

/* Build a DTB whose /cpus has non-contiguous hart IDs 0, 2, 5 plus a disabled
 * hart 3, and check that only the enabled IDs are recorded, in FDT order.
 */
static i32 test_fdt_hartids(void)
{
    struct fdt_writer w = {.buf = fdt_test_blob, .cap = sizeof(fdt_test_blob)};

    /* Header placeholder (40 bytes) and an empty memory reservation map. */
    for (u32 i = 0; i < 10; i++)
        fdtw_u32(&w, 0);
    u32 off_rsv = w.len;
    fdtw_u32(&w, 0);
    fdtw_u32(&w, 0);
    fdtw_u32(&w, 0);
    fdtw_u32(&w, 0);

    u32 off_struct = w.len;
    fdtw_begin(&w, STR(""));
    fdtw_prop_u32(&w, TS_ADDR_CELLS, 2);
    fdtw_prop_u32(&w, TS_SIZE_CELLS, 2);
    fdtw_begin(&w, STR("cpus"));
    fdtw_prop_u32(&w, TS_ADDR_CELLS, 1);
    fdtw_prop_u32(&w, TS_SIZE_CELLS, 0);
    fdtw_cpu(&w, STR("cpu@0"), 0, "okay", sizeof("okay"));
    fdtw_cpu(&w, STR("cpu@2"), 2, NULL, 0);
    fdtw_cpu(&w, STR("cpu@3"), 3, "disabled", sizeof("disabled"));
    fdtw_cpu(&w, STR("cpu@5"), 5, "okay", sizeof("okay"));
    fdtw_end(&w); /* cpus */
    fdtw_end(&w); /* root */
    fdtw_u32(&w, FDT_END);
    u32 size_struct = w.len - off_struct;

    u32 off_strings = w.len;
    fdtw_bytes(&w, fdt_test_strings, sizeof(fdt_test_strings));
    u32 size_strings = sizeof(fdt_test_strings);
    SELFTEST_ASSERT(!w.overflow, 1);

    u32 total = w.len;
    w.len = 0;
    fdtw_u32(&w, FDT_MAGIC);
    fdtw_u32(&w, total);
    fdtw_u32(&w, off_struct);
    fdtw_u32(&w, off_strings);
    fdtw_u32(&w, off_rsv);
    fdtw_u32(&w, FDT_MIN_VERSION);
    fdtw_u32(&w, 16);
    fdtw_u32(&w, 0);
    fdtw_u32(&w, size_strings);
    fdtw_u32(&w, size_struct);

    SELFTEST_ASSERT(fdt_parse(fdt_test_blob, &fdt_test_info) == 0, 2);
    SELFTEST_ASSERT(fdt_test_info.nr_harts == 3, 3);
    SELFTEST_ASSERT(fdt_test_info.hartids[0] == 0, 4);
    SELFTEST_ASSERT(fdt_test_info.hartids[1] == 2, 5);
    SELFTEST_ASSERT(fdt_test_info.hartids[2] == 5, 6);
    return 0;
}
DEFINE_SELFTEST(fdt_hartids, test_fdt_hartids);

/* The live board_info must agree with the online pcpus: each one runs on a hart
 * listed in the FDT, and no two pcpus share a hart.
 */
static i32 test_fdt_pcpu_hartids(void)
{
    u32 n = nr_cpus_online;
    SELFTEST_ASSERT(board_info.nr_harts >= n, 10);
    for (u32 c = 0; c < n; c++) {
        u32 h = pcpu_array[c].hartid;
        bool listed = false;
        for (u32 i = 0; i < board_info.nr_harts; i++)
            listed = listed || board_info.hartids[i] == h;
        SELFTEST_ASSERT(listed, 11);
        for (u32 d = 0; d < c; d++)
            SELFTEST_ASSERT(pcpu_array[d].hartid != h, 12);
    }
    return 0;
}
DEFINE_SELFTEST(fdt_pcpu_hartids, test_fdt_pcpu_hartids);
