/* SPDX-License-Identifier: MIT */
#define MOCK_BLKDEV_SECTORS 2048
#include <kernel/fs/sfs.h>
#include "tests-common.h"
#include "tests-mock-blkdev.h"

/* Test-only helpers, kept out of the kernel proper. */

static struct result sfs_fsck(struct sfs *fs)
{
    assert(fs);
    struct bcache *cache = fs->cache;
    struct sfs_super *super = &fs->super;

    /* Verify every non-free dirent's sectors are marked allocated. */
    for (u32 i = 0; i < super->n_dirents; i++) {
        struct buf *b;
        struct sfs_dirent *d = sfs_read_dirent(cache, super, i, &b);
        if (!d)
            continue;
        if (d->type == SFS_TYPE_FILE && d->size > 0) {
            u32 nsectors =
                (d->size + BCACHE_SECTOR_SIZE - 1) / BCACHE_SECTOR_SIZE;
            for (u32 s = d->start_sector; s < d->start_sector + nsectors; s++) {
                if (!bitmap_get(cache, super, s)) {
                    bcache_release(b);
                    pr_warn(STR("sfs: fsck: dirent %u sector %u not "
                                "allocated\n"),
                            i, s);
                    return result_error(EIO);
                }
            }
        }
        bcache_release(b);
    }

    return result_ok();
}

/* Common setup: reset mock, init bcache, format, mount. Declares: struct bcache
 * bc, struct sfs *fs, struct vfs_ops ops.
 * Returns 1 on any init failure.
 */
#define SFS_TEST_SETUP()                               \
    mock_blkdev_reset();                               \
    struct bcache bc;                                  \
    if (bcache_init(&bc, &mock_blkdev, 32).is_error)   \
        return 1;                                      \
    if (sfs_format(&bc, MOCK_BLKDEV_SECTORS).is_error) \
        return 1;                                      \
    struct result_sfs mnt = sfs_mount(&bc);            \
    if (mnt.is_error)                                  \
        return 1;                                      \
    struct sfs *fs = result_sfs_checked(mnt);          \
    struct vfs_ops ops = sfs_vfs_ops();                \
    (void) ops

static i32 selftest_sfs_format_mount(void)
{
    SFS_TEST_SETUP();
    SELFTEST_ASSERT(fs->super.magic == SFS_MAGIC, 1);
    SELFTEST_ASSERT(fs->super.total_sectors == MOCK_BLKDEV_SECTORS, 2);
    return 0;
}
DEFINE_SELFTEST(sfs_format_mount, selftest_sfs_format_mount);

static i32 selftest_sfs_create_write_read(void)
{
    SFS_TEST_SETUP();

    SELFTEST_ASSERT(!ops.create(fs, STR("hello.txt")).is_error, 1);

    struct result_vfs_file of = ops.open(fs, STR("hello.txt"));
    SELFTEST_ASSERT(!of.is_error, 2);
    struct vfs_file f = result_vfs_file_checked(of);

    struct str content = STR("Hello SFS!");
    struct result_sz wr = ops.write(fs, &f, byte_view_from_str(content), 0);
    SELFTEST_ASSERT(!wr.is_error, 3);
    SELFTEST_ASSERT(result_sz_checked(wr) == content.len, 4);
    ops.close(fs, &f);

    /* Re-open and read back. */
    of = ops.open(fs, STR("hello.txt"));
    SELFTEST_ASSERT(!of.is_error, 5);
    f = result_vfs_file_checked(of);

    byte rbuf[64];
    struct byte_buf bb = byte_buf_new(rbuf, 0, sizeof(rbuf));
    struct result_sz rr = ops.read(fs, &f, &bb, 0);
    SELFTEST_ASSERT(!rr.is_error, 6);
    SELFTEST_ASSERT(result_sz_checked(rr) == content.len, 7);

    struct str got = str_new((char *) rbuf, bb.len);
    SELFTEST_ASSERT(str_is_equal(got, content), 8);
    ops.close(fs, &f);

    return 0;
}
DEFINE_SELFTEST(sfs_create_write_read, selftest_sfs_create_write_read);

static i32 selftest_sfs_unlink(void)
{
    SFS_TEST_SETUP();

    SELFTEST_ASSERT(!ops.create(fs, STR("temp.txt")).is_error, 1);
    SELFTEST_ASSERT(!ops.unlink(fs, STR("temp.txt")).is_error, 2);

    /* Should no longer be openable. */
    struct result_vfs_file of = ops.open(fs, STR("temp.txt"));
    SELFTEST_ASSERT(of.is_error, 3);

    return 0;
}
DEFINE_SELFTEST(sfs_unlink, selftest_sfs_unlink);

static i32 selftest_sfs_mkdir_rmdir(void)
{
    SFS_TEST_SETUP();

    SELFTEST_ASSERT(!ops.mkdir(fs, STR("subdir")).is_error, 1);

    struct result_vfs_stat st = ops.stat(fs, STR("subdir"));
    SELFTEST_ASSERT(!st.is_error, 2);
    SELFTEST_ASSERT(result_vfs_stat_checked(st).type == VFS_TYPE_DIR, 3);

    SELFTEST_ASSERT(!ops.rmdir(fs, STR("subdir")).is_error, 4);

    st = ops.stat(fs, STR("subdir"));
    SELFTEST_ASSERT(st.is_error, 5);

    return 0;
}
DEFINE_SELFTEST(sfs_mkdir_rmdir, selftest_sfs_mkdir_rmdir);

static i32 selftest_sfs_fsck(void)
{
    SFS_TEST_SETUP();

    SELFTEST_ASSERT(!ops.create(fs, STR("check.txt")).is_error, 1);
    struct result_vfs_file of = ops.open(fs, STR("check.txt"));
    SELFTEST_ASSERT(!of.is_error, 2);
    struct vfs_file f = result_vfs_file_checked(of);
    struct str data = STR("fsck test data");
    ops.write(fs, &f, byte_view_from_str(data), 0);
    ops.close(fs, &f);

    SELFTEST_ASSERT(!sfs_fsck(fs).is_error, 3);

    return 0;
}
DEFINE_SELFTEST(sfs_fsck, selftest_sfs_fsck);

/* F4: a write whose range is invalid (negative offset, overflowing, past the
 * on-disk u32 size, or larger than the data area) must fail before it touches
 * anything: the bitmap, the directory entry and every sector stay as they were.
 * Seeking to 2^32 and writing one byte used to truncate the new size to a few
 * bytes and aim the write about 4 GiB past the file.
 */
static u64 sfs_test_disk_hash(void)
{
    u64 h = 1469598103934665603ULL; /* FNV-1a */
    for (sz s = 0; s < MOCK_BLKDEV_SECTORS; s++)
        for (sz i = 0; i < BCACHE_SECTOR_SIZE; i++)
            h = (h ^ mock_disk[s][i]) * 1099511628211ULL;
    return h;
}

static i32 selftest_sfs_write_range_checked(void)
{
    SFS_TEST_SETUP();
    SELFTEST_ASSERT(!ops.create(fs, STR("big.txt")).is_error, 1);
    struct result_vfs_file of = ops.open(fs, STR("big.txt"));
    SELFTEST_ASSERT(!of.is_error, 2);
    struct vfs_file f = result_vfs_file_checked(of);

    static byte fill[600];
    for (sz i = 0; i < (sz) sizeof(fill); i++)
        fill[i] = (byte) ('A' + i % 26);
    struct result_sz wr =
        ops.write(fs, &f, byte_view_new(fill, sizeof(fill)), 0);
    SELFTEST_ASSERT(!wr.is_error && result_sz_checked(wr) == 600, 3);
    bcache_sync(&bc);

    u64 before = sfs_test_disk_hash();
    u32 free_before = fs->super.free_sectors;
    byte one = 'Z';
    struct byte_view b1 = byte_view_new(&one, 1);
    sz data_bytes = (sz) (fs->super.total_sectors - fs->super.data_start) *
                    BCACHE_SECTOR_SIZE;
    const struct {
        sz off;
        u32 code;
    } bad[] = {
        {(sz) 1 << 32, EFBIG},      /* the old 4 GiB stray write */
        {(sz) U32_MAX, EFBIG},      /* ends one past the u32 size */
        {SFS_MAX_FILE_SIZE, EFBIG}, /* one past the largest file */
        {SZ_MAX, EFBIG},            /* off + len overflows */
        {-1, EINVAL},               /* negative offset */
        {data_bytes, ENOSPC},       /* more than the data area holds */
    };
    for (sz i = 0; i < (sz) countof(bad); i++) {
        wr = ops.write(fs, &f, b1, bad[i].off);
        SELFTEST_ASSERT(wr.is_error && wr.code == bad[i].code, 10 + (i32) i);
        bcache_sync(&bc);
        SELFTEST_ASSERT(sfs_test_disk_hash() == before, 20 + (i32) i);
        SELFTEST_ASSERT(fs->super.free_sectors == free_before, 30 + (i32) i);
    }

    struct result_vfs_stat st = ops.stat(fs, STR("big.txt"));
    SELFTEST_ASSERT(!st.is_error && result_vfs_stat_checked(st).size == 600, 4);
    SELFTEST_ASSERT(!sfs_fsck(fs).is_error, 5);

    /* A valid write past the end still grows the file. */
    wr = ops.write(fs, &f, b1, 1000);
    SELFTEST_ASSERT(!wr.is_error && result_sz_checked(wr) == 1, 6);
    st = ops.stat(fs, STR("big.txt"));
    SELFTEST_ASSERT(!st.is_error && result_vfs_stat_checked(st).size == 1001,
                    7);
    ops.close(fs, &f);
    return 0;
}
DEFINE_SELFTEST(sfs_write_range_checked, selftest_sfs_write_range_checked);
