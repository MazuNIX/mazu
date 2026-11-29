/* SPDX-License-Identifier: MIT */
#include <mazu/pcpu.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>
#include <mazu/string.h>

#include "../kernel/fs/archive.h"
#include "tests-common.h"

static i32 selftest_elf_load(void)
{
    /* Verify ELF validation rejects garbage. */
    u8 garbage[64] = {0};
    struct byte_view bv = byte_view_new(garbage, sizeof(garbage));
    struct proc *p = proc_alloc();
    assert(p);
    struct result r = proc_load_elf(p, bv);
    assert(r.is_error); /* should fail: bad magic */
    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(elf_load, selftest_elf_load);

/* Run the rootfs flat binary at path as a real U-mode process and collect its
 * exit status. The child gets a parent proc so it becomes a zombie at exit
 * instead of being auto-reaped. Polls for exit with a deadline so a hung child
 * fails the test instead of the whole run.
 *
 * Returns 0 on success, or a distinct nonzero step code.
 */
static i32 umode_run(struct str path, u16 *out_pid, i32 *out_code)
{
    /* Selftests run before the rootfs is extracted, so read the program
     * straight from the embedded archive: each index entry points at the file
     * path followed by the file data.
     */
    extern char _rootfs_archive_start[];
    byte *ar = (byte *) _rootfs_archive_start;
    const struct ar_header *hdr = (const struct ar_header *) ar;
    const struct ar_index_ent *idx =
        (const struct ar_index_ent *) (ar + sizeof(*hdr));
    if (!str_is_equal(str_new((char *) hdr->magic, countof(hdr->magic)),
                      MAGIC_STRING))
        return 1;
    struct byte_view image = byte_view_new(NULL, 0);
    for (i64 i = 0; i < hdr->index_length; i++) {
        byte *ent = ar + idx[i].offset;
        if (str_is_equal(str_new((char *) ent, idx[i].path_length), path)) {
            image = byte_view_new(ent + path.len,
                                  (sz) (idx[i].size - idx[i].path_length));
            break;
        }
    }
    if (image.len <= 0)
        return 2;

    /* Both start as EMBRYO, which proc_free accepts directly. */
    struct proc *parent = proc_alloc();
    struct proc *child = proc_alloc();
    if (!parent || !child) {
        if (parent)
            proc_free(parent);
        if (child)
            proc_free(child);
        return 3;
    }
    i32 rc = 0;
    u16 child_pid = child->pid;
    proc_set_state(parent, PROC_STATE_RUNNING);
    child->parent_pid = parent->pid;
    child->parent_generation = parent->generation;
    if (proc_load_flat(child, image).is_error) {
        rc = 4;
        goto out_child;
    }
    proc_set_state(child, PROC_STATE_RUNNING);
    if (sched_create_user_task(child, (ptr) child->va_code_base,
                               SCHED_PRIO_NORMAL)
            .is_error) {
        rc = 5;
        proc_set_state(child, PROC_STATE_ZOMBIE);
        goto out_child;
    }

    rc = 6;
    for (u32 ms = 0; ms < 3000; ms++) {
        if (__atomic_load_n(&child->state, __ATOMIC_ACQUIRE) ==
            PROC_STATE_ZOMBIE) {
            rc = proc_wait_child(parent, out_pid, out_code) == 0 &&
                         *out_pid == child_pid
                     ? 0
                     : 7;
            break;
        }
        sleep_ms(time_ms_new(1));
    }
    goto out_parent;

out_child:
    proc_free(child);
out_parent:
    proc_set_state(parent, PROC_STATE_ZOMBIE);
    proc_free(parent);
    return rc;
}

/* A U-mode ecall with gp = 0x1234 and sp = a kernel address must not make the
 * kernel use either: the syscall returns the pid, the user's gp and sp come
 * back unchanged, a signal handler and sigreturn keep a user-chosen gp, and no
 * pcpu identity field is disturbed.
 */
static i32 selftest_umode_forged_gp_sp(void)
{
    struct pcpu before[MAX_CPUS];
    for (u32 i = 0; i < MAX_CPUS; i++)
        before[i] = pcpu_array[i];

    u16 pid = 0;
    i32 code = 0;
    i32 rc = umode_run(STR("/bin/gp_probe"), &pid, &code);
    SELFTEST_ASSERT(rc == 0, 10 + rc);
    SELFTEST_ASSERT(code == (i32) pid, 20);
    for (u32 i = 0; i < MAX_CPUS; i++) {
        SELFTEST_ASSERT(
            pcpu_array[i].intr_stack_top == before[i].intr_stack_top, 21);
        SELFTEST_ASSERT(pcpu_array[i].hartid == before[i].hartid, 22);
        SELFTEST_ASSERT(pcpu_array[i].cpuid == before[i].cpuid, 23);
        SELFTEST_ASSERT(pcpu_array[i].online == before[i].online, 24);
    }
    return 0;
}
DEFINE_SELFTEST(umode_forged_gp_sp, selftest_umode_forged_gp_sp);

/* Blocking syscalls from U-mode (20 x 1 ms nanosleep and a thread join that
 * waits on a waitqueue) must run on the task's kernel stack: the program checks
 * that a 4 KiB pattern below its sp and its callee-saved registers survive, and
 * exits 0.
 */
static i32 selftest_umode_blocking_syscalls(void)
{
    u16 pid = 0;
    i32 code = -100;
    i32 rc = umode_run(STR("/bin/sleep_probe"), &pid, &code);
    SELFTEST_ASSERT(rc == 0, 30 + rc);
    SELFTEST_ASSERT(code == 0, 40);
    return 0;
}
DEFINE_SELFTEST(umode_blocking_syscalls, selftest_umode_blocking_syscalls);
