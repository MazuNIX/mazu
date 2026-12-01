/* SPDX-License-Identifier: MIT */
#include <mazu/paging.h>
#include <mazu/proc.h>
#include <mazu/sched.h>
#include <mazu/selftest.h>
#include <mazu/time.h>
#include <mazu/uaccess.h>

#include "tests-common.h"

static i32 selftest_uaccess_validation(void)
{
    char buf[4] = {0};
    char src[16] = "mazu-uaccess-ok";
    char dst[16] = {0};
    const vaddr_t test_page = USER_DATA_BASE + (128UL * PAGE_SIZE);
    struct proc *p = proc_alloc();
    assert(p);
    assert(
        proc_map_user_page(p, test_page, PT_FLAG_RW | PT_FLAG_USER).is_error ==
        false);

    /* Valid mapped user page copy. */
    assert(copy_to_user(test_page, src, sizeof(src)) == 0);
    assert(copy_from_user(dst, test_page, sizeof(dst)) == 0);
    for (sz i = 0; i < sizeof(src); i++)
        assert(src[i] == dst[i]);

    /* Kernel address must be rejected. */
    assert(copy_to_user(CONFIG_KERN_BASE_PADDR, buf, 4) < 0);
    assert(copy_from_user(buf, CONFIG_KERN_BASE_PADDR, 4) < 0);

    /* Cross-page boundary past user-space limit must be rejected. */
    assert(copy_to_user(USER_STACK_TOP - 8, src, 16) == -(i64) EFAULT);
    assert(copy_from_user(dst, USER_STACK_TOP - 8, 16) == -(i64) EFAULT);
    assert(copy_to_user((ptr) UPTR_MAX - 7, src, 16) == -(i64) EFAULT);
    assert(copy_from_user(dst, (ptr) UPTR_MAX - 7, 16) == -(i64) EFAULT);

    /* Deterministic validation of trap-time fault recovery rewrite. */
    struct trap_frame tf = {0};
    struct sched_task *td = sched_current_task();
    tf.sepc = 0x1234;
    td->td_uaccess.active = true;
    td->td_uaccess.faulted = false;
    td->td_uaccess.recover_sepc = 0x5678;
    assert(uaccess_handle_page_fault(&tf));
    assert(tf.sepc == 0x5678);
    assert(td->td_uaccess.faulted == true);
    td->td_uaccess.active = false;
    td->td_uaccess.faulted = false;
    td->td_uaccess.recover_sepc = 0;

    /* Fault path must recover and allow subsequent valid copies. */
    assert(copy_to_user(test_page, src, sizeof(src)) == 0);
    memset(dst, 0, sizeof(dst));
    assert(copy_from_user(dst, test_page, sizeof(dst)) == 0);
    for (sz i = 0; i < sizeof(src); i++)
        assert(src[i] == dst[i]);

    /* Zero-length is always OK. */
    assert(copy_to_user(0, buf, 0) == 0);
    assert(copy_from_user(buf, 0, 0) == 0);

    proc_free(p);
    return 0;
}
DEFINE_SELFTEST(uaccess_validation, selftest_uaccess_validation);

/* A copy that faults after validation (the page vanished under it) returns
 * EFAULT with the caller's frame intact, in both directions and for copies of
 * any length.
 */
static i32 selftest_uaccess_fault_recovery(void)
{
    static byte buf[64];
    /* In the user window, mapped by no test. */
    const vaddr_t hole = USER_STACK_TOP - 4 * PAGE_SIZE;
    SELFTEST_ASSERT(!paging_user_range_accessible(hole, sizeof(buf)), 1);

    volatile u64 canary = 0x1122334455667788ULL;
    SELFTEST_ASSERT(
        uaccess_copy(buf, (const void *) hole, sizeof(buf)) == -(i64) EFAULT,
        2);
    SELFTEST_ASSERT(
        uaccess_copy((void *) hole, buf, sizeof(buf)) == -(i64) EFAULT, 3);
    SELFTEST_ASSERT(uaccess_copy(buf, (const void *) hole, 8) == -(i64) EFAULT,
                    4);
    SELFTEST_ASSERT(canary == 0x1122334455667788ULL, 5);
    return 0;
}
DEFINE_SELFTEST(uaccess_fault_recovery, selftest_uaccess_fault_recovery);

/* A user thread its exiting process has detached (td_user set, proc NULL) gets
 * no user access, even to a page that is mapped: the slot it used may already
 * be another process's. It used to skip the VMA check and reach any mapped page
 * in the user window. A kernel task keeps the window check.
 */
static vaddr_t uaccess_detached_va;
static volatile i32 uaccess_detached_rc = -1;

static void uaccess_detached_worker(void *ctx __unused)
{
    struct sched_task *self = sched_current_task();
    u32 v = 0x5a5a;
    i32 rc = 0;
    if (copy_to_user(uaccess_detached_va, &v, sizeof(v)) != 0)
        rc = 1; /* a kernel task may still write a mapped user page */
    self->td_user = true;
    if (rc == 0 &&
        copy_to_user(uaccess_detached_va, &v, sizeof(v)) != -(i64) EFAULT)
        rc = 2;
    if (rc == 0 &&
        copy_from_user(&v, uaccess_detached_va, sizeof(v)) != -(i64) EFAULT)
        rc = 3;
    self->td_user = false;
    __atomic_store_n(&uaccess_detached_rc, rc, __ATOMIC_RELEASE);
}

static i32 selftest_uaccess_detached_thread_denied(void)
{
    struct proc *p = proc_alloc();
    SELFTEST_ASSERT(p, 1);
    uaccess_detached_va = p->va_code_base + 180UL * PAGE_SIZE;
    SELFTEST_ASSERT(
        !proc_map_user_page(p, uaccess_detached_va, PT_FLAG_RW | PT_FLAG_USER)
             .is_error,
        2);
    uaccess_detached_rc = -1;
    SELFTEST_ASSERT(!sched_create_task(uaccess_detached_worker, NULL).is_error,
                    3);
    i32 rc = -1;
    for (i32 i = 0; i < 200 && rc < 0; i++) {
        rc = __atomic_load_n(&uaccess_detached_rc, __ATOMIC_ACQUIRE);
        if (rc < 0)
            sleep_ms(time_ms_new(5));
    }
    proc_free(p);
    SELFTEST_ASSERT(rc == 0, rc < 0 ? 4 : 10 + rc);
    return 0;
}
DEFINE_SELFTEST(uaccess_detached_thread_denied,
                selftest_uaccess_detached_thread_denied);
