/* SPDX-License-Identifier: MIT */
/* Self-tests for the network device table. */

#include <mazu/ipi.h>
#include <mazu/selftest.h>

#include "tests-common.h"

#define NETDEV_RACE_ROUNDS 20000

static struct netdev netdev_race_dev;

/* Two addresses whose bytes all differ. */
static struct ipv4_addr netdev_race_addr(bool other)
{
    return other ? ipv4_addr_new(192, 168, 1, 2) : ipv4_addr_new(10, 0, 0, 1);
}

static volatile bool netdev_race_stop;
static volatile bool netdev_race_exited;
static volatile i32 netdev_race_writes;

/* Flip between the two, so a reader that mixed halves of two writes would see
 * neither.
 */
static void netdev_race_writer(void *ctx __unused)
{
    for (i32 i = 0; !__atomic_load_n(&netdev_race_stop, __ATOMIC_ACQUIRE);
         i++) {
        netdev_set_ip_addr(&netdev_race_dev, netdev_race_addr(i & 1));
        __atomic_store_n(&netdev_race_writes, i + 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&netdev_race_exited, true, __ATOMIC_RELEASE);
}

/* netdev_get_info returns a consistent snapshot while another hart rewrites the
 * address.
 */
static i32 selftest_netdev_info_snapshot(void)
{
    struct ipv4_addr a = netdev_race_addr(false);
    struct ipv4_addr b = netdev_race_addr(true);
    netdev_race_dev.mtu = 1500;
    netdev_set_ip_addr(&netdev_race_dev, a);

    struct netdev_info info;
    netdev_get_info(&netdev_race_dev, &info);
    SELFTEST_ASSERT(ipv4_addr_is_equal(info.ip_addr, a), 1);
    SELFTEST_ASSERT(info.mtu == 1500, 2);

    if (nr_cpus_online < 2)
        return 0; /* the race needs a second hart */

    netdev_race_stop = false;
    netdev_race_exited = false;
    netdev_race_writes = 0;
    SELFTEST_ASSERT(
        !sched_create_task_pinned(netdev_race_writer, NULL, SCHED_PRIO_NORMAL,
                                  get_cpuid() == 0 ? 1 : 0)
             .is_error,
        3);

    /* Wait for the writer to start, so the reads below overlap its writes. */
    (void) selftest_poll_count(&netdev_race_writes, 1, 2000, 1);
    i32 writes_before = __atomic_load_n(&netdev_race_writes, __ATOMIC_ACQUIRE);

    i32 rc = writes_before ? 0 : 7;
    for (u32 i = 0; i < NETDEV_RACE_ROUNDS && rc == 0; i++) {
        netdev_get_info(&netdev_race_dev, &info);
        if (!ipv4_addr_is_equal(info.ip_addr, a) &&
            !ipv4_addr_is_equal(info.ip_addr, b))
            rc = 4;
        else if (info.mtu != 1500)
            rc = 5;
    }

    i32 writes_during =
        __atomic_load_n(&netdev_race_writes, __ATOMIC_ACQUIRE) - writes_before;
    __atomic_store_n(&netdev_race_stop, true, __ATOMIC_RELEASE);
    SELFTEST_ASSERT(!selftest_poll_flag(&netdev_race_exited, 40, 50), 6);
    if (rc == 0 && writes_during == 0)
        rc = 8; /* the writer must run during the reads */
    return rc;
}
DEFINE_SELFTEST(netdev_info_snapshot, selftest_netdev_info_snapshot);
