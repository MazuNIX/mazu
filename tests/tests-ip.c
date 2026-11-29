/* SPDX-License-Identifier: MIT */
#include <mazu/net/netdev.h>
#include <mazu/selftest.h>

#include "tests-common.h"

static sz ip_test_frames;

static struct result ip_test_send_frame(struct netdev *dev __unused,
                                        struct send_buf sb __unused)
{
    ip_test_frames++;
    return result_ok();
}

/* An ARP miss must leave the caller's send buffer alone. TCP keeps a queued
 * segment in that buffer for retransmission, and the ARP request used to be
 * built over it.
 */
static i32 test_ip_arp_miss_preserves_sb(void)
{
    struct netdev dev = {0};
    dev.mac_addr = mac_addr_new(0x02, 0x00, 0x5e, 0x00, 0x00, 0x7a);
    dev.link_type = NETDEV_LINK_TYPE_ETHERNET;
    dev.send_frame = ip_test_send_frame;
    dev.mtu = 1500;
    struct ipv4_addr if_ip = ipv4_addr_new(192, 0, 2, 1);
    dev.ip_addr = if_ip; /* not registered: selftests run before net init */

    static byte sb_mem[512];
    struct send_buf sb =
        send_buf_new(arena_new(byte_array_new(sb_mem, sizeof(sb_mem))));
    byte pattern[64];
    for (sz i = 0; i < 64; i++)
        pattern[i] = (byte) (0xa0 + i);
    struct byte_buf *seg = send_buf_prepend(&sb, sizeof(pattern));
    byte_buf_append(seg, byte_view_new(pattern, sizeof(pattern)));
    byte *dat = seg->dat;

    static byte tmp_mem[512];
    struct arena tmp = arena_new(byte_array_new(tmp_mem, sizeof(tmp_mem)));
    struct ipv4_route_entry route = {
        .dest = ipv4_addr_new(192, 0, 2, 0),
        .mask = ipv4_addr_new(255, 255, 255, 0),
        .gateway = if_ip,
        .interface = if_ip,
    };
    sz frames = ip_test_frames;
    struct result res =
        ipv4_send_on_netdev(&dev, &route, if_ip, ipv4_addr_new(192, 0, 2, 99),
                            IPV4_PROTOCOL_TCP, sb, tmp);

    SELFTEST_ASSERT(res.is_error && res.code == EAGAIN, 1);
    SELFTEST_ASSERT(ip_test_frames == frames + 1, 2); /* the ARP request */
    for (sz i = 0; i < sizeof(pattern); i++)
        SELFTEST_ASSERT(dat[i] == pattern[i], 3);
    return 0;
}
DEFINE_SELFTEST(ip_arp_miss_preserves_sb, test_ip_arp_miss_preserves_sb);
