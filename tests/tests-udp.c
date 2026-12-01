/* SPDX-License-Identifier: MIT */
#include <mazu/net/udp.h>
#include <mazu/selftest.h>
#include "tests-common.h"

static struct result dummy_handler(struct netdev *d __unused,
                                   struct ipv4_addr s __unused,
                                   u16 sp __unused,
                                   u16 dp __unused,
                                   struct byte_view p __unused,
                                   struct send_buf sb __unused,
                                   struct arena t __unused)
{
    return result_ok();
}

static i32 test_udp_register(void)
{
    /* Save and clear the table so tests start from a known state. */
    struct udp_listener saved[UDP_MAX_LISTENERS];
    sz saved_count = udp_listener_count;
    for (sz i = 0; i < udp_listener_count; i++)
        saved[i] = udp_listeners[i];
    udp_listener_count = 0;

    /* Register a listener. */
    struct result r = udp_register(1234, dummy_handler);
    if (r.is_error)
        return 1;
    if (udp_listener_count != 1)
        return 2;

    /* Duplicate detection. */
    r = udp_register(1234, dummy_handler);
    if (!r.is_error || r.code != EADDRINUSE)
        return 3;

    /* Unregister. */
    udp_unregister(1234);
    if (udp_listener_count != 0)
        return 4;

    /* Re-register after unregister. */
    r = udp_register(1234, dummy_handler);
    if (r.is_error)
        return 5;

    /* Fill the table. */
    udp_unregister(1234);
    for (u16 p = 0; p < UDP_MAX_LISTENERS; p++) {
        r = udp_register((u16) (5000 + p), dummy_handler);
        if (r.is_error)
            return 10 + p;
    }

    /* Table full. */
    r = udp_register(9999, dummy_handler);
    if (!r.is_error || r.code != ENOMEM)
        return 20;

    /* Restore original table. */
    udp_listener_count = saved_count;
    for (sz i = 0; i < saved_count; i++)
        udp_listeners[i] = saved[i];

    return 0;
}

DEFINE_SELFTEST(udp_register, test_udp_register);

#define UDP_TEST_PORT 4242
#define UDP_TEST_LEN 5

/* What the listener saw: deliveries, and the last payload length. */
static sz udp_test_hits;
static sz udp_test_len;

static struct result udp_test_handler(struct netdev *d __unused,
                                      struct ipv4_addr s __unused,
                                      u16 sp __unused,
                                      u16 dp __unused,
                                      struct byte_view p,
                                      struct send_buf sb __unused,
                                      struct arena t __unused)
{
    udp_test_hits++;
    udp_test_len = p.len;
    return result_ok();
}

enum udp_test_sum { UDP_TEST_NONE, UDP_TEST_GOOD, UDP_TEST_BAD };

/* Hand udp_handle_packet a datagram of 'total' bytes whose header declares
 * 'length', checksummed over the declared bytes unless 'checksum' says
 * otherwise.
 *
 * Returns how often the listener ran.
 */
static sz udp_test_deliver(sz total, u16 length, enum udp_test_sum checksum)
{
    struct ipv4_addr src = ipv4_addr_new(10, 0, 0, 1);
    struct ipv4_addr dst = ipv4_addr_new(10, 0, 0, 2);
    u8 pkt[32];
    struct udp_header hdr = {
        .src_port = net_u16_from_u16(1000),
        .dest_port = net_u16_from_u16(UDP_TEST_PORT),
        .length = net_u16_from_u16(length),
        .checksum = net_u16_from_u16(0),
    };
    for (sz i = sizeof(hdr); i < (sz) sizeof(pkt); i++)
        pkt[i] = (u8) i;
    memcpy(pkt, &hdr, sizeof(hdr));

    if (checksum != UDP_TEST_NONE) {
        struct ipv4_pseudo_header pseudo = {
            .src_addr = src,
            .dest_addr = dst,
            .protocol = IPV4_PROTOCOL_UDP,
            .length = net_u16_from_u16(length),
        };
        net_u16 sum = internet_checksum_iterate(
            net_u16_from_u16(0), byte_view_new(&pseudo, sizeof(pseudo)));
        sum = internet_checksum_iterate(sum, byte_view_new(pkt, length));
        hdr.checksum = internet_checksum_finalize(sum);
        if (checksum == UDP_TEST_BAD)
            hdr.checksum.inner ^= 1;
        memcpy(pkt, &hdr, sizeof(hdr));
    }

    udp_test_hits = 0;
    (void) udp_handle_packet(NULL, src, dst, byte_view_new(pkt, total),
                             (struct send_buf) {0}, (struct arena) {0});
    return udp_test_hits;
}

static i32 udp_test_checks(void)
{
    u16 length = sizeof(struct udp_header) + UDP_TEST_LEN; /* odd on purpose */

    SELFTEST_ASSERT(udp_test_deliver(length, length, UDP_TEST_GOOD) == 1, 2);
    SELFTEST_ASSERT(udp_test_len == UDP_TEST_LEN, 3);
    SELFTEST_ASSERT(udp_test_deliver(length, length, UDP_TEST_NONE) == 1, 4);
    SELFTEST_ASSERT(udp_test_deliver(length, length, UDP_TEST_BAD) == 0, 5);

    /* Trailing bytes are trimmed to the declared length. */
    SELFTEST_ASSERT(udp_test_deliver(length + 4, length, UDP_TEST_GOOD) == 1,
                    6);
    SELFTEST_ASSERT(udp_test_len == UDP_TEST_LEN, 7);

    SELFTEST_ASSERT(udp_test_deliver(length, length + 1, UDP_TEST_NONE) == 0,
                    8);
    SELFTEST_ASSERT(udp_test_deliver(length, 7, UDP_TEST_NONE) == 0, 9);
    SELFTEST_ASSERT(udp_test_deliver(7, 7, UDP_TEST_NONE) == 0, 10);
    return 0;
}

static i32 test_udp_validation(void)
{
    SELFTEST_ASSERT(!udp_register(UDP_TEST_PORT, udp_test_handler).is_error, 1);
    i32 rc = udp_test_checks();
    udp_unregister(UDP_TEST_PORT);
    return rc;
}
DEFINE_SELFTEST(udp_validation, test_udp_validation);
