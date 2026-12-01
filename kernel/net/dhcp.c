/* SPDX-License-Identifier: MIT */
/*
 * Minimal DHCPv4 client.
 *
 * Implements the four-message exchange:
 *   DISCOVER (broadcast) -> OFFER -> REQUEST (broadcast) -> ACK
 *
 * This is an early-boot bring-up helper, not a general runtime API. It runs
 * before the receive task exists, so it drives the receive path itself with
 * bounded time_current_ms() deadlines.
 */

#include <mazu/kvalloc.h>
#include <mazu/net/dhcp.h>
#include <mazu/net/ip.h>
#include <mazu/net/mac_addr.h>
#include <mazu/net/netdev.h>
#include <mazu/net/udp.h>
#include <mazu/print.h>
#include <mazu/string.h>
#include <mazu/time.h>

#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68

#define DHCP_OP_REQUEST 1
#define DHCP_OP_REPLY 2

#define DHCP_FLAGS_BROADCAST 0x80 /* high byte of the 16-bit flags field */

#define DHCP_MSG_DISCOVER 1
#define DHCP_MSG_OFFER 2
#define DHCP_MSG_REQUEST 3
#define DHCP_MSG_ACK 5

/* RFC 2131 section 2: fixed BOOTP message = 236 bytes; options follow. */
#define DHCP_FIXED_SIZE 236
#define DHCP_OPTIONS_SIZE 312
#define DHCP_MSG_SIZE (DHCP_FIXED_SIZE + DHCP_OPTIONS_SIZE) /* 548 */

/* Offsets within the BOOTP/DHCP fixed header. */
#define DHCP_OFF_OP 0
#define DHCP_OFF_HTYPE 1
#define DHCP_OFF_HLEN 2
#define DHCP_OFF_HOPS 3
#define DHCP_OFF_XID 4     /* 4 bytes, big-endian */
#define DHCP_OFF_FLAGS 10  /* 2 bytes */
#define DHCP_OFF_YIADDR 16 /* 4 bytes: "your" IP assigned by server */
#define DHCP_OFF_CHADDR 28 /* 16 bytes: client hardware (MAC) address */
#define DHCP_OFF_OPTIONS DHCP_FIXED_SIZE

/* RFC 2132 magic cookie (first 4 bytes of options field). */
#define DHCP_MAGIC_0 0x63
#define DHCP_MAGIC_1 0x82
#define DHCP_MAGIC_2 0x53
#define DHCP_MAGIC_3 0x63

/* DHCP option tags used by this client. */
#define DHCP_OPT_PAD 0
#define DHCP_OPT_REQ_IP 50
#define DHCP_OPT_MSGTYPE 53
#define DHCP_OPT_SERVER 54
#define DHCP_OPT_END 255

#define DHCP_TIMEOUT_MS 5000u /* per attempt */
#define DHCP_MAX_ATTEMPTS 3

static void dhcp_build_msg(byte *buf,
                           u8 msg_type,
                           struct mac_addr mac,
                           u32 xid,
                           struct ipv4_addr req_ip,
                           struct ipv4_addr server_id)
{
    for (sz i = 0; i < DHCP_MSG_SIZE; i++)
        buf[i] = 0;

    buf[DHCP_OFF_OP] = DHCP_OP_REQUEST;
    buf[DHCP_OFF_HTYPE] = 1; /* Ethernet */
    buf[DHCP_OFF_HLEN] = 6;  /* MAC address length */

    buf[DHCP_OFF_XID + 0] = (u8) (xid >> 24);
    buf[DHCP_OFF_XID + 1] = (u8) (xid >> 16);
    buf[DHCP_OFF_XID + 2] = (u8) (xid >> 8);
    buf[DHCP_OFF_XID + 3] = (u8) (xid);

    /* Request broadcast replies so the host receives them before having an IP.
     */
    buf[DHCP_OFF_FLAGS] = DHCP_FLAGS_BROADCAST;

    for (sz i = 0; i < 6; i++)
        buf[DHCP_OFF_CHADDR + i] = mac.addr[i];

    buf[DHCP_OFF_OPTIONS + 0] = DHCP_MAGIC_0;
    buf[DHCP_OFF_OPTIONS + 1] = DHCP_MAGIC_1;
    buf[DHCP_OFF_OPTIONS + 2] = DHCP_MAGIC_2;
    buf[DHCP_OFF_OPTIONS + 3] = DHCP_MAGIC_3;

    sz opt = DHCP_OFF_OPTIONS + 4;

    buf[opt++] = DHCP_OPT_MSGTYPE;
    buf[opt++] = 1;
    buf[opt++] = msg_type;

    if (msg_type == DHCP_MSG_REQUEST) {
        buf[opt++] = DHCP_OPT_REQ_IP;
        buf[opt++] = 4;
        buf[opt++] = req_ip.addr[0];
        buf[opt++] = req_ip.addr[1];
        buf[opt++] = req_ip.addr[2];
        buf[opt++] = req_ip.addr[3];

        buf[opt++] = DHCP_OPT_SERVER;
        buf[opt++] = 4;
        buf[opt++] = server_id.addr[0];
        buf[opt++] = server_id.addr[1];
        buf[opt++] = server_id.addr[2];
        buf[opt++] = server_id.addr[3];
    }

    buf[opt] = DHCP_OPT_END;
}

/* The reply the exchange is waiting for. Only dhcp_boot_acquire's receive loop
 * runs the handler that fills it, on the boot hart.
 */
static struct {
    struct netdev *dev;
    u32 xid;
    struct mac_addr mac;
    u8 want_type;
    bool got;
    struct ipv4_addr yiaddr, server_id;
} dhcp_reply;

/* Parse a DHCP message from a server.
 *
 * Returns true and fills dhcp_reply's addresses when it is the awaited reply.
 */
static bool dhcp_parse_reply(struct byte_view msg)
{
    /* Need at least: BOOTP fixed header + magic cookie + type option + end. */
    if (msg.len < DHCP_FIXED_SIZE + 4 + 3 + 1)
        return false;

    const byte *dhcp = byte_view_ptr(msg);

    if (dhcp[DHCP_OFF_OP] != DHCP_OP_REPLY)
        return false;

    /* Verify the reply is addressed to this client's MAC (security check). */
    struct mac_addr chaddr;
    memcpy(chaddr.addr, dhcp + DHCP_OFF_CHADDR, sizeof(chaddr.addr));
    if (!mac_addr_is_equal(chaddr, dhcp_reply.mac))
        return false;

    u32 xid = ((u32) dhcp[DHCP_OFF_XID + 0] << 24) |
              ((u32) dhcp[DHCP_OFF_XID + 1] << 16) |
              ((u32) dhcp[DHCP_OFF_XID + 2] << 8) |
              (u32) dhcp[DHCP_OFF_XID + 3];
    if (xid != dhcp_reply.xid)
        return false;

    if (dhcp[DHCP_OFF_OPTIONS + 0] != DHCP_MAGIC_0 ||
        dhcp[DHCP_OFF_OPTIONS + 1] != DHCP_MAGIC_1 ||
        dhcp[DHCP_OFF_OPTIONS + 2] != DHCP_MAGIC_2 ||
        dhcp[DHCP_OFF_OPTIONS + 3] != DHCP_MAGIC_3)
        return false;

    struct ipv4_addr yiaddr =
        ipv4_addr_new(dhcp[DHCP_OFF_YIADDR + 0], dhcp[DHCP_OFF_YIADDR + 1],
                      dhcp[DHCP_OFF_YIADDR + 2], dhcp[DHCP_OFF_YIADDR + 3]);

    /* Walk the options TLV chain for message type and server identifier. */
    u8 msg_type = 0;
    struct ipv4_addr server_id = IPV4_ADDR_ANY;

    sz dhcp_end = MIN(msg.len, (sz) DHCP_MSG_SIZE);

    for (sz i = DHCP_OFF_OPTIONS + 4; i < dhcp_end;) {
        u8 tag = dhcp[i];
        if (tag == DHCP_OPT_END)
            break;
        if (tag == DHCP_OPT_PAD) {
            i++;
            continue;
        }
        if (i + 1 >= dhcp_end)
            break;

        u8 len = dhcp[i + 1];
        if (i + 2 + (sz) len > dhcp_end)
            break;

        if (tag == DHCP_OPT_MSGTYPE && len >= 1)
            msg_type = dhcp[i + 2];
        else if (tag == DHCP_OPT_SERVER && len >= 4)
            server_id = ipv4_addr_new(dhcp[i + 2], dhcp[i + 3], dhcp[i + 4],
                                      dhcp[i + 5]);

        i += 2u + (sz) len;
    }

    if (msg_type != dhcp_reply.want_type)
        return false;

    dhcp_reply.yiaddr = yiaddr;
    dhcp_reply.server_id = server_id;
    return true;
}

static struct result dhcp_udp_handler(struct netdev *recv_dev,
                                      struct ipv4_addr src_ip __unused,
                                      u16 src_port,
                                      u16 dest_port __unused,
                                      struct byte_view payload,
                                      struct send_buf sb __unused,
                                      struct arena tmp __unused)
{
    if (recv_dev == dhcp_reply.dev && src_port == DHCP_SERVER_PORT)
        dhcp_reply.got = dhcp_parse_reply(payload);
    return result_ok();
}

/* Run the receive path until a reply of 'want_type' arrives or the attempt
 * times out. Other traffic is handled as usual.
 */
static bool dhcp_await(u8 want_type, struct send_buf sb, struct arena tmp)
{
    dhcp_reply.want_type = want_type;
    dhcp_reply.got = false;
    u64 deadline = time_current_ms().ms + DHCP_TIMEOUT_MS;

    while (!dhcp_reply.got && time_current_ms().ms < deadline) {
        struct input_packet *pkt = netdev_get_input();
        if (!pkt)
            continue;
        send_buf_clear(&sb);
        (void) netdev_handle_input(pkt, &sb, tmp);
        netdev_release_input(pkt);
    }
    return dhcp_reply.got;
}

/* Broadcast msg_buf from 'dev'. 'sb' is empty; the caller's copy stays so. */
static struct result dhcp_send(struct netdev *dev,
                               const byte *msg_buf,
                               struct send_buf sb)
{
    struct byte_buf *payload = send_buf_prepend(&sb, DHCP_MSG_SIZE);
    if (payload)
        byte_buf_append(payload,
                        byte_view_new((void *) msg_buf, DHCP_MSG_SIZE));

    return udp_send_link(dev, MAC_ADDR_BROADCAST, IPV4_ADDR_ANY,
                         IPV4_ADDR_BROADCAST, 64, DHCP_CLIENT_PORT,
                         DHCP_SERVER_PORT, sb);
}

struct result dhcp_boot_acquire(struct netdev *dev,
                                struct ipv4_addr *out_ip,
                                struct arena arn)
{
    assert(dev);
    assert(out_ip);

    struct netdev_info dev_info;
    netdev_get_info(dev, &dev_info);

    /* XID: MAC bytes 2-5 XOR-ed with the low 32 bits of the current timestamp.
     * The time component ensures a fresh XID on each boot so a lagging OFFER
     * from a previous session cannot be mistaken for a reply to this one.
     */
    u32 xid = (((u32) dev_info.mac_addr.addr[2] << 24) |
               ((u32) dev_info.mac_addr.addr[3] << 16) |
               ((u32) dev_info.mac_addr.addr[4] << 8) |
               (u32) dev_info.mac_addr.addr[5]) ^
              (u32) time_current_ms().ms;

    /* For the messages sent here and the replies the stack sends meanwhile. */
    struct option_byte_array sb_opt = kvalloc_alloc(0x4000, 64);
    if (sb_opt.is_none)
        return result_error(ENOMEM);
    struct byte_array sb_mem = option_byte_array_checked(sb_opt);
    struct send_buf sb = send_buf_new(arena_new(sb_mem));

    dhcp_reply.dev = dev;
    dhcp_reply.xid = xid;
    dhcp_reply.mac = dev_info.mac_addr;
    struct result res = udp_register(DHCP_CLIENT_PORT, dhcp_udp_handler);
    if (res.is_error) {
        kvalloc_free(sb_mem);
        return res;
    }
    ipv4_set_boot_netdev(dev);

    bool success = false;

    for (sz attempt = 0; attempt < DHCP_MAX_ATTEMPTS && !success; attempt++) {
        /* Phase 1: DISCOVER -> OFFER */
        {
            byte buf[DHCP_MSG_SIZE];
            dhcp_build_msg(buf, DHCP_MSG_DISCOVER, dev_info.mac_addr, xid,
                           IPV4_ADDR_ANY, IPV4_ADDR_ANY);
            struct result r = dhcp_send(dev, buf, sb);
            if (r.is_error)
                pr_warn(STR("DHCP: failed to send DISCOVER: %hu\n"), r.code);
        }

        if (!dhcp_await(DHCP_MSG_OFFER, sb, arn)) {
            pr_info(STR("DHCP: no OFFER received (attempt %ld/%d)\n"),
                    attempt + 1, DHCP_MAX_ATTEMPTS);
            continue;
        }

        pr_info(STR("DHCP: got OFFER for %s\n"),
                ipv4_addr_format(dhcp_reply.yiaddr, &arn));

        /* Phase 2: REQUEST -> ACK */
        {
            byte buf[DHCP_MSG_SIZE];
            dhcp_build_msg(buf, DHCP_MSG_REQUEST, dev_info.mac_addr, xid,
                           dhcp_reply.yiaddr, dhcp_reply.server_id);
            struct result r = dhcp_send(dev, buf, sb);
            if (r.is_error)
                pr_warn(STR("DHCP: failed to send REQUEST: %hu\n"), r.code);
        }

        success = dhcp_await(DHCP_MSG_ACK, sb, arn);
        if (!success)
            pr_info(STR("DHCP: no ACK received (attempt %ld/%d)\n"),
                    attempt + 1, DHCP_MAX_ATTEMPTS);
    }

    ipv4_set_boot_netdev(NULL);
    udp_unregister(DHCP_CLIENT_PORT);
    kvalloc_free(sb_mem);

    if (!success)
        return result_error(ETIMEDOUT);

    pr_info(STR("DHCP: acquired %s\n"),
            ipv4_addr_format(dhcp_reply.yiaddr, &arn));
    *out_ip = dhcp_reply.yiaddr;
    return result_ok();
}
