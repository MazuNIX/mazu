/* SPDX-License-Identifier: MIT */
/*
 * Generic UDP listener table and send path. Compiled when CONFIG_NET_UDP is
 * enabled.
 */

#ifndef MAZU_NET_UDP_H
#define MAZU_NET_UDP_H

#include <mazu/arena.h>
#include <mazu/byte.h>
#include <mazu/net/ip_addr.h>
#include <mazu/net/mac_addr.h>
#include <mazu/net/netdev.h>
#include <mazu/net/send_buf.h>

/* Handler signature for UDP listeners.
 *
 *   recv_dev  - interface the datagram arrived on.
 *   src_ip    - sender's IPv4 address.
 *   src_port  - sender's UDP port.
 *   dest_port - destination port (the one this handler was registered for).
 *   payload   - raw UDP payload (after the 8-byte UDP header).
 *   sb        - send buffer for any response.
 *   tmp       - scratch arena.
 */
typedef struct result (*udp_handler_fn)(struct netdev *recv_dev,
                                        struct ipv4_addr src_ip,
                                        u16 src_port,
                                        u16 dest_port,
                                        struct byte_view payload,
                                        struct send_buf sb,
                                        struct arena tmp);

/* Register a listener on 'port'.
 *
 * Returns EADDRINUSE if the port is already registered, ENOMEM if the table is
 * full.
 */
struct result udp_register(u16 port, udp_handler_fn handler);

/* Unregister the listener on 'port'.  No-op if 'port' is not registered. */
void udp_unregister(u16 port);

/* Called by ip.c with the IPv4 payload of a UDP datagram. Drops a datagram
 * whose length field is below the header size or past the payload, or whose
 * non-zero checksum does not match, and hands the declared payload to the
 * listener on its destination port.
 */
struct result udp_handle_packet(struct netdev *recv_dev,
                                struct ipv4_addr src_ip,
                                struct ipv4_addr dest_ip,
                                struct byte_view datagram,
                                struct send_buf sb,
                                struct arena tmp);

/* Send a unicast UDP datagram via the routing table and ARP. */
struct result udp_send(struct ipv4_addr dest_ip,
                       u16 src_port,
                       u16 dest_port,
                       struct send_buf sb,
                       struct arena arn);

/* Send a datagram on 'dev' to the link address 'dest_mac' with the given IPv4
 * addresses and TTL, bypassing the routing table and ARP. Used before the
 * interface has an address (DHCP) and for multicast (mDNS).
 */
struct result udp_send_link(struct netdev *dev,
                            struct mac_addr dest_mac,
                            struct ipv4_addr src_ip,
                            struct ipv4_addr dest_ip,
                            u8 ttl,
                            u16 src_port,
                            u16 dest_port,
                            struct send_buf sb);

#endif /* MAZU_NET_UDP_H */
