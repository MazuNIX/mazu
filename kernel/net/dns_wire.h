/* SPDX-License-Identifier: MIT */
/*
 * DNS wire format helpers shared by dns.c and mdns.c.
 *
 * These operate on raw u8 buffers in big-endian (network) byte order,
 * independent of the typed net_u16/net_u32 wrappers in netorder.h.
 */

#ifndef MAZU_NET_DNS_WIRE_H
#define MAZU_NET_DNS_WIRE_H

#include <mazu/base.h>

/* Common DNS constants used by both dns.c and mdns.c. */
#define DNS_FLAG_QR 0x8000u /* query/response flag */
#define DNS_QTYPE_A 1       /* A record (IPv4 address) */
#define DNS_QCLASS_IN 1     /* Internet class */

static inline u16 dns_read_u16(const u8 *p)
{
    return (u16) (((u16) p[0] << 8) | p[1]);
}

static inline void dns_write_u16(u8 *p, u16 v)
{
    p[0] = (u8) (v >> 8);
    p[1] = (u8) (v);
}

static inline void dns_write_u32(u8 *p, u32 v)
{
    p[0] = (u8) (v >> 24);
    p[1] = (u8) (v >> 16);
    p[2] = (u8) (v >> 8);
    p[3] = (u8) (v);
}

/* Skip the DNS name at pkt[off..]. With allow_ptr, compression pointers are
 * followed to check that the name terminates; without it, as in the queries
 * mDNS answers, only inline labels are accepted.
 *
 * Returns the bytes the name occupies at 'off', or 0 if it is malformed.
 */
static inline sz dns_skip_name(const u8 *pkt,
                               sz pkt_len,
                               sz off,
                               bool allow_ptr)
{
    sz orig = off;
    bool jumped = false;
    sz jump_return = 0;
    i32 max_jumps = 16; /* prevent infinite loops from cyclic pointers */

    while (off < pkt_len) {
        u8 b = pkt[off];
        if (b == 0) {
            if (!jumped)
                return off - orig + 1;
            return jump_return - orig;
        }
        if ((b & 0xC0) == 0xC0) {
            /* Compression pointer */
            if (!allow_ptr || off + 1 >= pkt_len)
                return 0;
            if (--max_jumps <= 0)
                return 0; /* cycle detected */
            if (!jumped)
                jump_return = off + 2;
            jumped = true;
            off = (sz) (((b & 0x3F) << 8) | pkt[off + 1]);
            continue;
        }
        if (b & 0xC0)
            return 0; /* reserved label type */
        off += 1 + b;
    }
    return 0; /* truncated */
}

#endif /* MAZU_NET_DNS_WIRE_H */
