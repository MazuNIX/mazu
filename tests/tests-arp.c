/* SPDX-License-Identifier: MIT */
#include <mazu/net/arp.h>
#include <mazu/selftest.h>
#include <mazu/time.h>

/* The tests reset, age, and restore live table entries. Write them as the
 * production writers do, under arp_table_lock and through the entry's seqcount,
 * so the counter keeps counting and a lockless reader sees an entry whole.
 */
static void arp_test_ent_set(sz i, const struct arp_table_ent *v)
{
    u64 flags = spin_lock_irqsave(&arp_table_lock);
    if (v->is_used)
        arp_table_ent_store(&global_arp_table[i], v->ip_addr, v->mac_addr,
                            v->added_ms);
    else
        arp_table_ent_clear(&global_arp_table[i]);
    spin_unlock_irqrestore(&arp_table_lock, flags);
}

/* Test: ARP defend interval constant is reasonable (1-60 seconds). */
static i32 test_arp_defend_rate_limit(void)
{
    if (ARP_DEFEND_INTERVAL_MS < 1000 || ARP_DEFEND_INTERVAL_MS > 60000)
        return 1;
    return 0;
}

DEFINE_SELFTEST(arp_defend_rate_limit, test_arp_defend_rate_limit);

static i32 test_arp_lookup_expired_snapshot(void)
{
    struct arp_table_ent saved[GLOBAL_ARP_TABLE_SIZE];
    struct ipv4_addr ip = ipv4_addr_new(10, 0, 2, 20);
    struct mac_addr mac = mac_addr_new(0x02, 0x00, 0x00, 0x00, 0x00, 0x20);
    u64 now = time_current_ms().ms;

    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        saved[i] = global_arp_table[i];
    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        arp_test_ent_set(i, &(struct arp_table_ent) {0});

    i32 rc = 0;

    arp_test_ent_set(
        0,
        &(struct arp_table_ent) {
            .is_used = true, .ip_addr = ip, .mac_addr = mac, .added_ms = now});
    if (arp_lookup_mac_addr(ip).is_none) {
        rc = 1;
        goto out;
    }

    struct arp_table_ent aged = global_arp_table[0];
    aged.added_ms = now - ARP_ENTRY_TTL_MS;
    arp_test_ent_set(0, &aged);

    if (!arp_lookup_mac_addr(ip).is_none) {
        rc = 2;
        goto out;
    }
    if (!global_arp_table[0].is_used) {
        rc = 3;
        goto out;
    }

out:
    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        arp_test_ent_set(i, &saved[i]);

    return rc;
}

DEFINE_SELFTEST(arp_lookup_expired_snapshot, test_arp_lookup_expired_snapshot);

/* A reply for an entry past its TTL must refresh it in place, without treating
 * the stale MAC as the old one: its lookup is none, and the debug print, whose
 * arguments are always evaluated, must not unwrap it.
 */
static i32 test_arp_stale_refresh(void)
{
    struct arp_table_ent saved[GLOBAL_ARP_TABLE_SIZE];
    struct ipv4_addr ip = ipv4_addr_new(10, 0, 2, 21);
    struct mac_addr old_mac = mac_addr_new(0x02, 0x00, 0x00, 0x00, 0x00, 0x21);
    struct mac_addr new_mac = mac_addr_new(0x02, 0x00, 0x00, 0x00, 0x00, 0x22);
    u64 now = time_current_ms().ms;

    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        saved[i] = global_arp_table[i];
    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        arp_test_ent_set(i, &(struct arp_table_ent) {0});
    arp_test_ent_set(
        0, &(struct arp_table_ent) {.is_used = true,
                                    .ip_addr = ip,
                                    .mac_addr = old_mac,
                                    .added_ms = now - ARP_ENTRY_TTL_MS});

    struct netdev dev = {0};
    dev.ip_addr = ipv4_addr_new(10, 0, 2, 15);
    dev.mac_addr = mac_addr_new(0x02, 0x00, 0x00, 0x00, 0x00, 0x0f);

    byte frame[sizeof(struct arp_header) +
               sizeof(struct ip_ethernet_arp_payload)] = {0};
    struct arp_header *hdr = (struct arp_header *) frame;
    hdr->htype = net_u16_from_u16(ARP_HTYPE_ETHERNET);
    hdr->ptype = net_u16_from_u16(ETHERNET_PTYPE_IPV4);
    hdr->hlen = sizeof(struct mac_addr);
    hdr->plen = sizeof(struct ipv4_addr);
    hdr->opcode = net_u16_from_u16(ARP_OPCODE_REPLY);
    struct ip_ethernet_arp_payload *pl =
        (struct ip_ethernet_arp_payload *) (frame + sizeof(struct arp_header));
    pl->src_mac = new_mac;
    pl->src_ip = ip;
    pl->dest_mac = dev.mac_addr;
    pl->dest_ip = dev.ip_addr;

    struct input_packet pkt = {
        .netdev = &dev,
        .data = byte_buf_new(frame, sizeof(frame), sizeof(frame)),
        .proto = ETHERNET_PTYPE_ARP,
    };
    static byte tmp_mem[1024];
    static byte sb_mem[1024];
    struct arena tmp = arena_new(byte_array_new(tmp_mem, sizeof(tmp_mem)));
    struct send_buf sb =
        send_buf_new(arena_new(byte_array_new(sb_mem, sizeof(sb_mem))));

    i32 rc = 0;
    if (arp_handle_packet(&pkt, sb, tmp).is_error) {
        rc = 1;
        goto out;
    }
    struct option_mac_addr got = arp_lookup_mac_addr(ip);
    if (got.is_none ||
        !mac_addr_is_equal(option_mac_addr_checked(got), new_mac)) {
        rc = 2;
        goto out;
    }
    sz entries = 0;
    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        if (global_arp_table[i].is_used &&
            ipv4_addr_is_equal(global_arp_table[i].ip_addr, ip))
            entries++;
    if (entries != 1) {
        rc = 3;
        goto out;
    }

    /* The update itself must report a stale same-IP entry as having no live
     * mapping, and a live one as having one.
     */
    arp_test_ent_set(
        0, &(struct arp_table_ent) {.is_used = true,
                                    .ip_addr = ip,
                                    .mac_addr = old_mac,
                                    .added_ms = now - ARP_ENTRY_TTL_MS});
    struct result_bool upd = arp_table_update_or_insert(ip, new_mac);
    if (upd.is_error || result_bool_checked(upd)) {
        rc = 4;
        goto out;
    }
    upd = arp_table_update_or_insert(ip, new_mac);
    if (upd.is_error || !result_bool_checked(upd))
        rc = 5;

out:
    for (sz i = 0; i < GLOBAL_ARP_TABLE_SIZE; i++)
        arp_test_ent_set(i, &saved[i]);
    return rc;
}

DEFINE_SELFTEST(arp_stale_refresh, test_arp_stale_refresh);
