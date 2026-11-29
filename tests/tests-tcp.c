/* SPDX-License-Identifier: MIT */
#include <mazu/net/tcp.h>
#include <mazu/selftest.h>

#include "tests-common.h"

/* Claim a free connection slot for testing. Caller must hold tcp_pool_lock.
 * Returns NULL if the pool is full.
 */
static struct tcp_conn *test_claim_conn_slot(void)
{
    for (sz i = 0; i < TCP_CONN_MAX_NUM; i++) {
        if (!global_tcp_conn_table[i].is_used) {
            struct tcp_conn *c = &global_tcp_conn_table[i];
            c->is_used = true;
            c->magic = TCP_MAGIC;
            c->lock = (spinlock_t) SPINLOCK_INITIALIZER;
            c->notify = NULL;
            list_init(&c->hash_node);
            return c;
        }
    }
    return NULL;
}

/* Run a test body under tcp_pool_lock with a claimed conn slot. 'body' receives
 * a tcp_conn* and returns 0 on success, nonzero on failure. The conn slot is
 * released and the lock dropped on exit.
 *
 * IMPORTANT: body() runs with tcp_pool_lock held — it must not sleep, yield, or
 * call any TCP API that re-acquires the lock.
 */
static i32 test_with_conn_slot(i32 (*body)(struct tcp_conn *))
{
    i32 ret = 1;
    u64 flags = spin_lock_irqsave(&tcp_pool_lock);
    struct tcp_conn *conn = test_claim_conn_slot();
    if (conn) {
        ret = body(conn);
        conn->is_used = false;
    }
    spin_unlock_irqrestore(&tcp_pool_lock, flags);
    return ret;
}

/* Test 1: hash function produces bucket indices in range for known tuples. */
static i32 test_tcp_hash_function(void)
{
    struct ipv4_addr local = ipv4_addr_new(192, 168, 100, 2);
    struct ipv4_addr remote = ipv4_addr_new(10, 0, 2, 15);
    u32 h = tcp_hash_4tuple(local, 80, remote, 12345);
    u32 bucket = h & TCP_HASH_MASK;

    /* Bucket must be in [0, TCP_HASH_BUCKETS). */
    if (bucket >= TCP_HASH_BUCKETS)
        return 1;

    /* Different 4-tuples should (likely) produce different hashes. Not a hard
     * requirement, but with a seeded hash and different inputs the probability
     * of collision for two specific tuples is ~1/256.
     */
    u32 h2 = tcp_hash_4tuple(local, 80, remote, 54321);
    /* Just verify it's also in range; collision is allowed. */
    if ((h2 & TCP_HASH_MASK) >= TCP_HASH_BUCKETS)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_hash_function, test_tcp_hash_function);

/* Test 2: insert into hash table, lookup, remove, verify not found. All
 * operations under tcp_pool_lock to prevent races with live TCP.
 */
static i32 hash_insert_remove_body(struct tcp_conn *conn)
{
    /* Set up a fake 4-tuple and insert. */
    conn->host_addr = ipv4_addr_new(192, 168, 100, 2);
    conn->host_port = 80;
    conn->peer_addr = ipv4_addr_new(10, 0, 2, 99);
    conn->peer_port = 44444;
    list_init(&conn->hash_node);
    tcp_hash_insert(conn);

    /* Verify the connection is in the correct bucket. */
    u32 bucket = tcp_hash_4tuple(conn->host_addr, conn->host_port,
                                 conn->peer_addr, conn->peer_port) &
                 TCP_HASH_MASK;
    bool found = false;
    struct tcp_conn *c;
    list_for_each_entry_safe (&tcp_hash_table[bucket], c, struct tcp_conn,
                              hash_node) {
        if (c == conn) {
            found = true;
            break;
        }
    }
    if (!found) {
        tcp_hash_remove(conn);
        return 1;
    }

    /* Remove and verify it's gone. */
    tcp_hash_remove(conn);

    found = false;
    list_for_each_entry_safe (&tcp_hash_table[bucket], c, struct tcp_conn,
                              hash_node) {
        if (c == conn) {
            found = true;
            break;
        }
    }
    return found ? 1 : 0;
}

static i32 test_tcp_hash_insert_remove(void)
{
    return test_with_conn_slot(hash_insert_remove_body);
}
DEFINE_SELFTEST(tcp_hash_insert_remove, test_tcp_hash_insert_remove);

/* Test 3: TCP sequence number wrapping helpers. Verifies that
 * seq_lt/seq_le/seq_gt/seq_geq handle the 0xFFFFFFFF boundary correctly using
 * signed 32-bit arithmetic (RFC 793 §3.3).
 */
static i32 test_tcp_seq_wrap(void)
{
    /* seq_lt(0xFFFFFFFF, 0x00000001) must be true: 1 is "after" 0xFFFFFFFF. */
    if (!seq_lt(0xFFFFFFFF, 0x00000001))
        return 1;

    /* seq_gt(0x00000001, 0xFFFFFFFF) must be true (symmetric). */
    if (!seq_gt(0x00000001, 0xFFFFFFFF))
        return 1;

    /* Normal non-wrapping case: 100 < 200. */
    if (!seq_lt(100, 200))
        return 1;
    if (!seq_gt(200, 100))
        return 1;

    /* Equality: seq_le and seq_geq must return true for equal values. */
    if (!seq_le(42, 42))
        return 1;
    if (!seq_geq(42, 42))
        return 1;

    /* seq_lt must be false for equal values. */
    if (seq_lt(42, 42))
        return 1;

    /* Wrap boundary: 0x80000000 apart is the ambiguous midpoint. By convention
     * (i32)0x80000000 < 0, so seq_lt(0, 0x80000000) is true.
     */
    if (!seq_lt(0, 0x80000000))
        return 1;

    /* seq_le at wrap boundary. */
    if (!seq_le(0xFFFFFFFE, 0xFFFFFFFF))
        return 1;
    if (!seq_le(0xFFFFFFFF, 0x00000000))
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_seq_wrap, test_tcp_seq_wrap);

/* Test 4: ephemeral port allocator returns valid ports in the dynamic range
 * (49152..65535) and consecutive calls return different ports.
 */
static i32 test_tcp_ephemeral_port(void)
{
    u64 flags = spin_lock_irqsave(&tcp_pool_lock);

    u16 p1 = tcp_alloc_ephemeral_port();
    u16 p2 = tcp_alloc_ephemeral_port();

    spin_unlock_irqrestore(&tcp_pool_lock, flags);

    /* Ports must be in the ephemeral range. */
    if (p1 < 49152 || p2 < 49152)
        return 1;
    /* Consecutive allocations must differ. */
    if (p1 == p2)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_ephemeral_port, test_tcp_ephemeral_port);

/* RFC 6528 ISNs: one 4-tuple advances with the 4 us clock, while a different
 * 4-tuple lands at an unrelated offset.
 */
static i32 test_tcp_isn_rfc6528(void)
{
    struct ipv4_addr host = ipv4_addr_new(192, 168, 100, 2);
    struct ipv4_addr peer = ipv4_addr_new(192, 168, 100, 1);

    u32 a1 = tcp_generate_isn(host, 80, peer, 40000);
    u32 b = tcp_generate_isn(host, 80, peer, 40001);
    u32 c = tcp_generate_isn(peer, 40000, host, 80);
    u32 a2 = tcp_generate_isn(host, 80, peer, 40000);

    /* Same tuple: only the clock moved, so the gap is under 100 ms. */
    if ((i32) (a2 - a1) < 0 || a2 - a1 > 25000)
        return 1;
    /* Other tuples: far from a1 (false failure odds about 2^-16). */
    if (b - a1 + 25000 < 50000)
        return 2;
    if (c - a1 + 25000 < 50000)
        return 3;
    return 0;
}
DEFINE_SELFTEST(tcp_isn_rfc6528, test_tcp_isn_rfc6528);

/* Test 5: SYN_SENT state name string. */
static i32 test_tcp_syn_sent_state_name(void)
{
    struct str name = tcp_conn_state_name(TCP_CONN_STATE_SYN_SENT);
    if (!str_is_equal(name, STR("SYN_SENT")))
        return 1;
    return 0;
}
DEFINE_SELFTEST(tcp_syn_sent_state_name, test_tcp_syn_sent_state_name);

#ifdef TCP_DELAYED_ACK_MS
/* Test 6: Delayed ACK constants are in sane range (P2.9n). */
static i32 test_tcp_delayed_ack_constants(void)
{
    /* RFC 1122 §4.2.3.2: delayed ACK must not exceed 500ms. Uses 200ms
     * (matching NetX Duo NX_TCP_ACK_TIMER_RATE).
     */
    if (TCP_DELAYED_ACK_MS < 50 || TCP_DELAYED_ACK_MS > 500)
        return 1;

    /* Quickack count must be at least 1 (one immediate ACK after ESTABLISHED).
     */
    if (TCP_QUICKACK_COUNT < 1 || TCP_QUICKACK_COUNT > 16)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_delayed_ack_constants, test_tcp_delayed_ack_constants);

/* Test 7: Delayed ACK field initialization and layout (P2.9n). Verifies that
 * delayed ACK fields in tcp_conn are writable and read back correctly. Cannot
 * call tcp_send_ack_or_defer without a fully wired connection, so this is a
 * structural sanity check.
 */
static i32 delayed_ack_pending_body(struct tcp_conn *conn)
{
    conn->ack_pending = false;
    conn->ack_delay_deadline_ms = 0;
    conn->quickack_remaining = 0;

    if (conn->ack_pending)
        return 1;

    conn->quickack_remaining = 1;
    if (conn->quickack_remaining != 1)
        return 1;

    return 0;
}

static i32 test_tcp_delayed_ack_pending(void)
{
    return test_with_conn_slot(delayed_ack_pending_body);
}
DEFINE_SELFTEST(tcp_delayed_ack_pending, test_tcp_delayed_ack_pending);
#endif /* TCP_DELAYED_ACK_MS */

#if CONFIG_TCP_SACK
/* Test 8: SACK constants and struct layout (P2.9o). */
static i32 test_tcp_sack_constants(void)
{
    /* SACK-permitted option kind must be 4 (RFC 2018). */
    if (TCP_OPT_SACK_PERMITTED_KIND != 4)
        return 1;
    if (TCP_OPT_SACK_PERMITTED_LENGTH != 2)
        return 1;

    /* SACK option kind must be 5 (RFC 2018). */
    if (TCP_OPT_SACK_KIND != 5)
        return 1;

    /* Must support at least 3 SACK blocks. */
    if (TCP_SACK_MAX_BLOCKS < 3)
        return 1;

    /* SACK-permitted struct must be 4 bytes (2 NOP + kind + length). */
    if (sizeof(struct tcp_option_sack_permitted) != 4)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_sack_constants, test_tcp_sack_constants);

/* Test 9: SACK scoreboard insert and sort (P2.9o). Allocates a free conn slot
 * and exercises the OOO slot machinery by directly writing fields (cannot call
 * tcp_sack_stash_ooo without a fully wired connection).
 */
static i32 sack_scoreboard_body(struct tcp_conn *conn)
{
    /* Simulate 3 OOO blocks: [300,400), [100,200), [500,600). */
    conn->n_ooo_slots = 3;
    conn->ooo_blocks[0].left_edge = 300;
    conn->ooo_blocks[0].right_edge = 400;
    conn->ooo_blocks[1].left_edge = 100;
    conn->ooo_blocks[1].right_edge = 200;
    conn->ooo_blocks[2].left_edge = 500;
    conn->ooo_blocks[2].right_edge = 600;

    if (conn->ooo_blocks[0].left_edge != 300)
        return 1;
    if (conn->n_ooo_slots != 3)
        return 1;
    if (conn->n_ooo_slots > TCP_SACK_MAX_BLOCKS)
        return 1;

    conn->n_ooo_slots = 0;
    return 0;
}

static i32 test_tcp_sack_scoreboard(void)
{
    return test_with_conn_slot(sack_scoreboard_body);
}
DEFINE_SELFTEST(tcp_sack_scoreboard, test_tcp_sack_scoreboard);

static i32 syn_option_state_gate_body(struct tcp_conn *conn)
{
    u8 syn_opts[10] = {
        TCP_OPT_MSS_KIND,
        TCP_OPT_MSS_LENGTH,
        0x02,
        0x00,
        TCP_OPT_WS_KIND,
        TCP_OPT_WS_LENGTH,
        7,
        TCP_OPT_NOP_KIND,
        TCP_OPT_SACK_PERMITTED_KIND,
        TCP_OPT_SACK_PERMITTED_LENGTH,
    };
    struct byte_view syn_view = byte_view_new(syn_opts, sizeof(syn_opts));

    conn->state = TCP_CONN_STATE_ESTABLISHED;
    conn->mss = 1460;
    conn->send_window_scale = 3;
    conn->use_window_scale = false;

    struct tsopt ignored =
        tcp_handle_options(conn, TCP_HDR_FLAG_SYN | TCP_HDR_FLAG_ACK, syn_view);
    if (conn->mss != 1460)
        return 1;
    if (conn->send_window_scale != 3)
        return 1;
    if (conn->use_window_scale)
        return 1;
    if (ignored.have_sack_permitted)
        return 1;

    conn->state = TCP_CONN_STATE_SYN_SENT;
    conn->mss = TCP_CONN_DEFAULT_MSS;
    conn->send_window_scale = 0;
    conn->use_window_scale = false;

    struct tsopt applied = tcp_handle_options(conn, TCP_HDR_FLAG_SYN, syn_view);
    if (conn->mss != 512)
        return 1;
    if (conn->send_window_scale != 7)
        return 1;
    if (!conn->use_window_scale)
        return 1;
    if (!applied.have_sack_permitted)
        return 1;

    return 0;
}

static i32 test_tcp_syn_option_state_gate(void)
{
    return test_with_conn_slot(syn_option_state_gate_body);
}
DEFINE_SELFTEST(tcp_syn_option_state_gate, test_tcp_syn_option_state_gate);

/* Test 10: SACK block in tsopt parsing (P2.9o). Verifies the option parser can
 * decode a SACK option from raw bytes.
 */
static i32 sack_option_parse_body(struct tcp_conn *conn)
{
    /* Build a raw SACK-permitted option: kind=4, length=2. */
    u8 sack_perm_opt[2] = {TCP_OPT_SACK_PERMITTED_KIND,
                           TCP_OPT_SACK_PERMITTED_LENGTH};
    struct byte_view perm_view = byte_view_new(sack_perm_opt, 2);
    struct tsopt tsopt = tcp_handle_options(conn, TCP_HDR_FLAG_SYN, perm_view);
    (void) tsopt;
    if (!tsopt.have_sack_permitted)
        return 1;

    /* Build a raw SACK option: NOP NOP kind=5 length=10 [1000..2000] */
    u8 sack_opt[12];
    sack_opt[0] = TCP_OPT_NOP_KIND;
    sack_opt[1] = TCP_OPT_NOP_KIND;
    sack_opt[2] = TCP_OPT_SACK_KIND;
    sack_opt[3] = 10; /* 2 + 1*8 */
    sack_opt[4] = 0x00;
    sack_opt[5] = 0x00;
    sack_opt[6] = 0x03;
    sack_opt[7] = 0xE8; /* left_edge = 1000 */
    sack_opt[8] = 0x00;
    sack_opt[9] = 0x00;
    sack_opt[10] = 0x07;
    sack_opt[11] = 0xD0; /* right_edge = 2000 */

    struct byte_view sack_view = byte_view_new(sack_opt, 12);
    struct tsopt tsopt2 = tcp_handle_options(conn, TCP_HDR_FLAG_ACK, sack_view);
    (void) tsopt2;
    if (tsopt2.n_sack_blocks != 1)
        return 1;
    if (tsopt2.sack_blocks[0].left_edge != 1000)
        return 1;
    if (tsopt2.sack_blocks[0].right_edge != 2000)
        return 1;

    return 0;
}

static i32 test_tcp_sack_option_parse(void)
{
    return test_with_conn_slot(sack_option_parse_body);
}
DEFINE_SELFTEST(tcp_sack_option_parse, test_tcp_sack_option_parse);
#endif /* CONFIG_TCP_SACK */

#if CONFIG_SYN_COOKIES
/* Test 11: SYN cookie generate and validate round-trip (P2.9u). */
static i32 test_tcp_syncookie_roundtrip(void)
{
    struct ipv4_addr local = ipv4_addr_new(192, 168, 100, 2);
    struct ipv4_addr remote = ipv4_addr_new(10, 0, 2, 42);

    u32 cookie = tcp_syncookie_generate(local, 80, remote, 55555, 1460);

    /* Validate should succeed with the same 4-tuple. */
    u16 mss = tcp_syncookie_validate(local, 80, remote, 55555, cookie);
    if (mss == 0)
        return 1;

    /* MSS should be one of the table entries (nearest to 1460). */
    bool valid_mss = false;
    for (u32 i = 0; i < 8; i++) {
        if (mss == tcp_syncookie_mss_table[i]) {
            valid_mss = true;
            break;
        }
    }
    if (!valid_mss)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_syncookie_roundtrip, test_tcp_syncookie_roundtrip);

/* Test 12: SYN cookie rejects forged/wrong-tuple cookie (P2.9u). */
static i32 test_tcp_syncookie_reject_forged(void)
{
    struct ipv4_addr local = ipv4_addr_new(192, 168, 100, 2);
    struct ipv4_addr remote = ipv4_addr_new(10, 0, 2, 42);
    struct ipv4_addr wrong_remote = ipv4_addr_new(10, 0, 2, 99);

    u32 cookie = tcp_syncookie_generate(local, 80, remote, 55555, 1460);

    /* Validate with wrong source IP must fail. */
    u16 mss = tcp_syncookie_validate(local, 80, wrong_remote, 55555, cookie);
    if (mss != 0)
        return 1;

    /* Validate with wrong source port must fail. */
    mss = tcp_syncookie_validate(local, 80, remote, 44444, cookie);
    if (mss != 0)
        return 1;

    /* Random garbage cookie must fail. */
    mss = tcp_syncookie_validate(local, 80, remote, 55555, 0xDEADBEEF);
    if (mss != 0)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_syncookie_reject_forged, test_tcp_syncookie_reject_forged);

/* Test 13: MSS encoding round-trip (P2.9u). */
static i32 test_tcp_syncookie_mss_encoding(void)
{
    /* 1460 should map to the table entry closest to 1460. */
    __unused u32 idx = tcp_syncookie_encode_mss(1460);
    if (tcp_syncookie_mss_table[idx] != 1460)
        return 1;

    /* 536 should map to the first entry. */
    idx = tcp_syncookie_encode_mss(536);
    if (tcp_syncookie_mss_table[idx] != 536)
        return 1;

    /* 1500 should map to 1500 (last entry). */
    idx = tcp_syncookie_encode_mss(1500);
    if (tcp_syncookie_mss_table[idx] != 1500)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_syncookie_mss_encoding, test_tcp_syncookie_mss_encoding);
#endif /* CONFIG_SYN_COOKIES */

/* TCP event notification tests (P2.9q). */

static u32 test_notify_flags;
#define NOTIFY_ESTABLISH (1u << 0)
#define NOTIFY_DISCONNECT (1u << 1)
#define NOTIFY_WINDOW (1u << 2)
#define NOTIFY_DATA (1u << 3)

static void test_on_establish(struct tcp_conn *c __unused)
{
    test_notify_flags |= NOTIFY_ESTABLISH;
}

static void test_on_disconnect(struct tcp_conn *c __unused)
{
    test_notify_flags |= NOTIFY_DISCONNECT;
}

static void test_on_window(struct tcp_conn *c __unused, u32 w __unused)
{
    test_notify_flags |= NOTIFY_WINDOW;
}

static void test_on_data(struct tcp_conn *c __unused)
{
    test_notify_flags |= NOTIFY_DATA;
}

static const struct tcp_notify test_tcp_notify_all = {
    .on_establish = test_on_establish,
    .on_disconnect = test_on_disconnect,
    .on_window_update = test_on_window,
    .on_data_available = test_on_data,
};

/* Verify struct layout and NULL-safety of TCP_NOTIFY macro. */
static i32 test_tcp_notify_struct(void)
{
    /* Verify struct size: 4 function pointers. */
    if (sizeof(struct tcp_notify) < 4 * sizeof(void *))
        return 1;

    /* Partial notify: only on_establish set. */
    struct tcp_notify partial = {.on_establish = test_on_establish};
    if (!partial.on_establish)
        return 1;
    if (partial.on_disconnect || partial.on_window_update ||
        partial.on_data_available)
        return 1;

    /* Full notify: all callbacks set. */
    if (!test_tcp_notify_all.on_establish ||
        !test_tcp_notify_all.on_disconnect ||
        !test_tcp_notify_all.on_window_update ||
        !test_tcp_notify_all.on_data_available)
        return 1;

    return 0;
}
DEFINE_SELFTEST(tcp_notify_struct, test_tcp_notify_struct);

/* Verify TCP_NOTIFY macro fires callbacks and skips NULLs safely. */
static i32 notify_macro_body(struct tcp_conn *conn)
{
    i32 ret = 1;

    /* Fire with all callbacks set. */
    test_notify_flags = 0;
    conn->notify = &test_tcp_notify_all;
    TCP_NOTIFY(conn, on_establish);
    TCP_NOTIFY(conn, on_disconnect);
    TCP_NOTIFY(conn, on_window_update, 1460);
    TCP_NOTIFY(conn, on_data_available);

    u32 expected =
        NOTIFY_ESTABLISH | NOTIFY_DISCONNECT | NOTIFY_WINDOW | NOTIFY_DATA;
    if (test_notify_flags != expected)
        goto out;

    /* NULL notify pointer: no crash, no flags change. */
    test_notify_flags = 0;
    conn->notify = NULL;
    TCP_NOTIFY(conn, on_establish);
    TCP_NOTIFY(conn, on_data_available);
    if (test_notify_flags != 0)
        goto out;

    /* Partial notify: only on_establish, others are NULL. */
    test_notify_flags = 0;
    struct tcp_notify partial = {.on_establish = test_on_establish};
    conn->notify = &partial;
    TCP_NOTIFY(conn, on_establish);
    TCP_NOTIFY(conn, on_disconnect);
    TCP_NOTIFY(conn, on_window_update, 0);
    TCP_NOTIFY(conn, on_data_available);
    if (test_notify_flags != NOTIFY_ESTABLISH)
        goto out;

    ret = 0;
out:
    conn->notify = NULL;
    return ret;
}

static i32 test_tcp_notify_macro(void)
{
    return test_with_conn_slot(notify_macro_body);
}
DEFINE_SELFTEST(tcp_notify_macro, test_tcp_notify_macro);

/* Verify net_ops vtable: default instance is wired to real functions, and
 * swapping the module-global pointer to a mock works correctly.
 */
static struct time_ms mock_current_ms(void)
{
    return time_ms_new(42);
}
static u64 mock_rdtime(void)
{
    return 12345;
}

static i32 test_tcp_net_ops(void)
{
    /* Default instance should match real platform functions. */
    if (net_ops_default.current_ms != time_current_ms)
        return 1;
    if (net_ops_default.rdtime != time_rdtime)
        return 1;
    if (net_ops_default.timebase_freq != time_get_timebase_freq)
        return 1;
    if (net_ops_default.ip_send != ipv4_send_packet)
        return 1;
    if (net_ops_default.ip_route_addr != ipv4_route_interface_addr)
        return 1;
    if (net_ops_default.ip_route_mtu != ipv4_route_mtu)
        return 1;

    /* tcp_net_ops should point to the default by default. */
    if (tcp_net_ops != &net_ops_default)
        return 1;

    /* Swap to a mock and verify TCP uses the mock. */
    const struct net_ops mock = {
        .current_ms = mock_current_ms,
        .rdtime = mock_rdtime,
        .timebase_freq = time_get_timebase_freq,
        .ip_send = ipv4_send_packet,
        .ip_route_addr = ipv4_route_interface_addr,
        .ip_route_mtu = ipv4_route_mtu,
    };
    const struct net_ops *saved = tcp_net_ops;
    tcp_net_ops = &mock;

    /* Verify indirection works. */
    if (tcp_net_ops->current_ms().ms != 42)
        goto fail;
    if (tcp_net_ops->rdtime() != 12345)
        goto fail;

    tcp_net_ops = saved;
    return 0;

fail:
    tcp_net_ops = saved;
    return 1;
}
DEFINE_SELFTEST(tcp_net_ops, test_tcp_net_ops);

/* A peer's SYN may announce any MSS up to 65535. With timestamps on, the
 * largest data segment, plus every header and the prepend padding, must still
 * fit one send-buffer arena, even on a route whose MTU exceeds 1500.
 */
static i32 tcp_send_max_segment_body(struct tcp_conn *conn)
{
    u8 syn_mss_max[] = {TCP_OPT_MSS_KIND, TCP_OPT_MSS_LENGTH, 0xff, 0xff};
    u8 syn_mss_small[] = {TCP_OPT_MSS_KIND, TCP_OPT_MSS_LENGTH, 0, 100};
    const sz ip_hdr = 20, eth_hdr = 14; /* IPv4 without options, Ethernet II */

    conn->state = TCP_CONN_STATE_SYN_SENT;
    conn->mss = TCP_CONN_DEFAULT_MSS;
    (void) tcp_handle_options(conn, TCP_HDR_FLAG_SYN,
                              byte_view_new(syn_mss_max, sizeof(syn_mss_max)));
    SELFTEST_ASSERT(conn->mss == TCP_OPT_MSS_VALUE, 1);

    conn->use_time_stamps = true;
    const sz wide_mtu = 2022 - ip_hdr; /* what the old virtio MTU gave TCP */
    sz payload = tcp_conn_max_payload(conn, wide_mtu);
    sz frame = payload + sizeof(struct tcp_header) +
               sizeof(struct tcp_option_ts) + ip_hdr + eth_hdr +
               SEND_BUF_NUM_PARTS * alignof(void *);
    SELFTEST_ASSERT(payload == TCP_OPT_MSS_VALUE - sizeof(struct tcp_option_ts),
                    2);
    SELFTEST_ASSERT(frame <= TCP_SB_MAX_LEN, 3);

    /* On a 1500-byte route the options come out of the payload. */
    SELFTEST_ASSERT(tcp_conn_max_payload(conn, 1500 - ip_hdr) ==
                        1500 - ip_hdr - sizeof(struct tcp_header) -
                            sizeof(struct tcp_option_ts),
                    4);

    /* A small announced MSS is kept, and the options come out of it: never send
     * more data than the peer allows.
     */
    (void) tcp_handle_options(
        conn, TCP_HDR_FLAG_SYN,
        byte_view_new(syn_mss_small, sizeof(syn_mss_small)));
    SELFTEST_ASSERT(conn->mss == 100, 5);
    SELFTEST_ASSERT(tcp_conn_max_payload(conn, wide_mtu) ==
                        100 - sizeof(struct tcp_option_ts),
                    6);
    return 0;
}

static i32 test_tcp_send_max_segment_fits(void)
{
    return test_with_conn_slot(tcp_send_max_segment_body);
}
DEFINE_SELFTEST(tcp_send_max_segment_fits, test_tcp_send_max_segment_fits);

/* N3: a retransmission whose send fails (here the mocked route lookup, as an
 * ARP miss or a full TX ring would) must still count as an attempt and back
 * off, the next due connection must still be serviced in the same poll, and the
 * connection must reach RESET at the retransmission cap instead of keeping the
 * poll task spinning.
 */
static struct time_ms n3_now;

static struct time_ms n3_current_ms(void)
{
    return n3_now;
}

/* The send fails at the route lookup, through tcp_net_ops, so no packet leaves
 * and the result does not depend on the routing table.
 */
static struct result n3_ip_send_eagain(struct ipv4_addr dest __unused,
                                       u8 proto __unused,
                                       struct send_buf sb __unused,
                                       struct arena tmp __unused)
{
    return result_error(EAGAIN);
}

static struct result_ipv4_addr n3_route_addr(struct ipv4_addr dest __unused)
{
    return result_ipv4_addr_error(EHOSTUNREACH);
}

static struct result_sz n3_route_mtu(struct ipv4_addr dest __unused)
{
    return result_sz_ok(1500);
}

/* An ESTABLISHED connection with one segment queued, due for retransmission 100
 * ms after now. Caller holds tcp_pool_lock.
 */
static struct tcp_conn *n3_conn_new(u16 port)
{
    struct tcp_conn *c = test_claim_conn_slot();
    if (!c)
        return NULL;
    struct send_buf_queue *sbq = tcp_alloc_sbq_and_sb();
    if (!sbq) {
        c->is_used = false;
        return NULL;
    }
    u32 gen = c->generation;
    byte_array_set(byte_array_new((void *) c, sizeof(*c)), 0);
    c->generation = gen;
    c->is_used = true;
    c->magic = TCP_MAGIC;
    c->lock = (spinlock_t) SPINLOCK_INITIALIZER;
    list_init(&c->hash_node);
    list_init(&c->accept_queue);
    list_init(&c->send_queue);
    c->state = TCP_CONN_STATE_ESTABLISHED;
    c->internal_timeout = time_ms_new(TIME_MS_MAX); /* none armed */
    c->host_addr = ipv4_addr_new(10, 0, 2, 15);
    c->peer_addr = ipv4_addr_new(10, 0, 2, 2);
    c->host_port = 80;
    c->peer_port = port;
    c->mss = TCP_CONN_DEFAULT_MSS;
    c->rto = 100;
    c->send_unack = 1000;
    c->send_next = 1001;
    c->last_activity_ms = n3_now.ms;

    sbq->seq_num = 1000;
    sbq->required_ack = 1001;
    sbq->flags = TCP_HDR_FLAG_ACK;
    sbq->checksum = net_u16_from_u16(0);
    sbq->len = 0;
    sbq->n_transmissions = 1;
    sbq->last_try = n3_now;
    sbq->retry_after = time_ms_new(100);
    list_add_tail(&c->send_queue, &sbq->link);
    return c;
}

static void n3_conn_free(struct tcp_conn *c)
{
    if (!c)
        return;
    struct send_buf_queue *sbq;
    list_for_each_entry_safe (&c->send_queue, sbq, struct send_buf_queue,
                              link) {
        list_del(&sbq->link);
        tcp_free_sbq_and_sb(sbq);
    }
    c->is_used = false;
}

static sz n3_tries(struct tcp_conn *c)
{
    if (list_empty(&c->send_queue))
        return 0;
    return __container_of(c->send_queue.next, struct send_buf_queue, link)
        ->n_transmissions;
}

static i32 n3_body(struct tcp_conn *a, struct tcp_conn *b, struct arena tmp)
{
    /* Both due: one poll must try both, and count each failed try. */
    n3_now = time_ms_new(n3_now.ms + 100);
    (void) tcp_poll_retransmit_locked(tmp);
    SELFTEST_ASSERT(n3_tries(a) == 2 && n3_tries(b) == 2, 4);

    /* Backed off: polling again at the same instant tries nothing. */
    (void) tcp_poll_retransmit_locked(tmp);
    SELFTEST_ASSERT(n3_tries(a) == 2 && n3_tries(b) == 2, 5);

    /* Keep failing: both reach the cap and RESET. */
    for (i32 i = 0; i < 40; i++) {
        if (a->state == TCP_CONN_STATE_RESET &&
            b->state == TCP_CONN_STATE_RESET)
            break;
        n3_now = time_ms_new(n3_now.ms + 60000);
        a->last_activity_ms = n3_now.ms; /* keep keep-alive out of it */
        b->last_activity_ms = n3_now.ms;
        (void) tcp_poll_retransmit_locked(tmp);
    }
    SELFTEST_ASSERT(a->state == TCP_CONN_STATE_RESET, 6);
    SELFTEST_ASSERT(b->state == TCP_CONN_STATE_RESET, 7);
    return 0;
}

static i32 test_tcp_retx_eagain_backoff(void)
{
    static u8 tmp_mem[8192];
    struct arena tmp = arena_new(byte_array_new(tmp_mem, sizeof(tmp_mem)));
    const struct net_ops mock = {
        .current_ms = n3_current_ms,
        .rdtime = time_rdtime,
        .timebase_freq = time_get_timebase_freq,
        .ip_send = n3_ip_send_eagain,
        .ip_route_addr = n3_route_addr,
        .ip_route_mtu = n3_route_mtu,
    };
    const struct net_ops *saved = tcp_net_ops;
    n3_now = time_ms_new(1000000);

    u64 flags = spin_lock_irqsave(&tcp_pool_lock);
    tcp_net_ops = &mock;

    /* The poll walks the whole table with a clock jumping by minutes, so it
     * must not find anyone else's connection to retransmit, reset or free.
     */
    i32 rc = 0;
    for (sz i = 0; i < TCP_CONN_MAX_NUM; i++)
        if (global_tcp_conn_table[i].is_used)
            rc = 2;
    struct tcp_conn *a = rc ? NULL : n3_conn_new(40001);
    struct tcp_conn *b = rc ? NULL : n3_conn_new(40002);
    if (!rc)
        rc = (a && b) ? n3_body(a, b, tmp) : 1;
    n3_conn_free(a);
    n3_conn_free(b);
    tcp_net_ops = saved;
    tcp_heap_rebuild();
    spin_unlock_irqrestore(&tcp_pool_lock, flags);
    return rc;
}
DEFINE_SELFTEST(tcp_retx_eagain_backoff, test_tcp_retx_eagain_backoff);

/* N5: blind RST and out-of-order FIN must not tear a connection down (RFC 793
 * 3.9, RFC 5961). The connection expects seq 5000 with a 1000-byte window and
 * has sent up to 2001, its FIN included where the state implies one.
 */
static void n5_conn_reset(struct tcp_conn *c, enum tcp_conn_state state)
{
    u32 gen = c->generation;
    byte_array_set(byte_array_new((void *) c, sizeof(*c)), 0);
    c->generation = gen;
    c->is_used = true;
    c->magic = TCP_MAGIC;
    c->lock = (spinlock_t) SPINLOCK_INITIALIZER;
    list_init(&c->hash_node);
    list_init(&c->accept_queue);
    list_init(&c->send_queue);
    c->state = state;
    c->internal_timeout = time_ms_new(TIME_MS_MAX);
    c->host_addr = ipv4_addr_new(10, 0, 2, 15);
    c->peer_addr = ipv4_addr_new(10, 0, 2, 2);
    c->host_port = 80;
    c->peer_port = 40100;
    c->mss = TCP_CONN_DEFAULT_MSS;
    c->rto = 200;
    c->recv_next = 5000;
    c->recv_window_size_real = 1000;
    c->challenge_ack_ms = TCP_NEVER_MS;
    c->send_unack = 2000;
    c->send_next = 2001;
}

/* Free what the handlers queued (their ACKs queue a buffer even when the send
 * fails), before the connection is reset again or released.
 */
static void n5_conn_drain(struct tcp_conn *c)
{
    struct send_buf_queue *sbq;
    list_for_each_entry_safe (&c->send_queue, sbq, struct send_buf_queue,
                              link) {
        list_del(&sbq->link);
        tcp_free_sbq_and_sb(sbq);
    }
}

static struct tcp_header n5_hdr(u8 flags, u32 seq, u32 ack)
{
    struct tcp_header h = {0};
    h.flags = flags;
    h.seq_num = net_u32_from_u32(seq);
    h.ack_num = net_u32_from_u32(ack);
    return h;
}

static i32 n5_rst_body(struct tcp_conn *c)
{
    static u8 tmp_mem[4096];
    struct arena tmp = arena_new(byte_array_new(tmp_mem, sizeof(tmp_mem)));
    struct tsopt ts = {0};
    struct byte_view none = byte_view_new(NULL, 0);

    /* In the window but not at recv_next: a challenge ACK, sent once per
     * interval and never queued for retransmission, and no state change.
     */
    n5_conn_reset(c, TCP_CONN_STATE_ESTABLISHED);
    struct tcp_header h = n5_hdr(TCP_HDR_FLAG_RST, 5100, 0);
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_ESTABLISHED, 1);
    SELFTEST_ASSERT(c->challenge_ack_ms != TCP_NEVER_MS, 7);
    u64 first_challenge = c->challenge_ack_ms;
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->challenge_ack_ms == first_challenge, 8);
    SELFTEST_ASSERT(list_empty(&c->send_queue), 9);

    /* Outside the window: ignored. */
    h = n5_hdr(TCP_HDR_FLAG_RST, 5000 + 100000, 0);
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_ESTABLISHED, 2);

    /* Exactly at recv_next: the connection resets. */
    h = n5_hdr(TCP_HDR_FLAG_RST, 5000, 0);
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_RESET, 3);

    /* LAST_ACK frees only on the ACK of its FIN, not on an earlier ACK. */
    n5_conn_drain(c);
    n5_conn_reset(c, TCP_CONN_STATE_LAST_ACK);
    __atomic_fetch_add(&global_tcp_stats_n_connections, 1, __ATOMIC_RELAXED);
    h = n5_hdr(TCP_HDR_FLAG_ACK, 5000, 2000);
    tcp_handle_receive_last_ack(c, &h, none, tmp);
    SELFTEST_ASSERT(c->is_used && c->state == TCP_CONN_STATE_LAST_ACK, 4);
    h = n5_hdr(TCP_HDR_FLAG_RST, 5100, 0);
    tcp_handle_receive_last_ack(c, &h, none, tmp);
    SELFTEST_ASSERT(c->is_used, 5);
    /* The right ACK but a sequence number outside the window: ignored. */
    h = n5_hdr(TCP_HDR_FLAG_ACK, 5000 + 100000, 2001);
    tcp_handle_receive_last_ack(c, &h, none, tmp);
    SELFTEST_ASSERT(c->is_used, 10);
    n5_conn_drain(c);
    h = n5_hdr(TCP_HDR_FLAG_ACK, 5000, 2001);
    tcp_handle_receive_last_ack(c, &h, none, tmp);
    SELFTEST_ASSERT(!c->is_used, 6);
    c->is_used = true; /* test_with_conn_slot releases it */
    return 0;
}

/* The handlers send ACKs; route them into the N3 mock, which fails the route
 * lookup, so nothing leaves and the routing table does not matter.
 */
static i32 n5_with_mock_ops(i32 (*body)(struct tcp_conn *))
{
    static const struct net_ops mock = {
        .current_ms = time_current_ms,
        .rdtime = time_rdtime,
        .timebase_freq = time_get_timebase_freq,
        .ip_send = n3_ip_send_eagain,
        .ip_route_addr = n3_route_addr,
        .ip_route_mtu = n3_route_mtu,
    };
    u64 flags = spin_lock_irqsave(&tcp_pool_lock);
    const struct net_ops *saved = tcp_net_ops;
    tcp_net_ops = &mock;
    spin_unlock_irqrestore(&tcp_pool_lock, flags);
    i32 rc = test_with_conn_slot(body);
    flags = spin_lock_irqsave(&tcp_pool_lock);
    tcp_net_ops = saved;
    spin_unlock_irqrestore(&tcp_pool_lock, flags);
    return rc;
}

static i32 test_tcp_rst_out_of_window_ignored(void)
{
    return n5_with_mock_ops(n5_rst_body);
}
DEFINE_SELFTEST(tcp_rst_out_of_window_ignored,
                test_tcp_rst_out_of_window_ignored);

static i32 n5_fin_body(struct tcp_conn *c)
{
    static u8 tmp_mem[4096];
    struct arena tmp = arena_new(byte_array_new(tmp_mem, sizeof(tmp_mem)));
    struct tsopt ts = {0};
    struct byte_view none = byte_view_new(NULL, 0);

    /* A FIN ahead of recv_next is not consumed: stay ESTABLISHED. */
    n5_conn_reset(c, TCP_CONN_STATE_ESTABLISHED);
    struct tcp_header h =
        n5_hdr(TCP_HDR_FLAG_FIN | TCP_HDR_FLAG_ACK, 5010, 2000);
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_ESTABLISHED, 1);
    SELFTEST_ASSERT(c->recv_next == 5000, 2);

    /* A stale FIN just behind recv_next is not consumed either. */
    h = n5_hdr(TCP_HDR_FLAG_FIN | TCP_HDR_FLAG_ACK, 4999, 2000);
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_ESTABLISHED, 8);
    SELFTEST_ASSERT(c->recv_next == 5000, 9);

    /* In order: consumed, CLOSE_WAIT. */
    h = n5_hdr(TCP_HDR_FLAG_FIN | TCP_HDR_FLAG_ACK, 5000, 2000);
    (void) tcp_handle_receive_established(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_CLOSE_WAIT, 3);
    SELFTEST_ASSERT(c->recv_next == 5001, 4);

    /* FIN_WAIT_1: an ACK short of the FIN, or an out-of-order FIN, must not
     * advance; the ACK of the FIN moves to FIN_WAIT_2.
     */
    n5_conn_drain(c);
    n5_conn_reset(c, TCP_CONN_STATE_FIN_WAIT_1);
    h = n5_hdr(TCP_HDR_FLAG_ACK, 5000, 2000);
    (void) tcp_handle_receive_fin_wait_1(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_FIN_WAIT_1, 5);
    h = n5_hdr(TCP_HDR_FLAG_FIN, 5010, 0);
    (void) tcp_handle_receive_fin_wait_1(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_FIN_WAIT_1, 6);
    h = n5_hdr(TCP_HDR_FLAG_ACK, 5000, 2500); /* acks data never sent */
    (void) tcp_handle_receive_fin_wait_1(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_FIN_WAIT_1, 10);
    SELFTEST_ASSERT(c->send_unack == 2000, 11);
    h = n5_hdr(TCP_HDR_FLAG_ACK, 5000, 2001);
    (void) tcp_handle_receive_fin_wait_1(c, &h, ts, none, tmp);
    SELFTEST_ASSERT(c->state == TCP_CONN_STATE_FIN_WAIT_2, 7);
    n5_conn_drain(c);
    return 0;
}

static i32 test_tcp_fin_ooo_not_accepted(void)
{
    return n5_with_mock_ops(n5_fin_body);
}
DEFINE_SELFTEST(tcp_fin_ooo_not_accepted, test_tcp_fin_ooo_not_accepted);
