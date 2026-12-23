#ifndef DSVPN_L3_H
#define DSVPN_L3_H

#include <stddef.h>
#include <stdint.h>

typedef struct DSVPNL3Tunnel DSVPNL3Tunnel;
typedef struct DSVPNL4Stack DSVPNL4Stack;

typedef enum {
    DSVPN_L3_DONE = 0,
    DSVPN_L3_ERR = 1,
    DSVPN_L3_WRITE_TO_NETWORK = 2,
    DSVPN_L3_WRITE_TO_TUNNEL_V4 = 3,
    DSVPN_L3_WRITE_TO_TUNNEL_V6 = 4
} DSVPNL3Action;

typedef struct {
    DSVPNL3Action action;
    size_t len;
} DSVPNL3Result;

DSVPNL3Tunnel * _Nullable dsvpn_l3_new(
    const uint8_t * _Nonnull private_key_32,
    const uint8_t * _Nonnull peer_public_key_32,
    uint16_t keepalive_secs,
    uint32_t index,
    uint8_t reserved0,
    uint8_t reserved1,
    uint8_t reserved2
);

void dsvpn_l3_free(DSVPNL3Tunnel * _Nullable tunnel);

DSVPNL3Result dsvpn_l3_encapsulate(
    DSVPNL3Tunnel * _Nullable tunnel,
    const uint8_t * _Nullable src,
    size_t src_len,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

DSVPNL3Result dsvpn_l3_decapsulate(
    DSVPNL3Tunnel * _Nullable tunnel,
    const uint8_t * _Nullable src,
    size_t src_len,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

DSVPNL3Result dsvpn_l3_tick(
    DSVPNL3Tunnel * _Nullable tunnel,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

DSVPNL3Result dsvpn_l3_force_handshake(
    DSVPNL3Tunnel * _Nullable tunnel,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

// L4 Userspace TCP Stack (smoltcp IPv4/IPv6) + TLS/HTTP/QUIC SNI Sniffer + IPv4/IPv6 DNAT

DSVPNL4Stack * _Nullable dsvpn_l4_new(uint16_t mtu);
void dsvpn_l4_free(DSVPNL4Stack * _Nullable stack);

uint64_t dsvpn_l4_open_tcp(DSVPNL4Stack * _Nullable stack, uint32_t dst_ip, uint16_t dst_port);
uint64_t dsvpn_l4_open_tcp_v6(DSVPNL4Stack * _Nullable stack, const uint8_t * _Nullable dst_ip_16, uint16_t dst_port);
uint64_t dsvpn_l4_connect_tcp(DSVPNL4Stack * _Nullable stack, uint32_t local_ip, uint16_t local_port, uint32_t remote_ip, uint16_t remote_port);

int32_t dsvpn_l4_ingest_packet(DSVPNL4Stack * _Nullable stack, const uint8_t * _Nullable pkt, size_t pkt_len);
int32_t dsvpn_l4_poll(DSVPNL4Stack * _Nullable stack, int64_t now_ms);
ptrdiff_t dsvpn_l4_pop_packet(DSVPNL4Stack * _Nullable stack, uint8_t * _Nullable dst, size_t dst_cap);
ptrdiff_t dsvpn_l4_pop_batch(DSVPNL4Stack * _Nullable stack, uint8_t * _Nullable dst, size_t dst_cap, size_t * _Nullable out_count);

ptrdiff_t dsvpn_l4_tcp_recv(DSVPNL4Stack * _Nullable stack, uint64_t flow_id, uint8_t * _Nullable dst, size_t dst_cap);
ptrdiff_t dsvpn_l4_tcp_send(DSVPNL4Stack * _Nullable stack, uint64_t flow_id, const uint8_t * _Nullable src, size_t src_len);
int32_t dsvpn_l4_tcp_state(DSVPNL4Stack * _Nullable stack, uint64_t flow_id);
void dsvpn_l4_tcp_close(DSVPNL4Stack * _Nullable stack, uint64_t flow_id);
void dsvpn_l4_tcp_abort(DSVPNL4Stack * _Nullable stack, uint64_t flow_id);
void dsvpn_l4_tcp_remove(DSVPNL4Stack * _Nullable stack, uint64_t flow_id);
size_t dsvpn_l4_max_tcp_flows(void);
size_t dsvpn_l4_active_flow_count(const DSVPNL4Stack * _Nullable stack);
size_t dsvpn_l4_purge_under_pressure(DSVPNL4Stack * _Nullable stack, size_t max_flows_keep);
void dsvpn_l4_set_low_memory(DSVPNL4Stack * _Nullable stack, int32_t enabled);
void dsvpn_l4_set_mtu(DSVPNL4Stack * _Nullable stack, uint16_t mtu);

size_t dsvpn_l4_sniff_host(const uint8_t * _Nullable payload, size_t payload_len, uint8_t * _Nullable out_buf, size_t out_cap);
size_t dsvpn_l4_sniff_quic_sni(const uint8_t * _Nullable udp_payload, size_t payload_len, uint8_t * _Nullable out_buf, size_t out_cap);
int32_t dsvpn_l4_rewrite_ipv4(uint8_t * _Nullable pkt, size_t pkt_len, uint32_t new_src_ip, uint32_t new_dst_ip);
int32_t dsvpn_l4_rewrite_ipv6(uint8_t * _Nullable pkt, size_t pkt_len, const uint8_t * _Nullable new_src_16, const uint8_t * _Nullable new_dst_16);
size_t dsvpn_l4_build_tcp_rst(const uint8_t * _Nullable req, size_t req_len, uint8_t * _Nullable dst, size_t dst_cap);
ptrdiff_t dsvpn_l4_quic_reassemble_sni(const uint8_t * _Nullable udp_payload, size_t payload_len, uint8_t * _Nullable crypto_buf, size_t crypto_cap, size_t * _Nullable crypto_max, uint8_t * _Nullable out_buf, size_t out_cap);
int32_t dsvpn_l4_rewrite_icmp_v4_pmtud(uint8_t * _Nullable pkt, size_t pkt_len, uint32_t fake_ip);
int32_t dsvpn_l4_rewrite_icmp_v6_pmtud(uint8_t * _Nullable pkt, size_t pkt_len, const uint8_t * _Nullable fake_ip_16);


// V4.0.0 Rust + meow-lwip + daachorse + tokio single-thread PacketTunnel Engine
typedef struct DSVPNV4Engine DSVPNV4Engine;

typedef void (*DSVPNV4TunTxCallback)(void * _Nullable ctx, const uint8_t * _Nonnull data, size_t len, uint8_t family);

typedef struct {
    uint64_t packets_from_system;
    uint64_t packets_to_system;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t last_rx_uptime_ms;
    uint64_t routing_log_version;
    uint64_t direct_route_version;
    uint64_t wg_handshake_failures;
    uint64_t udp_io_errors;
    uint64_t dns_direct_fallbacks;
    uint64_t dns_direct_timeouts;
    uint64_t dns_proxy_timeouts;
    uint64_t tcp_pool_drops;
    uint64_t udp_nat_drops;
    uint64_t socks5_errors;
    uint64_t dns_direct_queries;
    uint64_t dns_proxy_queries;
    uint64_t uptime_ms;
    uint64_t wg_decrypt_errors;
    uint64_t ingest_drops;
} DSVPNV4Stats;

DSVPNV4Engine * _Nullable dsvpn_v4_start(
    const char * _Nonnull config_json,
    DSVPNV4TunTxCallback _Nullable tx_cb,
    void * _Nullable ctx
);
void dsvpn_v4_stop(DSVPNV4Engine * _Nullable engine);
int32_t dsvpn_v4_ingest_packet(DSVPNV4Engine * _Nullable engine, const uint8_t * _Nullable pkt, size_t len);
int32_t dsvpn_v4_reload_rules(DSVPNV4Engine * _Nullable engine, const char * _Nullable idx_path, int32_t is_global, uint8_t final_action);
int32_t dsvpn_v4_switch_endpoint(DSVPNV4Engine * _Nullable engine, const char * _Nonnull config_json);
int32_t dsvpn_v4_reconnect_udp(DSVPNV4Engine * _Nullable engine, uint32_t if_index);
int32_t dsvpn_v4_reload_outbounds(DSVPNV4Engine * _Nullable engine, const char * _Nonnull outbounds_json);
int32_t dsvpn_v4_switch_anytls(DSVPNV4Engine * _Nullable engine, const char * _Nonnull node_json);
void dsvpn_v4_set_sleep(DSVPNV4Engine * _Nullable engine, int32_t sleeping);
void dsvpn_v4_trim_memory(DSVPNV4Engine * _Nullable engine);
void dsvpn_v4_get_stats(const DSVPNV4Engine * _Nullable engine, DSVPNV4Stats * _Nullable out);
void dsvpn_v4_get_proxy_stats(const DSVPNV4Engine * _Nullable engine, uint64_t * _Nullable out_tx_packets, uint64_t * _Nullable out_rx_packets, uint64_t * _Nullable out_tx_bytes, uint64_t * _Nullable out_rx_bytes);
size_t dsvpn_v4_copy_routing_logs(const DSVPNV4Engine * _Nullable engine, uint8_t * _Nullable out_buf, size_t cap);
void dsvpn_v4_clear_routing_logs(DSVPNV4Engine * _Nullable engine);
size_t dsvpn_v4_copy_error_logs(const DSVPNV4Engine * _Nullable engine, uint8_t * _Nullable out_buf, size_t cap);
void dsvpn_v4_clear_error_logs(DSVPNV4Engine * _Nullable engine);
size_t dsvpn_v4_copy_direct_ips(const DSVPNV4Engine * _Nullable engine, uint32_t * _Nullable out_ips, size_t cap);
int32_t dsvpn_v4_update_quic_policy(DSVPNV4Engine * _Nullable engine, const char * _Nullable policy_str);
int32_t dsvpn_v4_update_dns_policy(DSVPNV4Engine * _Nullable engine, const char * _Nullable policy_json);
int32_t dsvpn_v4_set_mtu(DSVPNV4Engine * _Nullable engine, uint16_t mtu);
char * _Nullable dsvpn_v4_get_anytls_metrics(const DSVPNV4Engine * _Nullable engine);
void dsvpn_v4_free_cstr(char * _Nullable s);

#endif
