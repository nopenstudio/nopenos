#ifndef NOPEN_NET_API35_H
#define NOPEN_NET_API35_H

#include "nopen_net_api1.h"
#include "nopen_os_api2.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOPEN_NET_API35_VERSION 35u

/* Default DoS protection limits (all configurable per context up to hard caps). */
#define NPA_NET_DEFAULT_MAX_CONNECTIONS 32u
#define NPA_NET_HARD_MAX_CONNECTIONS    256u
#define NPA_NET_DEFAULT_TIMEOUT_MS      15000u
#define NPA_NET_DEFAULT_MAX_READ_BYTES  (4u * 1024u * 1024u)
#define NPA_NET_DEFAULT_MAX_HEADER_BYTES (64u * 1024u)
#define NPA_NET_DEFAULT_MAX_REDIRECTS   5u
#define NPA_NET_HARD_MAX_REDIRECTS      10u
#define NPA_NET_DEFAULT_MAX_WS_FRAME    (4u * 1024u * 1024u)
#define NPA_NET_HARD_MAX_BYTES          NPA_MAX_BYTES

/* Protocol bitmask for per-context allowlist rules. */
enum {
    NPA_NET_PROTO_TCP   = 1u << 0,
    NPA_NET_PROTO_UDP   = 1u << 1,
    NPA_NET_PROTO_TLS   = 1u << 2,
    NPA_NET_PROTO_HTTP  = 1u << 3,
    NPA_NET_PROTO_HTTPS = 1u << 4,
    NPA_NET_PROTO_WS    = 1u << 5,
    NPA_NET_PROTO_WSS   = 1u << 6,
    NPA_NET_PROTO_ALL   = 0x7Fu
};

/* WebSocket message / poll event types. */
typedef enum {
    NPA_WS_EVENT_TIMEOUT = 0,
    NPA_WS_EVENT_TEXT    = 1,
    NPA_WS_EVENT_BINARY  = 2,
    NPA_WS_EVENT_PONG    = 3,
    NPA_WS_EVENT_CLOSED  = 4
} npa_ws_event;

/* Host allowlist entry. Host may be an exact domain/IP or "*.example.com". */
typedef struct {
    npa_span host_pattern;
    uint16_t port_min;
    uint16_t port_max; /* 0 means port_min exact match. */
    uint32_t protocols; /* 0 means NPA_NET_PROTO_ALL. */
} npa_net_allow_rule;

/* Per-instance network configuration. Zero fields select secure defaults.
 * TLS certificate & hostname (SNI) verification is ALWAYS mandatory and enabled.
 */
typedef struct {
    const npa_net_allow_rule *rules;
    size_t rule_count;
    const char *ca_file; /* Optional PEM CA bundle file path; NULL uses system CAs. */
    npa_span ca_pem;     /* Optional in-memory PEM CA bundle; overrides system CAs if non-empty. */
    uint32_t max_connections;
    uint32_t default_timeout_ms;
    size_t max_read_bytes;
    size_t max_header_bytes;
    size_t max_ws_message_bytes;
    uint32_t max_redirects;
} npa_net_config;

/* Configures per-context network policy, limits, and trust store.
 * Default state without configuration denies all outbound connections.
 */
npa_status npa_net_configure(nopen_api_ctx_t *ctx, const npa_net_config *config);
npa_status npa_net_allow(nopen_api_ctx_t *ctx, npa_net_allow_rule rule);
npa_status npa_net_set_ca_pem(nopen_api_ctx_t *ctx, npa_span pem);
npa_status npa_net_set_ca_file(nopen_api_ctx_t *ctx, const char *path);
const char *npa_net_tls_backend(void);

/* Returns the real API 1 phase-2 vtable implementation backed by API 3.5. */
const npa_net_api1 *npa_net_api1_vtable(void);

/* Policy check helper (checks grant handle + per-context host/port/proto allowlist). */
npa_status npa_net_check_access(nopen_api_ctx_t *ctx, npa_handle grant,
                                uint32_t protocol_bit, npa_net_peer peer);

/* TCP / TLS / UDP primitives (all non-blocking, timeout + cancel_flag aware). */
npa_status npa_net_tcp_connect(nopen_api_ctx_t *ctx, npa_handle grant,
                               npa_net_peer peer, bool use_tls,
                               uint32_t timeout_ms, npa_handle *out);
npa_status npa_net_udp_open(nopen_api_ctx_t *ctx, npa_handle grant,
                            npa_net_peer peer, npa_handle *out);
npa_status npa_net_poll(nopen_api_ctx_t *ctx, npa_handle conn,
                        uint32_t timeout_ms, npa_net_state *out);
npa_status npa_net_send(nopen_api_ctx_t *ctx, npa_handle conn,
                        npa_span data, uint32_t timeout_ms, size_t *sent);
npa_status npa_net_recv(nopen_api_ctx_t *ctx, npa_handle conn,
                        char *buf, size_t cap, uint32_t timeout_ms, size_t *received);
npa_status npa_net_recv_buf(nopen_api_ctx_t *ctx, npa_handle conn,
                            size_t max_bytes, uint32_t timeout_ms, npa_buf *out);
npa_status npa_net_close(nopen_api_ctx_t *ctx, npa_handle handle);

/* HTTP / HTTPS client (GET/POST/PUT/PATCH/DELETE, headers, chunked, redirects). */
npa_status npa_http_request_new(nopen_api_ctx_t *ctx, npa_handle grant,
                                npa_span method, npa_span url, npa_handle *out);
npa_status npa_http_request_header(nopen_api_ctx_t *ctx, npa_handle req,
                                   npa_span name, npa_span value);
npa_status npa_http_request_body(nopen_api_ctx_t *ctx, npa_handle req, npa_span body);
npa_status npa_http_request_timeout(nopen_api_ctx_t *ctx, npa_handle req, uint32_t timeout_ms);
npa_status npa_http_request_send(nopen_api_ctx_t *ctx, npa_handle req, npa_handle *resp_out);

npa_status npa_http_response_status(nopen_api_ctx_t *ctx, npa_handle resp, unsigned *status_out);
npa_status npa_http_response_header(nopen_api_ctx_t *ctx, npa_handle resp,
                                    npa_span name, npa_buf *value_out);
npa_status npa_http_response_headers_raw(nopen_api_ctx_t *ctx, npa_handle resp, npa_span *out);
npa_status npa_http_response_body(nopen_api_ctx_t *ctx, npa_handle resp, npa_span *out);
npa_status npa_http_url_encode(nopen_api_ctx_t *ctx, npa_span input, npa_buf *out);

/* RFC 6455 WebSocket client (ws:// and wss://). */
npa_status npa_ws_connect(nopen_api_ctx_t *ctx, npa_handle grant,
                          npa_span url, npa_span extra_headers,
                          uint32_t timeout_ms, npa_handle *out);
npa_status npa_ws_send(nopen_api_ctx_t *ctx, npa_handle ws,
                       bool binary, npa_span payload, uint32_t timeout_ms);
npa_status npa_ws_ping(nopen_api_ctx_t *ctx, npa_handle ws,
                       npa_span payload, uint32_t timeout_ms);
npa_status npa_ws_poll(nopen_api_ctx_t *ctx, npa_handle ws,
                       uint32_t timeout_ms, npa_ws_event *event_out);
npa_status npa_ws_recv(nopen_api_ctx_t *ctx, npa_handle ws,
                       uint32_t timeout_ms, npa_ws_event *event_out, npa_buf *payload_out);
npa_status npa_ws_close_code(nopen_api_ctx_t *ctx, npa_handle ws, uint16_t *code_out);
npa_status npa_ws_close(nopen_api_ctx_t *ctx, npa_handle ws,
                        uint16_t code, npa_span reason, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif
