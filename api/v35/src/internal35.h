#ifndef NPA35_INTERNAL_H
#define NPA35_INTERNAL_H

#include "internal.h"
#include "nopen_net_api35.h"
#include "platform_net.h"
#include "tls.h"

/* Distinct slot kinds starting at 64 (no collision with API 1 [1..15] or API 2A [32..38]). */
enum {
    NPA35_CONN_SLOT = 64,
    NPA35_HTTP_REQ_SLOT = 65,
    NPA35_HTTP_RESP_SLOT = 66,
    NPA35_WS_SLOT = 67,
    NPA35_API1_HTTP_SLOT = 68
};

typedef struct {
    char *pattern;
    size_t pattern_len;
    bool wildcard;           /* true when pattern starts with "*." */
    bool allow_private_ip;   /* true only for explicit IP literal or exact "localhost" rule */
    uint16_t port_min;
    uint16_t port_max;
    uint32_t protocols;
} npa35_rule;

typedef struct {
    void *platform_data;
    npa_tls_ctx *tls_ctx;
    bool tls_dirty;
    char *ca_file;
    npa_buf ca_pem;
    npa35_rule *rules;
    size_t rule_count;
    size_t rule_cap;
    uint32_t active_connections;
    uint32_t max_connections;
    uint32_t default_timeout_ms;
    size_t max_read_bytes;
    size_t max_header_bytes;
    size_t max_ws_message_bytes;
    uint32_t max_redirects;
} npa35_state;

typedef struct {
    npa_sock_t sock;
    npa_tls_conn *tls;
    bool is_udp;
    bool eof;
    bool failed;
    bool counted;
} npa35_conn;

typedef struct {
    char *scheme;
    char *host;
    uint16_t port;
    char *target; /* path + optional ?query */
    bool is_tls;
} npa35_url;

/* Secure memory wipe helper (F6) */
void npa35_wipe(void *ptr, size_t len);
void npa35_buf_wipe_free(npa_buf *buf);

/* State & policy helpers */
npa35_state *npa35_get_state(nopen_api_ctx_t *ctx);
npa_status npa35_ensure_state(nopen_api_ctx_t *ctx, npa35_state **out);
npa_status npa35_ensure_tls_ctx(npa35_state *st, npa_tls_ctx **out);
npa_status npa35_verify_grant(nopen_api_ctx_t *ctx, npa_handle grant);
bool npa35_normalize_host(npa_span raw, char out[256], size_t *out_len, bool *is_ip);
bool npa35_host_allowed(const npa35_state *st, uint32_t proto_bit, npa_net_peer peer,
                        bool *allow_private_out);

/* Low-level transport helpers shared by TCP/HTTP/WebSocket */
npa_status npa35_transport_open(nopen_api_ctx_t *ctx, npa_handle grant,
                                uint32_t proto_bit, const char *host, uint16_t port,
                                bool use_tls, bool is_udp, uint32_t timeout_ms,
                                npa35_conn *out);
void npa35_transport_close(nopen_api_ctx_t *ctx, npa35_conn *conn);
npa_status npa35_transport_write_all(nopen_api_ctx_t *ctx, npa35_conn *conn,
                                     const void *data, size_t len, uint32_t timeout_ms);
npa_status npa35_transport_read_some(nopen_api_ctx_t *ctx, npa35_conn *conn,
                                     void *buf, size_t cap, uint32_t timeout_ms, size_t *done);
npa_status npa35_transport_poll(nopen_api_ctx_t *ctx, npa35_conn *conn,
                                uint32_t timeout_ms, npa_net_state *state);

/* URL parsing & string helpers */
npa_status npa35_parse_url(npa_span raw, bool ws_mode, npa35_url *out);
void npa35_url_free(npa35_url *u);
bool npa35_header_safe(npa_span s, bool is_name);
bool npa35_ascii_ieq(npa_span a, npa_span b);
npa_status npa35_header_find(npa_span raw_headers, npa_span name, npa_span *value_out);

/* SHA-1 for RFC 6455 Sec-WebSocket-Accept */
void npa35_sha1(const unsigned char *data, size_t len, unsigned char out[20]);

/* API 1 HTTP bridge helper */
npa_status npa35_api1_http_start(nopen_api_ctx_t *ctx, npa_handle grant,
                                 const npa_http_request *req, npa_handle *out);
npa_status npa35_api1_http_response(nopen_api_ctx_t *ctx, npa_handle h,
                                    npa_http_response *out);
npa_status npa35_api1_http_poll(nopen_api_ctx_t *ctx, npa_handle h,
                                uint32_t timeout_ms, npa_net_state *out);
npa_status npa35_api1_http_receive(nopen_api_ctx_t *ctx, npa_handle h,
                                   char *buf, size_t cap, size_t *out);

#endif
