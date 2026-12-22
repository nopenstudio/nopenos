#ifndef NOPEN_NET_API1_H
#define NOPEN_NET_API1_H
#include "nopen_os_api1.h"

/* API 1 phase 2. The host must authorize os.ag before any DNS or socket work.
 * Start functions return immediately. Poll with timeout zero is non-blocking.
 * Handles are context-local; cancellation and close cancel outstanding work.
 * A send/receive with no progress returns NPA_EMPTY and zero bytes. EOF is
 * reported by poll. A connected UDP handle preserves datagram boundaries.
 * HTTP host policy applies again before following any redirect.
 */
typedef enum { NPA_TCP, NPA_UDP, NPA_HTTP } npa_net_protocol;
typedef enum { NPA_NET_PENDING, NPA_NET_READY, NPA_NET_EOF, NPA_NET_FAILED } npa_net_state;
typedef struct { npa_span host; uint16_t port; } npa_net_peer;
typedef struct {
    npa_span method, target, headers, body;
    npa_net_peer peer;
} npa_http_request;
typedef struct {
    unsigned status_code;
    npa_span headers; /* Borrowed until the next operation or close. */
} npa_http_response;
typedef struct {
    size_t byte_size;
    uint32_t api_version;
    npa_status (*open)(nopen_api_ctx_t *, npa_handle grant, npa_net_protocol, npa_net_peer, npa_handle *);
    npa_status (*http)(nopen_api_ctx_t *, npa_handle grant, const npa_http_request *, npa_handle *);
    npa_status (*http_response)(nopen_api_ctx_t *, npa_handle, npa_http_response *);
    npa_status (*poll)(nopen_api_ctx_t *, npa_handle, uint32_t timeout_ms, npa_net_state *);
    npa_status (*send)(nopen_api_ctx_t *, npa_handle, npa_span, size_t *);
    npa_status (*receive)(nopen_api_ctx_t *, npa_handle, char *, size_t, size_t *);
    npa_status (*close)(nopen_api_ctx_t *, npa_handle);
} npa_net_api1;

#endif
