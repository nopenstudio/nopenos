#ifndef NPA35_TLS_H
#define NPA35_TLS_H

#include "nopen_os_api1.h"
#include "platform_net.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct npa_tls_ctx npa_tls_ctx;
typedef struct npa_tls_conn npa_tls_conn;

const char *npa_tls_backend_name(void);

/* Creates a per-instance TLS context with TLS >= 1.2 and mandatory verification. */
npa_status npa_tls_ctx_create(const char *ca_file, npa_span ca_pem, npa_tls_ctx **out);
void npa_tls_ctx_destroy(npa_tls_ctx *tls_ctx);

/* Establishes a TLS 1.2/1.3 session over an already-connected non-blocking socket.
 * Strictly enforces SNI + X.509 chain + validity + hostname/IP verification.
 */
npa_status npa_tls_connect(nopen_api_ctx_t *ctx, npa_tls_ctx *tls_ctx,
                           npa_sock_t sock, const char *hostname,
                           uint32_t timeout_ms, npa_tls_conn **out);

/* Non-blocking cancel-aware TLS read/write.
 * read returns *done == 0 with NPA_OK on clean TLS close_notify / EOF,
 * or NPA_EMPTY on timeout / would-block (when timeout_ms == 0).
 */
npa_status npa_tls_write(nopen_api_ctx_t *ctx, npa_tls_conn *tls,
                         const void *data, size_t len, uint32_t timeout_ms, size_t *done);
npa_status npa_tls_read(nopen_api_ctx_t *ctx, npa_tls_conn *tls,
                        void *buf, size_t cap, uint32_t timeout_ms, size_t *done);
bool npa_tls_has_pending(const npa_tls_conn *tls);
void npa_tls_close(npa_tls_conn *tls);

#endif
