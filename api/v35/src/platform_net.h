#ifndef NPA35_PLATFORM_NET_H
#define NPA35_PLATFORM_NET_H

#include "nopen_os_api1.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <winsock2.h>
typedef SOCKET npa_sock_t;
#define NPA_INVALID_SOCK INVALID_SOCKET
#else
typedef int npa_sock_t;
#define NPA_INVALID_SOCK (-1)
#endif

#define NPA_NET_MAX_DNS_THREADS 8u

enum {
    NPA_WAIT_READ  = 1u << 0,
    NPA_WAIT_WRITE = 1u << 1,
    NPA_WAIT_ERR   = 1u << 2,
    NPA_WAIT_HUP   = 1u << 3
};

/* Refcounted per-context DNS thread limiter (safe across detached DNS threads & context destroy). */
typedef struct {
    atomic_uint active;
    atomic_uint refs;
    bool wsa_owned;
} npa_dns_tracker;

/* Platform lifecycle (called per-instance in net_state create/destroy). */
npa_status npa_plat_net_init(void **platform_data);
void npa_plat_net_cleanup(void *platform_data);

/* Monotonic milliseconds for deadlines. */
uint64_t npa_plat_now_ms(void);

/* CSPRNG bytes for WebSocket key and mandatory client frame masking. */
npa_status npa_plat_random(nopen_api_ctx_t *ctx, unsigned char *out, size_t len);

/* Returns true if host is a valid IPv4 or IPv6 literal. */
bool npa_plat_is_ip_literal(const char *host);

/* Returns true if raw IPv4 (4 bytes) or IPv6 (16 bytes) address is loopback/private/link-local/reserved. */
bool npa_plat_ip_is_private(bool is_ipv6, const unsigned char *addr_bytes);

/* Non-blocking socket operations with atomic cancel_flag, deadline, DNS thread cap, and SSRF guard. */
npa_status npa_plat_connect(nopen_api_ctx_t *ctx, void *platform_data,
                            const char *host, uint16_t port,
                            bool udp, bool reject_private_resolved,
                            uint32_t timeout_ms, npa_sock_t *out_sock);
void npa_plat_close(npa_sock_t sock);

/* Polls socket in short cancel-aware slices until revents matches events,
 * deadline expires (returns NPA_EMPTY with *revents=0), or ctx is cancelled.
 */
npa_status npa_plat_poll(nopen_api_ctx_t *ctx, npa_sock_t sock,
                         uint32_t events, uint32_t timeout_ms, uint32_t *revents);

/* Single non-blocking send/recv attempts:
 * Returns NPA_OK with *done > 0, NPA_EMPTY on EAGAIN/would-block,
 * NPA_OK with *done == 0 on TCP peer EOF (recv only), or NPA_IO on error.
 */
npa_status npa_plat_send_nb(npa_sock_t sock, const void *data, size_t len, size_t *done);
npa_status npa_plat_recv_nb(npa_sock_t sock, void *buf, size_t cap, size_t *done);

#endif
