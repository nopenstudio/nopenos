#ifdef _WIN32

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "platform_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void tracker_release(npa_dns_tracker *tr)
{
    if (!tr)
        return;
    if (atomic_fetch_sub_explicit(&tr->refs, 1u, memory_order_acq_rel) == 1u) {
        if (tr->wsa_owned)
            WSACleanup();
        free(tr);
    }
}

npa_status npa_plat_net_init(void **platform_data)
{
    if (!platform_data)
        return NPA_INVALID;
    npa_dns_tracker *tr = calloc(1, sizeof(*tr));
    if (!tr)
        return NPA_NOMEM;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        free(tr);
        return NPA_IO;
    }
    atomic_init(&tr->active, 0u);
    atomic_init(&tr->refs, 1u);
    tr->wsa_owned = true;
    *platform_data = tr;
    return NPA_OK;
}

void npa_plat_net_cleanup(void *platform_data)
{
    tracker_release((npa_dns_tracker *)platform_data);
}

uint64_t npa_plat_now_ms(void)
{
    return (uint64_t)GetTickCount64();
}

bool npa_plat_is_ip_literal(const char *host)
{
    if (!host || !*host)
        return false;
    struct in_addr v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1;
}

static bool ipv4_bytes_private(const unsigned char b[4])
{
    uint32_t ip = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                  ((uint32_t)b[2] << 8) | (uint32_t)b[3];
    if ((ip >> 24) == 0u || (ip >> 24) == 10u || (ip >> 24) == 127u)
        return true;
    if ((ip & 0xFFC00000u) == 0x64400000u || (ip >> 16) == 0xA9FEu ||
        (ip & 0xFFF00000u) == 0xAC100000u || (ip >> 16) == 0xC0A8u ||
        (ip >> 28) >= 14u)
        return true;
    return false;
}

bool npa_plat_ip_is_private(bool is_ipv6, const unsigned char *b)
{
    if (!b)
        return true;
    if (!is_ipv6)
        return ipv4_bytes_private(b);

    bool all_zero = true;
    for (int i = 0; i < 16; ++i) {
        if (b[i] != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero)
        return true;

    bool prefix12_zero = true;
    for (int i = 0; i < 12; ++i) {
        if (b[i] != 0) {
            prefix12_zero = false;
            break;
        }
    }
    if (prefix12_zero) {
        if (b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1)
            return true;
        return ipv4_bytes_private(b + 12);
    }

    bool v4mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) {
            v4mapped = false;
            break;
        }
    }
    if (v4mapped && b[10] == 0xFFu && b[11] == 0xFFu)
        return ipv4_bytes_private(b + 12);
    if ((b[0] & 0xFEu) == 0xFCu)
        return true;
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u)
        return true;
    if (b[0] == 0xFFu)
        return true;
    return false;
}

static bool sockaddr_is_private(const struct sockaddr *sa)
{
    if (!sa)
        return true;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        return npa_plat_ip_is_private(false, (const unsigned char *)&s4->sin_addr);
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        return npa_plat_ip_is_private(true, (const unsigned char *)&s6->sin6_addr);
    }
    return true;
}

npa_status npa_plat_random(nopen_api_ctx_t *ctx, unsigned char *out, size_t len)
{
    if (!out && len)
        return NPA_INVALID;
    while (len) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        ULONG take = len > 65536u ? 65536u : (ULONG)len;
        if (BCryptGenRandom(NULL, out, take, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            return NPA_IO;
        out += take;
        len -= take;
    }
    return NPA_OK;
}

static npa_status connect_addr(nopen_api_ctx_t *ctx, int family, int socktype, int protocol,
                               const struct sockaddr *addr, int addrlen,
                               bool udp, uint64_t deadline_ms, npa_sock_t *out_sock)
{
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    SOCKET s = socket(family, socktype, protocol);
    if (s == INVALID_SOCKET)
        return NPA_IO;
    u_long nonblock = 1;
    if (ioctlsocket(s, FIONBIO, &nonblock) != 0) {
        closesocket(s);
        return NPA_IO;
    }
    if (!udp) {
        BOOL one = TRUE;
        (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    }
    int rc = connect(s, addr, addrlen);
    if (rc == 0) {
        *out_sock = s;
        return NPA_OK;
    }
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
        closesocket(s);
        return NPA_IO;
    }
    for (;;) {
        if (npa_cancelled(ctx)) {
            closesocket(s);
            return NPA_CANCELLED;
        }
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline_ms) {
            closesocket(s);
            return NPA_EMPTY;
        }
        uint64_t rem = deadline_ms - now;
        int slice = rem > 10u ? 10 : (int)rem;
        WSAPOLLFD pfd = {.fd = s, .events = POLLOUT};
        int pr = WSAPoll(&pfd, 1, slice);
        if (pr < 0) {
            closesocket(s);
            return NPA_IO;
        }
        if (pr == 0)
            continue;
        int so_err = 0;
        int err_len = (int)sizeof(so_err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &err_len) != 0 || so_err != 0) {
            closesocket(s);
            return NPA_IO;
        }
        *out_sock = s;
        return NPA_OK;
    }
}

typedef struct {
    CRITICAL_SECTION cs;
    HANDLE event;
    npa_dns_tracker *tracker;
    char host[256];
    char port[16];
    int socktype;
    struct addrinfo *res;
    int gai_err;
    bool done;
    LONG refs;
} win_dns_job;

static void win_dns_release(win_dns_job *job)
{
    if (InterlockedDecrement(&job->refs) == 0) {
        if (job->res)
            freeaddrinfo(job->res);
        tracker_release(job->tracker);
        CloseHandle(job->event);
        DeleteCriticalSection(&job->cs);
        free(job);
    }
}

static DWORD WINAPI win_dns_worker(LPVOID arg)
{
    win_dns_job *job = arg;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = job->socktype;

    struct addrinfo *res = NULL;
    int err = getaddrinfo(job->host, job->port, &hints, &res);

    EnterCriticalSection(&job->cs);
    job->res = res;
    job->gai_err = err;
    job->done = true;
    LeaveCriticalSection(&job->cs);
    SetEvent(job->event);

    if (job->tracker)
        atomic_fetch_sub_explicit(&job->tracker->active, 1u, memory_order_acq_rel);
    win_dns_release(job);
    return 0;
}

static npa_status resolve_cancellable(nopen_api_ctx_t *ctx, npa_dns_tracker *tr,
                                      const char *host, uint16_t port,
                                      int socktype, uint64_t deadline_ms, struct addrinfo **out)
{
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen >= 256)
        return NPA_INVALID;

    if (tr) {
        unsigned cur = atomic_load_explicit(&tr->active, memory_order_acquire);
        for (;;) {
            if (cur >= NPA_NET_MAX_DNS_THREADS)
                return NPA_LIMIT;
            if (atomic_compare_exchange_weak_explicit(&tr->active, &cur, cur + 1u,
                                                      memory_order_acq_rel, memory_order_acquire))
                break;
        }
    }

    win_dns_job *job = calloc(1, sizeof(*job));
    if (!job) {
        if (tr)
            atomic_fetch_sub_explicit(&tr->active, 1u, memory_order_acq_rel);
        return NPA_NOMEM;
    }
    InitializeCriticalSection(&job->cs);
    job->event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!job->event) {
        if (tr)
            atomic_fetch_sub_explicit(&tr->active, 1u, memory_order_acq_rel);
        DeleteCriticalSection(&job->cs);
        free(job);
        return NPA_IO;
    }
    if (tr) {
        atomic_fetch_add_explicit(&tr->refs, 1u, memory_order_relaxed);
        job->tracker = tr;
    }
    memcpy(job->host, host, hlen + 1);
    snprintf(job->port, sizeof(job->port), "%u", (unsigned)port);
    job->socktype = socktype;
    job->refs = 2;

    HANDLE th = CreateThread(NULL, 0, win_dns_worker, job, 0, NULL);
    if (!th) {
        if (tr)
            atomic_fetch_sub_explicit(&tr->active, 1u, memory_order_acq_rel);
        job->refs = 1;
        win_dns_release(job);
        return NPA_IO;
    }

    npa_status st = NPA_IO;
    bool finished = false;
    for (;;) {
        if (npa_cancelled(ctx)) {
            st = NPA_CANCELLED;
            break;
        }
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline_ms) {
            st = NPA_EMPTY;
            break;
        }
        uint64_t rem = deadline_ms - now;
        DWORD slice = rem > 10u ? 10u : (DWORD)rem;
        DWORD wr = WaitForSingleObject(job->event, slice);
        if (wr == WAIT_OBJECT_0) {
            finished = true;
            EnterCriticalSection(&job->cs);
            if (job->gai_err == 0 && job->res) {
                *out = job->res;
                job->res = NULL;
                st = NPA_OK;
            }
            LeaveCriticalSection(&job->cs);
            break;
        }
    }
    if (finished)
        WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    win_dns_release(job);
    return st;
}

npa_status npa_plat_connect(nopen_api_ctx_t *ctx, void *platform_data,
                            const char *host, uint16_t port,
                            bool udp, bool reject_private_resolved,
                            uint32_t timeout_ms, npa_sock_t *out_sock)
{
    if (!host || !*host || port == 0 || !out_sock)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;

    int socktype = udp ? SOCK_DGRAM : SOCK_STREAM;
    int protocol = udp ? IPPROTO_UDP : IPPROTO_TCP;
    uint64_t deadline = npa_plat_now_ms() + (timeout_ms ? timeout_ms : 15000u);

    struct in_addr v4;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        if (reject_private_resolved && npa_plat_ip_is_private(false, (const unsigned char *)&v4))
            return NPA_DENIED;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr = v4;
        return connect_addr(ctx, AF_INET, socktype, protocol,
                            (const struct sockaddr *)&sa, (int)sizeof(sa),
                            udp, deadline, out_sock);
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        if (reject_private_resolved && npa_plat_ip_is_private(true, (const unsigned char *)&v6))
            return NPA_DENIED;
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(port);
        sa6.sin6_addr = v6;
        return connect_addr(ctx, AF_INET6, socktype, protocol,
                            (const struct sockaddr *)&sa6, (int)sizeof(sa6),
                            udp, deadline, out_sock);
    }

    struct addrinfo *list = NULL;
    npa_status st = resolve_cancellable(ctx, (npa_dns_tracker *)platform_data,
                                        host, port, socktype, deadline, &list);
    if (st != NPA_OK)
        return st;

    if (reject_private_resolved) {
        for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
            if (sockaddr_is_private(ai->ai_addr)) {
                freeaddrinfo(list);
                return NPA_DENIED;
            }
        }
    }

    st = NPA_IO;
    for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
        st = connect_addr(ctx, ai->ai_family, ai->ai_socktype, ai->ai_protocol,
                          ai->ai_addr, (int)ai->ai_addrlen, udp, deadline, out_sock);
        if (st == NPA_OK || st == NPA_CANCELLED)
            break;
    }
    freeaddrinfo(list);
    return st;
}

void npa_plat_close(npa_sock_t sock)
{
    if (sock != INVALID_SOCKET)
        closesocket(sock);
}

npa_status npa_plat_poll(nopen_api_ctx_t *ctx, npa_sock_t sock,
                         uint32_t events, uint32_t timeout_ms, uint32_t *revents)
{
    if (sock == INVALID_SOCKET || !revents)
        return NPA_INVALID;
    *revents = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;

    SHORT pevents = 0;
    if (events & NPA_WAIT_READ)
        pevents |= POLLIN;
    if (events & NPA_WAIT_WRITE)
        pevents |= POLLOUT;

    uint64_t deadline = timeout_ms ? npa_plat_now_ms() + timeout_ms : 0;
    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        int slice = 0;
        if (timeout_ms) {
            uint64_t now = npa_plat_now_ms();
            if (now >= deadline)
                return NPA_EMPTY;
            uint64_t rem = deadline - now;
            slice = rem > 10u ? 10 : (int)rem;
        }
        WSAPOLLFD pfd = {.fd = sock, .events = pevents};
        int pr = WSAPoll(&pfd, 1, slice);
        if (pr < 0)
            return NPA_IO;
        if (pr > 0) {
            uint32_t out = 0;
            if (pfd.revents & POLLIN)
                out |= NPA_WAIT_READ;
            if (pfd.revents & POLLOUT)
                out |= NPA_WAIT_WRITE;
            if (pfd.revents & (POLLERR | POLLNVAL))
                out |= NPA_WAIT_ERR;
            if (pfd.revents & POLLHUP)
                out |= NPA_WAIT_HUP;
            *revents = out;
            return NPA_OK;
        }
        if (timeout_ms == 0)
            return NPA_EMPTY;
    }
}

npa_status npa_plat_send_nb(npa_sock_t sock, const void *data, size_t len, size_t *done)
{
    if (sock == INVALID_SOCKET || !done)
        return NPA_INVALID;
    *done = 0;
    if (len == 0)
        return NPA_OK;
    int chunk = len > 65536u ? 65536 : (int)len;
    int n = send(sock, (const char *)data, chunk, 0);
    if (n > 0) {
        *done = (size_t)n;
        return NPA_OK;
    }
    if (WSAGetLastError() == WSAEWOULDBLOCK)
        return NPA_EMPTY;
    return NPA_IO;
}

npa_status npa_plat_recv_nb(npa_sock_t sock, void *buf, size_t cap, size_t *done)
{
    if (sock == INVALID_SOCKET || !done || (!buf && cap))
        return NPA_INVALID;
    *done = 0;
    if (cap == 0)
        return NPA_OK;
    int chunk = cap > 65536u ? 65536 : (int)cap;
    int n = recv(sock, (char *)buf, chunk, 0);
    if (n >= 0) {
        *done = (size_t)n;
        return NPA_OK;
    }
    if (WSAGetLastError() == WSAEWOULDBLOCK)
        return NPA_EMPTY;
    return NPA_IO;
}

#endif
