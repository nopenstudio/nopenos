#ifndef _WIN32

#define _POSIX_C_SOURCE 200809L
#include "platform_net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__) && !defined(__ANDROID__)
#include <sys/random.h>
#endif

static void tracker_release(npa_dns_tracker *tr)
{
    if (!tr)
        return;
    if (atomic_fetch_sub_explicit(&tr->refs, 1u, memory_order_acq_rel) == 1u)
        free(tr);
}

npa_status npa_plat_net_init(void **platform_data)
{
    if (!platform_data)
        return NPA_INVALID;
    npa_dns_tracker *tr = calloc(1, sizeof(*tr));
    if (!tr)
        return NPA_NOMEM;
    atomic_init(&tr->active, 0u);
    atomic_init(&tr->refs, 1u);
    *platform_data = tr;
    return NPA_OK;
}

void npa_plat_net_cleanup(void *platform_data)
{
    tracker_release((npa_dns_tracker *)platform_data);
}

uint64_t npa_plat_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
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
    if ((ip >> 24) == 0u)                        /* 0.0.0.0/8 unspecified */
        return true;
    if ((ip >> 24) == 10u)                       /* 10.0.0.0/8 RFC1918 */
        return true;
    if ((ip & 0xFFC00000u) == 0x64400000u)       /* 100.64.0.0/10 CGNAT */
        return true;
    if ((ip >> 24) == 127u)                      /* 127.0.0.0/8 loopback */
        return true;
    if ((ip >> 16) == 0xA9FEu)                   /* 169.254.0.0/16 link-local / cloud metadata */
        return true;
    if ((ip & 0xFFF00000u) == 0xAC100000u)       /* 172.16.0.0/12 RFC1918 */
        return true;
    if ((ip >> 16) == 0xC0A8u)                   /* 192.168.0.0/16 RFC1918 */
        return true;
    if ((ip >> 28) >= 14u)                       /* 224.0.0.0/4 multicast + 240/4 reserved */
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
    if (all_zero)                                /* :: unspecified */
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
            return true;                         /* ::1 loopback */
        return ipv4_bytes_private(b + 12);       /* ::/96 IPv4-compatible */
    }

    bool v4mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) {
            v4mapped = false;
            break;
        }
    }
    if (v4mapped && b[10] == 0xFFu && b[11] == 0xFFu)
        return ipv4_bytes_private(b + 12);       /* ::ffff:0:0/96 IPv4-mapped */

    if ((b[0] & 0xFEu) == 0xFCu)                 /* fc00::/7 ULA private */
        return true;
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) /* fe80::/10 link-local */
        return true;
    if (b[0] == 0xFFu)                           /* ff00::/8 multicast */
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
#if defined(__linux__) && !defined(__ANDROID__)
    while (len) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t take = len > 65536u ? 65536u : len;
        ssize_t got = getrandom(out, take, 0);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0 && errno == ENOSYS)
            break;
        if (got <= 0)
            return NPA_IO;
        out += (size_t)got;
        len -= (size_t)got;
    }
#endif
    if (len) {
        int fd = open("/dev/urandom", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return NPA_IO;
        npa_status st = NPA_OK;
        while (len) {
            if (npa_cancelled(ctx)) {
                st = NPA_CANCELLED;
                break;
            }
            size_t take = len > 65536u ? 65536u : len;
            ssize_t got = read(fd, out, take);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                st = NPA_IO;
                break;
            }
            out += (size_t)got;
            len -= (size_t)got;
        }
        close(fd);
        return st;
    }
    return NPA_OK;
}

static bool set_sock_flags(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
        return false;
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl < 0 || fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) < 0)
        return false;
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return true;
}

static npa_status connect_addr(nopen_api_ctx_t *ctx, int family, int socktype, int protocol,
                               const struct sockaddr *addr, socklen_t addrlen,
                               bool udp, uint64_t deadline_ms, npa_sock_t *out_sock)
{
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    int type = socktype;
#ifdef SOCK_NONBLOCK
    type |= SOCK_NONBLOCK;
#endif
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    int fd = socket(family, type, protocol);
    if (fd < 0)
        return NPA_IO;
    if (!set_sock_flags(fd)) {
        close(fd);
        return NPA_IO;
    }
    if (!udp) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }

    int rc = connect(fd, addr, addrlen);
    if (rc == 0) {
        *out_sock = fd;
        return NPA_OK;
    }
    if (errno != EINPROGRESS && errno != EINTR) {
        close(fd);
        return NPA_IO;
    }

    for (;;) {
        if (npa_cancelled(ctx)) {
            close(fd);
            return NPA_CANCELLED;
        }
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline_ms) {
            close(fd);
            return NPA_EMPTY;
        }
        uint64_t rem = deadline_ms - now;
        int slice = rem > 10u ? 10 : (int)rem;
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return NPA_IO;
        }
        if (pr == 0)
            continue;
        int so_err = 0;
        socklen_t err_len = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            close(fd);
            return NPA_IO;
        }
        *out_sock = fd;
        return NPA_OK;
    }
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    npa_dns_tracker *tracker;
    char host[256];
    char port[16];
    int socktype;
    struct addrinfo *res;
    int gai_err;
    bool done;
    int refs;
} dns_job;

static void dns_job_release(dns_job *job)
{
    bool destroy = false;
    pthread_mutex_lock(&job->mu);
    if (--job->refs == 0)
        destroy = true;
    pthread_mutex_unlock(&job->mu);
    if (destroy) {
        if (job->res)
            freeaddrinfo(job->res);
        tracker_release(job->tracker);
        pthread_cond_destroy(&job->cv);
        pthread_mutex_destroy(&job->mu);
        free(job);
    }
}

static void *dns_worker(void *arg)
{
    dns_job *job = arg;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = job->socktype;

    struct addrinfo *res = NULL;
    int err = getaddrinfo(job->host, job->port, &hints, &res);

    pthread_mutex_lock(&job->mu);
    job->res = res;
    job->gai_err = err;
    job->done = true;
    pthread_cond_signal(&job->cv);
    pthread_mutex_unlock(&job->mu);

    if (job->tracker)
        atomic_fetch_sub_explicit(&job->tracker->active, 1u, memory_order_acq_rel);
    dns_job_release(job);
    return NULL;
}

static npa_status resolve_cancellable(nopen_api_ctx_t *ctx, npa_dns_tracker *tr,
                                      const char *host, uint16_t port,
                                      int socktype, uint64_t deadline_ms, struct addrinfo **out)
{
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen >= 256)
        return NPA_INVALID;

    /* Cap concurrent in-flight/detached DNS threads per context (F8). */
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

    dns_job *job = calloc(1, sizeof(*job));
    if (!job) {
        if (tr)
            atomic_fetch_sub_explicit(&tr->active, 1u, memory_order_acq_rel);
        return NPA_NOMEM;
    }
    pthread_mutex_init(&job->mu, NULL);
    pthread_cond_init(&job->cv, NULL);
    if (tr) {
        atomic_fetch_add_explicit(&tr->refs, 1u, memory_order_relaxed);
        job->tracker = tr;
    }
    memcpy(job->host, host, hlen + 1);
    snprintf(job->port, sizeof(job->port), "%u", (unsigned)port);
    job->socktype = socktype;
    job->refs = 2;

    pthread_t th;
    if (pthread_create(&th, NULL, dns_worker, job) != 0) {
        if (tr)
            atomic_fetch_sub_explicit(&tr->active, 1u, memory_order_acq_rel);
        job->refs = 1;
        dns_job_release(job);
        return NPA_IO;
    }

    npa_status status = NPA_IO;
    bool finished = false;
    for (;;) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        pthread_mutex_lock(&job->mu);
        if (job->done) {
            finished = true;
            if (job->gai_err == 0 && job->res) {
                *out = job->res;
                job->res = NULL;
                status = NPA_OK;
            } else {
                status = NPA_IO;
            }
            pthread_mutex_unlock(&job->mu);
            break;
        }
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline_ms) {
            pthread_mutex_unlock(&job->mu);
            status = NPA_EMPTY;
            break;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        uint64_t rem = deadline_ms - now;
        long add_ms = rem > 10u ? 10L : (long)rem;
        ts.tv_nsec += add_ms * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&job->cv, &job->mu, &ts);
        pthread_mutex_unlock(&job->mu);
    }

    if (finished)
        pthread_join(th, NULL);
    else
        pthread_detach(th);
    dns_job_release(job);
    return status;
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

    /* Fast path: numeric IPv4 or IPv6 literal avoids DNS thread completely. */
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
                            (const struct sockaddr *)&sa, (socklen_t)sizeof(sa),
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
                            (const struct sockaddr *)&sa6, (socklen_t)sizeof(sa6),
                            udp, deadline, out_sock);
    }

    struct addrinfo *list = NULL;
    npa_status st = resolve_cancellable(ctx, (npa_dns_tracker *)platform_data,
                                        host, port, socktype, deadline, &list);
    if (st != NPA_OK)
        return st;

    /* F3: Reject DNS rebinding / private/loopback/metadata resolution for domain rules. */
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
                          ai->ai_addr, ai->ai_addrlen, udp, deadline, out_sock);
        if (st == NPA_OK || st == NPA_CANCELLED)
            break;
    }
    freeaddrinfo(list);
    return st;
}

void npa_plat_close(npa_sock_t sock)
{
    if (sock >= 0)
        close(sock);
}

npa_status npa_plat_poll(nopen_api_ctx_t *ctx, npa_sock_t sock,
                         uint32_t events, uint32_t timeout_ms, uint32_t *revents)
{
    if (sock < 0 || !revents)
        return NPA_INVALID;
    *revents = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;

    short pevents = 0;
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
        struct pollfd pfd = {.fd = sock, .events = pevents};
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            return NPA_IO;
        }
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
    if (sock < 0 || !done)
        return NPA_INVALID;
    *done = 0;
    if (len == 0)
        return NPA_OK;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    for (;;) {
        ssize_t n = send(sock, data, len, flags);
        if (n > 0) {
            *done = (size_t)n;
            return NPA_OK;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return NPA_EMPTY;
        return NPA_IO;
    }
}

npa_status npa_plat_recv_nb(npa_sock_t sock, void *buf, size_t cap, size_t *done)
{
    if (sock < 0 || !done || (!buf && cap))
        return NPA_INVALID;
    *done = 0;
    if (cap == 0)
        return NPA_OK;
    for (;;) {
        ssize_t n = recv(sock, buf, cap, 0);
        if (n >= 0) {
            *done = (size_t)n;
            return NPA_OK;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return NPA_EMPTY;
        return NPA_IO;
    }
}

#endif
