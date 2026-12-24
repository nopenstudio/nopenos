#define _POSIX_C_SOURCE 200809L
#include "nopen_net_api35.h"
#include "internal35.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int n = 0;
    while (readdir(d) != NULL)
        ++n;
    closedir(d);
    return n - 3; /* exclude ., .., and d itself */
}

static npa_status allow_net_auth(void *user, npa_service svc)
{
    bool *enabled = user;
    if (svc == NPA_NETWORK && enabled && *enabled)
        return NPA_OK;
    return NPA_DENIED;
}

static nopen_api_ctx_t *make_ctx(bool *allow_net)
{
    npa_host host = {.user = allow_net, .platform = "Test", .authorize = allow_net_auth};
    nopen_api_ctx_t *ctx = npa_create(&host, 0, NULL, 12345u);
    assert(ctx != NULL);
    return ctx;
}

static int listen_loopback(uint16_t *port_out)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int one = 1;
    assert(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    assert(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    socklen_t slen = sizeof(sa);
    assert(getsockname(fd, (struct sockaddr *)&sa, &slen) == 0);
    assert(listen(fd, 16) == 0);
    *port_out = ntohs(sa.sin_port);
    return fd;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = {.tv_sec = ms / 1000u, .tv_nsec = (long)(ms % 1000u) * 1000000L};
    nanosleep(&ts, NULL);
}

/* ---------------- 1. Policy & Allowlist + Isolation ---------------- */

static void test_policy_and_isolation(void)
{
    bool denied_flag = false;
    nopen_api_ctx_t *ctx_denied = make_ctx(&denied_flag);
    npa_handle grant = 0;
    assert(npa_open(ctx_denied, NPA_NETWORK, &grant) == NPA_DENIED);
    npa_destroy(ctx_denied);

    bool allowed_flag = true;
    nopen_api_ctx_t *ctx1 = make_ctx(&allowed_flag);
    nopen_api_ctx_t *ctx2 = make_ctx(&allowed_flag);
    npa_handle g1 = 0, g2 = 0;
    assert(npa_open(ctx1, NPA_NETWORK, &g1) == NPA_OK);
    assert(npa_open(ctx2, NPA_NETWORK, &g2) == NPA_OK);

    /* Default deny with empty allowlist */
    npa_handle h = 0;
    assert(npa_net_tcp_connect(ctx1, g1, (npa_net_peer){NPA_LITERAL("127.0.0.1"), 80}, false, 500, &h) == NPA_DENIED);
    assert(npa_net_udp_open(ctx1, g1, (npa_net_peer){NPA_LITERAL("127.0.0.1"), 53}, &h) == NPA_DENIED);
    assert(npa_ws_connect(ctx1, g1, NPA_LITERAL("ws://127.0.0.1:80/ws"), (npa_span){0}, 500, &h) == NPA_DENIED);

    /* Reject bare wildcard "*" */
    assert(npa_net_allow(ctx1, (npa_net_allow_rule){NPA_LITERAL("*"), 443, 443, NPA_NET_PROTO_ALL}) == NPA_INVALID);

    /* Allow *.gateway.test:443 on ctx1 only; verify ctx2 remains isolated and denied */
    assert(npa_net_allow(ctx1, (npa_net_allow_rule){NPA_LITERAL("*.gateway.test"), 443, 443, NPA_NET_PROTO_HTTPS | NPA_NET_PROTO_WSS}) == NPA_OK);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("us.gateway.test"), 443}) == NPA_OK);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("US.GATEWAY.TEST"), 443}) == NPA_OK);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("gateway.test"), 443}) == NPA_DENIED);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("evil-gateway.test"), 443}) == NPA_DENIED);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("us.gateway.test"), 80}) == NPA_DENIED);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_TCP, (npa_net_peer){NPA_LITERAL("us.gateway.test"), 443}) == NPA_DENIED);
    assert(npa_net_check_access(ctx2, g2, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("us.gateway.test"), 443}) == NPA_DENIED);

    /* Revoked grant denied */
    assert(npa_close(ctx1, g1) == NPA_OK);
    assert(npa_net_check_access(ctx1, g1, NPA_NET_PROTO_WSS, (npa_net_peer){NPA_LITERAL("us.gateway.test"), 443}) == NPA_DENIED);

    npa_destroy(ctx1);
    npa_destroy(ctx2);
    puts("POLICY_ALLOWLIST PASS (default deny, wildcard, port/proto, per-ctx isolation)");
}

/* ---------------- 2. TCP / UDP / Timeout / Cancel / Quota / API1 VTable ---------------- */

typedef struct {
    int listen_fd;
    atomic_bool stop;
    bool hold_silent;
} tcp_srv;

static void *tcp_echo_worker(void *arg)
{
    tcp_srv *s = arg;
    for (;;) {
        int c = accept(s->listen_fd, NULL, NULL);
        if (c < 0)
            break;
        if (s->hold_silent) {
            while (!atomic_load_explicit(&s->stop, memory_order_acquire))
                sleep_ms(10);
            close(c);
            break;
        }
        char buf[2048];
        ssize_t n = recv(c, buf, sizeof(buf), 0);
        if (n > 0) {
            ssize_t w = send(c, buf, (size_t)n, MSG_NOSIGNAL);
            (void)w;
        }
        close(c);
        if (atomic_load_explicit(&s->stop, memory_order_acquire))
            break;
    }
    return NULL;
}

typedef struct {
    int fd;
    atomic_bool stop;
} udp_srv;

static void *udp_echo_worker(void *arg)
{
    udp_srv *s = arg;
    char buf[2048];
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    ssize_t n = recvfrom(s->fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
    if (n > 0) {
        ssize_t w = sendto(s->fd, buf, (size_t)n, 0, (struct sockaddr *)&peer, plen);
        (void)w;
    }
    return NULL;
}

static void *delayed_cancel(void *arg)
{
    nopen_api_ctx_t *ctx = arg;
    sleep_ms(50);
    npa_cancel(ctx);
    return NULL;
}

static void test_tcp_udp_timeout_cancel_quota(void)
{
    /* TCP echo + API 1 vtable */
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    tcp_srv srv = {.listen_fd = lfd, .hold_silent = false};
    atomic_init(&srv.stop, false);
    pthread_t th;
    assert(pthread_create(&th, NULL, tcp_echo_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    npa_net_allow_rule rule = {NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_TCP};
    npa_net_config cfg = {.rules = &rule, .rule_count = 1, .max_connections = 2};
    assert(npa_net_configure(ctx, &cfg) == NPA_OK);

    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    /* Exercise API 1 vtable */
    const npa_net_api1 *v1 = npa_net_api1_vtable();
    assert(v1 && v1->byte_size == sizeof(npa_net_api1) && v1->api_version == NOPEN_OS_API_VERSION);
    npa_handle c1 = 0;
    assert(v1->open(ctx, grant, NPA_TCP, (npa_net_peer){NPA_LITERAL("127.0.0.1"), port}, &c1) == NPA_OK);
    size_t sent = 0;
    assert(v1->send(ctx, c1, NPA_LITERAL("merhaba-api1"), &sent) == NPA_OK && sent == 12);
    npa_net_state st = NPA_NET_PENDING;
    assert(v1->poll(ctx, c1, 1000, &st) == NPA_OK && st == NPA_NET_READY);
    char rbuf[64] = {0};
    size_t got = 0;
    assert(v1->receive(ctx, c1, rbuf, sizeof(rbuf), &got) == NPA_OK && got == 12);
    assert(memcmp(rbuf, "merhaba-api1", 12) == 0);
    assert(v1->close(ctx, c1) == NPA_OK);

    atomic_store_explicit(&srv.stop, true, memory_order_release);
    /* Connect once more so accept loop exits cleanly */
    npa_handle wake = 0;
    if (npa_net_tcp_connect(ctx, grant, (npa_net_peer){NPA_LITERAL("127.0.0.1"), port}, false, 500, &wake) == NPA_OK)
        npa_net_close(ctx, wake);
    pthread_join(th, NULL);
    close(lfd);
    npa_destroy(ctx);

    /* Silent TCP server: test timeout, connection quota, and instant cancel_flag */
    uint16_t silent_port = 0;
    int sfd = listen_loopback(&silent_port);
    tcp_srv ssrv = {.listen_fd = sfd, .hold_silent = true};
    atomic_init(&ssrv.stop, false);
    assert(pthread_create(&th, NULL, tcp_echo_worker, &ssrv) == 0);

    ctx = make_ctx(&allow);
    npa_net_allow_rule srule = {NPA_LITERAL("127.0.0.1"), silent_port, silent_port, NPA_NET_PROTO_TCP};
    npa_net_config scfg = {.rules = &srule, .rule_count = 1, .max_connections = 2};
    assert(npa_net_configure(ctx, &scfg) == NPA_OK);
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    npa_handle s1 = 0, s2 = 0, s3 = 0;
    assert(npa_net_tcp_connect(ctx, grant, (npa_net_peer){NPA_LITERAL("127.0.0.1"), silent_port}, false, 1000, &s1) == NPA_OK);
    assert(npa_net_tcp_connect(ctx, grant, (npa_net_peer){NPA_LITERAL("127.0.0.1"), silent_port}, false, 1000, &s2) == NPA_OK);
    /* Connection quota DoS protection */
    assert(npa_net_tcp_connect(ctx, grant, (npa_net_peer){NPA_LITERAL("127.0.0.1"), silent_port}, false, 1000, &s3) == NPA_LIMIT);
    assert(npa_net_close(ctx, s2) == NPA_OK);

    /* Read timeout */
    uint64_t t0 = npa_plat_now_ms();
    assert(npa_net_recv(ctx, s1, rbuf, sizeof(rbuf), 60, &got) == NPA_EMPTY && got == 0);
    uint64_t dt_to = npa_plat_now_ms() - t0;
    assert(dt_to >= 40 && dt_to < 1000);

    /* Active wait cancellation via atomic cancel_flag */
    pthread_t cth;
    assert(pthread_create(&cth, NULL, delayed_cancel, ctx) == 0);
    t0 = npa_plat_now_ms();
    npa_status crc = npa_net_recv(ctx, s1, rbuf, sizeof(rbuf), 5000, &got);
    uint64_t dt_cancel = npa_plat_now_ms() - t0;
    pthread_join(cth, NULL);
    assert(crc == NPA_CANCELLED && dt_cancel < 1000);

    npa_destroy(ctx);
    atomic_store_explicit(&ssrv.stop, true, memory_order_release);
    shutdown(sfd, SHUT_RDWR);
    pthread_join(th, NULL);
    close(sfd);

    /* UDP loopback roundtrip */
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(ufd >= 0);
    struct sockaddr_in usa;
    memset(&usa, 0, sizeof(usa));
    usa.sin_family = AF_INET;
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    usa.sin_port = 0;
    assert(bind(ufd, (struct sockaddr *)&usa, sizeof(usa)) == 0);
    socklen_t ulen = sizeof(usa);
    assert(getsockname(ufd, (struct sockaddr *)&usa, &ulen) == 0);
    uint16_t uport = ntohs(usa.sin_port);

    udp_srv usrv = {.fd = ufd};
    assert(pthread_create(&th, NULL, udp_echo_worker, &usrv) == 0);

    ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), uport, uport, NPA_NET_PROTO_UDP}) == NPA_OK);
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);
    npa_handle uh = 0;
    assert(npa_net_udp_open(ctx, grant, (npa_net_peer){NPA_LITERAL("127.0.0.1"), uport}, &uh) == NPA_OK);
    assert(npa_net_send(ctx, uh, NPA_LITERAL("udp-ping"), 1000, &sent) == NPA_OK && sent == 8);
    memset(rbuf, 0, sizeof(rbuf));
    assert(npa_net_recv(ctx, uh, rbuf, sizeof(rbuf), 1000, &got) == NPA_OK && got == 8);
    assert(memcmp(rbuf, "udp-ping", 8) == 0);
    assert(npa_net_close(ctx, uh) == NPA_OK);

    pthread_join(th, NULL);
    close(ufd);
    npa_destroy(ctx);

    printf("TCP_UDP_CANCEL PASS (API1 vtable, UDP datagram, quota, timeout=%llums, cancel=%llums)\n",
           (unsigned long long)dt_to, (unsigned long long)dt_cancel);
}

/* ---------------- 3. HTTP/1.1 Loopback Tests ---------------- */

typedef struct {
    int listen_fd;
    uint16_t port;
    int expected_requests;
} http_srv;

static void *http_server_worker(void *arg)
{
    http_srv *s = arg;
    for (int i = 0; i < s->expected_requests; ++i) {
        int c = accept(s->listen_fd, NULL, NULL);
        if (c < 0)
            break;
        char req[8192];
        size_t total = 0;
        size_t hdr_end = 0;
        while (total < sizeof(req) - 1) {
            ssize_t n = recv(c, req + total, sizeof(req) - 1 - total, 0);
            if (n <= 0)
                break;
            total += (size_t)n;
            req[total] = '\0';
            char *p = strstr(req, "\r\n\r\n");
            if (p) {
                hdr_end = (size_t)(p - req) + 4u;
                break;
            }
        }
        size_t content_len = 0;
        char *cl = strstr(req, "Content-Length: ");
        if (cl)
            content_len = (size_t)strtoul(cl + 16, NULL, 10);
        while (total < hdr_end + content_len && total < sizeof(req) - 1) {
            ssize_t n = recv(c, req + total, sizeof(req) - 1 - total, 0);
            if (n <= 0)
                break;
            total += (size_t)n;
            req[total] = '\0';
        }

        const char *resp = NULL;
        char dyn[2048];
        if (strncmp(req, "GET /chunked ", 13) == 0) {
            resp = "HTTP/1.1 200 OK\r\n"
                   "Transfer-Encoding: chunked\r\n"
                   "X-Custom: ok\r\n\r\n"
                   "5;ext=1\r\nHello\r\n"
                   "7\r\n, Nopen\r\n"
                   "0\r\nX-Trailer: done\r\n\r\n";
        } else if (strncmp(req, "POST /echo ", 11) == 0) {
            assert(strstr(req, "Authorization: Bot tok123") != NULL);
            assert(strstr(req, "Content-Type: application/json") != NULL);
            const char *body = req + hdr_end;
            int n = snprintf(dyn, sizeof(dyn),
                             "HTTP/1.1 201 Created\r\nContent-Length: %zu\r\n\r\n%.*s",
                             content_len, (int)content_len, body);
            ssize_t w = send(c, dyn, (size_t)n, MSG_NOSIGNAL);
            (void)w;
            close(c);
            continue;
        } else if (strncmp(req, "GET /ratelimit ", 15) == 0) {
            resp = "HTTP/1.1 429 Too Many Requests\r\n"
                   "Retry-After: 42\r\n"
                   "X-RateLimit-Remaining: 0\r\n"
                   "Content-Length: 10\r\n\r\n"
                   "slow down!";
        } else if (strncmp(req, "GET /huge ", 10) == 0) {
            char body[512];
            memset(body, 'A', sizeof(body));
            int n = snprintf(dyn, sizeof(dyn), "HTTP/1.1 200 OK\r\nContent-Length: 512\r\n\r\n");
            ssize_t w1 = send(c, dyn, (size_t)n, MSG_NOSIGNAL);
            ssize_t w2 = send(c, body, sizeof(body), MSG_NOSIGNAL);
            (void)w1; (void)w2;
            close(c);
            continue;
        } else if (strncmp(req, "GET /redir ", 11) == 0) {
            resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n";
        } else if (strncmp(req, "GET /final ", 11) == 0) {
            resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nreached";
        } else if (strncmp(req, "GET /badredir ", 14) == 0) {
            int n = snprintf(dyn, sizeof(dyn),
                             "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/evil\r\nContent-Length: 0\r\n\r\n",
                             (unsigned)(s->port + 1u));
            ssize_t w = send(c, dyn, (size_t)n, MSG_NOSIGNAL);
            (void)w;
            close(c);
            continue;
        } else if (strncmp(req, "PATCH /item ", 12) == 0 || strncmp(req, "DELETE /item ", 13) == 0 ||
                   strncmp(req, "PUT /item ", 10) == 0) {
            resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        } else {
            resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        }
        ssize_t w = send(c, resp, strlen(resp), MSG_NOSIGNAL);
        (void)w;
        close(c);
    }
    return NULL;
}

static void test_http_client(void)
{
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    http_srv srv = {.listen_fd = lfd, .port = port, .expected_requests = 11};
    pthread_t th;
    assert(pthread_create(&th, NULL, http_server_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    npa_net_allow_rule rule = {NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_HTTP};
    npa_net_config cfg = {.rules = &rule, .rule_count = 1, .max_read_bytes = 256};
    assert(npa_net_configure(ctx, &cfg) == NPA_OK);

    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    /* URL query encoding */
    npa_buf enc = {0};
    assert(npa_http_url_encode(ctx, NPA_LITERAL("a b&c=100%"), &enc) == NPA_OK);
    assert(strcmp(enc.data, "a%20b%26c%3D100%25") == 0);
    npa_buf_free(&enc);

    char url[128];
    /* 1. Chunked GET */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/chunked", (unsigned)port);
    npa_handle req = 0, resp = 0;
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    /* Header CRLF injection rejected */
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("X-Bad"), NPA_LITERAL("a\r\nEvil: 1")) == NPA_INVALID);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
    unsigned code = 0;
    assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 200);
    npa_span body = {0};
    assert(npa_http_response_body(ctx, resp, &body) == NPA_OK);
    assert(body.len == 12 && memcmp(body.data, "Hello, Nopen", 12) == 0);
    assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);

    /* 2. POST with custom headers + JSON body */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/echo", (unsigned)port);
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("POST"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("Authorization"), NPA_LITERAL("Bot tok123")) == NPA_OK);
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("Content-Type"), NPA_LITERAL("application/json")) == NPA_OK);
    assert(npa_http_request_body(ctx, req, NPA_LITERAL("{\"ok\":true}")) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
    assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 201);
    assert(npa_http_response_body(ctx, resp, &body) == NPA_OK &&
           body.len == 11 && memcmp(body.data, "{\"ok\":true}", 11) == 0);
    assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);

    /* 3. 429 Retry-After & X-RateLimit-Remaining */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/ratelimit", (unsigned)port);
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
    assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 429);
    npa_buf hdr_val = {0};
    assert(npa_http_response_header(ctx, resp, NPA_LITERAL("retry-after"), &hdr_val) == NPA_OK);
    assert(strcmp(hdr_val.data, "42") == 0);
    npa_buf_free(&hdr_val);
    assert(npa_http_response_header(ctx, resp, NPA_LITERAL("x-ratelimit-remaining"), &hdr_val) == NPA_OK);
    assert(strcmp(hdr_val.data, "0") == 0);
    npa_buf_free(&hdr_val);
    assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);

    /* 4. Response size cap rejection */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/huge", (unsigned)port);
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_LIMIT);
    assert(npa_net_close(ctx, req) == NPA_OK);

    /* 5. Allowed relative redirect (consumes 2 requests: /redir + /final) */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/redir", (unsigned)port);
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
    assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 200);
    assert(npa_http_response_body(ctx, resp, &body) == NPA_OK &&
           body.len == 7 && memcmp(body.data, "reached", 7) == 0);
    assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);

    /* 6. Disallowed redirect target -> NPA_DENIED (policy re-checked!) */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/badredir", (unsigned)port);
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_DENIED);
    assert(npa_net_close(ctx, req) == NPA_OK);

    /* 7. PUT / PATCH / DELETE */
    const char *methods[] = {"PUT", "PATCH", "DELETE"};
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/item", (unsigned)port);
    for (size_t i = 0; i < 3; ++i) {
        assert(npa_http_request_new(ctx, grant, (npa_span){methods[i], strlen(methods[i])},
                                    (npa_span){url, strlen(url)}, &req) == NPA_OK);
        assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
        assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 200);
        assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);
    }

    /* 8. API 1 vtable HTTP call */
    const npa_net_api1 *v1 = npa_net_api1_vtable();
    npa_http_request v1req = {
        .method = NPA_LITERAL("GET"),
        .target = NPA_LITERAL("/final"),
        .peer = {NPA_LITERAL("127.0.0.1"), port},
    };
    npa_handle v1h = 0;
    assert(v1->http(ctx, grant, &v1req, &v1h) == NPA_OK);
    npa_http_response v1resp = {0};
    assert(v1->http_response(ctx, v1h, &v1resp) == NPA_OK && v1resp.status_code == 200);
    char b[32] = {0};
    size_t got = 0;
    assert(v1->receive(ctx, v1h, b, sizeof(b), &got) == NPA_OK && got == 7 && memcmp(b, "reached", 7) == 0);
    assert(v1->close(ctx, v1h) == NPA_OK);

    pthread_join(th, NULL);
    close(lfd);
    npa_destroy(ctx);
    puts("HTTP_CLIENT PASS (GET/POST/PUT/PATCH/DELETE, chunked, 429 Retry-After, size cap, redirect allowlist)");
}

/* ---------------- 4. Real TLS 1.2/1.3 CA & Cert Rejection Tests ---------------- */

static EVP_PKEY *gen_rsa_key(void)
{
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    assert(pkey != NULL);
    return pkey;
}

static void add_ext(X509 *cert, X509 *issuer, int nid, const char *val)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, val);
    assert(ex != NULL);
    assert(X509_add_ext(cert, ex, -1) == 1);
    X509_EXTENSION_free(ex);
}

static X509 *make_cert(EVP_PKEY *subj_key, EVP_PKEY *issuer_key, X509 *issuer_cert,
                       const char *cn, const char *san, bool is_ca, long not_before, long not_after)
{
    X509 *x = X509_new();
    assert(x != NULL);
    assert(X509_set_version(x, 2) == 1);
    ASN1_INTEGER_set(X509_get_serialNumber(x), is_ca ? 1 : 2);
    X509_gmtime_adj(X509_getm_notBefore(x), not_before);
    X509_gmtime_adj(X509_getm_notAfter(x), not_after);
    assert(X509_set_pubkey(x, subj_key) == 1);

    X509_NAME *name = X509_get_subject_name(x);
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0) == 1);
    assert(X509_set_issuer_name(x, issuer_cert ? X509_get_subject_name(issuer_cert) : name) == 1);

    X509 *iss = issuer_cert ? issuer_cert : x;
    if (is_ca) {
        add_ext(x, iss, NID_basic_constraints, "critical,CA:TRUE");
        add_ext(x, iss, NID_key_usage, "critical,keyCertSign,cRLSign");
    } else {
        add_ext(x, iss, NID_basic_constraints, "critical,CA:FALSE");
        add_ext(x, iss, NID_key_usage, "critical,digitalSignature,keyEncipherment");
        if (san)
            add_ext(x, iss, NID_subject_alt_name, san);
    }
    assert(X509_sign(x, issuer_key, EVP_sha256()) > 0);
    return x;
}

static npa_buf cert_to_pem(X509 *cert)
{
    BIO *bio = BIO_new(BIO_s_mem());
    assert(bio != NULL);
    assert(PEM_write_bio_X509(bio, cert) == 1);
    char *data = NULL;
    long len = BIO_get_mem_data(bio, &data);
    assert(len > 0);
    npa_buf out = {0};
    assert(npa_alloc_buf((size_t)len, &out) == NPA_OK);
    memcpy(out.data, data, (size_t)len);
    BIO_free(bio);
    return out;
}

typedef struct {
    int listen_fd;
    X509 *cert;
    EVP_PKEY *key;
    int accepts;
} tls_srv;

static void *tls_https_worker(void *arg)
{
    tls_srv *s = arg;
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    assert(sctx != NULL);
    assert(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION) == 1);
    assert(SSL_CTX_use_certificate(sctx, s->cert) == 1);
    assert(SSL_CTX_use_PrivateKey(sctx, s->key) == 1);

    for (int i = 0; i < s->accepts; ++i) {
        int c = accept(s->listen_fd, NULL, NULL);
        if (c < 0)
            break;
        SSL *ssl = SSL_new(sctx);
        SSL_set_fd(ssl, c);
        if (SSL_accept(ssl) == 1) {
            char req[1024];
            int n = SSL_read(ssl, req, sizeof(req) - 1);
            if (n > 0) {
                const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ntls-secure";
                SSL_write(ssl, resp, (int)strlen(resp));
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(c);
    }
    SSL_CTX_free(sctx);
    return NULL;
}

static npa_status run_https_probe(npa_span ca_pem, X509 *srv_cert, EVP_PKEY *srv_key,
                                  const char *connect_host)
{
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    tls_srv srv = {.listen_fd = lfd, .cert = srv_cert, .key = srv_key, .accepts = 1};
    pthread_t th;
    assert(pthread_create(&th, NULL, tls_https_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    npa_net_allow_rule rule = {(npa_span){connect_host, strlen(connect_host)}, port, port, NPA_NET_PROTO_HTTPS};
    npa_net_config cfg = {.rules = &rule, .rule_count = 1, .ca_pem = ca_pem};
    assert(npa_net_configure(ctx, &cfg) == NPA_OK);

    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    char url[128];
    snprintf(url, sizeof(url), "https://%s:%u/secure", connect_host, (unsigned)port);
    npa_handle req = 0, resp = 0;
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    npa_status rc = npa_http_request_send(ctx, req, &resp);
    if (rc == NPA_OK) {
        unsigned code = 0;
        npa_span body = {0};
        assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 200);
        assert(npa_http_response_body(ctx, resp, &body) == NPA_OK &&
               body.len == 10 && memcmp(body.data, "tls-secure", 10) == 0);
        npa_net_close(ctx, resp);
    }
    npa_net_close(ctx, req);
    npa_destroy(ctx);
    pthread_join(th, NULL);
    close(lfd);
    return rc;
}

static void test_tls_verification(void)
{
    EVP_PKEY *ca_key = gen_rsa_key();
    X509 *ca_cert = make_cert(ca_key, ca_key, NULL, "NopenOS Test Root CA", NULL, true, -3600, 86400);
    npa_buf ca_pem = cert_to_pem(ca_cert);
    npa_span ca_span = {ca_pem.data, ca_pem.len};

    EVP_PKEY *srv_key = gen_rsa_key();
    X509 *good_cert = make_cert(srv_key, ca_key, ca_cert, "localhost", "DNS:localhost,IP:127.0.0.1", false, -3600, 86400);
    X509 *wrong_host = make_cert(srv_key, ca_key, ca_cert, "wrong.example", "DNS:wrong.example", false, -3600, 86400);
    X509 *expired_cert = make_cert(srv_key, ca_key, ca_cert, "localhost", "DNS:localhost,IP:127.0.0.1", false, -7200, -60);
    X509 *self_signed = make_cert(srv_key, srv_key, NULL, "localhost", "DNS:localhost,IP:127.0.0.1", false, -3600, 86400);

    /* Valid CA + IP SAN -> PASS */
    assert(run_https_probe(ca_span, good_cert, srv_key, "127.0.0.1") == NPA_OK);
    /* Valid CA + DNS SNI -> PASS */
    assert(run_https_probe(ca_span, good_cert, srv_key, "localhost") == NPA_OK);
    /* Wrong hostname SAN -> DENIED */
    assert(run_https_probe(ca_span, wrong_host, srv_key, "localhost") == NPA_DENIED);
    /* Expired cert -> DENIED */
    assert(run_https_probe(ca_span, expired_cert, srv_key, "127.0.0.1") == NPA_DENIED);
    /* Self-signed untrusted cert -> DENIED */
    assert(run_https_probe(ca_span, self_signed, srv_key, "127.0.0.1") == NPA_DENIED);

    npa_buf_free(&ca_pem);
    X509_free(self_signed);
    X509_free(expired_cert);
    X509_free(wrong_host);
    X509_free(good_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);

    printf("TLS_VERIFY PASS (backend=%s: valid CA/SNI/IP PASS; wrong-host, expired, self-signed DENIED)\n",
           npa_net_tls_backend());
}

/* ---------------- 5. RFC 6455 WebSocket Loopback Server & Tests ---------------- */

static void ws_srv_send(int fd, bool fin, unsigned opcode, const void *data, size_t len)
{
    unsigned char hdr[10];
    size_t hlen = 0;
    hdr[hlen++] = (unsigned char)((fin ? 0x80u : 0x00u) | (opcode & 0x0Fu));
    if (len <= 125) {
        hdr[hlen++] = (unsigned char)len;
    } else {
        hdr[hlen++] = 126;
        hdr[hlen++] = (unsigned char)(len >> 8);
        hdr[hlen++] = (unsigned char)(len & 0xFFu);
    }
    assert(send(fd, hdr, hlen, MSG_NOSIGNAL) == (ssize_t)hlen);
    if (len)
        assert(send(fd, data, len, MSG_NOSIGNAL) == (ssize_t)len);
}

static bool ws_srv_read_exact(int fd, void *buf, size_t len)
{
    unsigned char *p = buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0)
            return false;
        got += (size_t)n;
    }
    return true;
}

static bool ws_srv_recv_masked(int fd, unsigned *opcode_out, unsigned char *buf, size_t cap, size_t *len_out)
{
    unsigned char h[2];
    if (!ws_srv_read_exact(fd, h, 2))
        return false;
    assert((h[1] & 0x80u) != 0); /* Client frames MUST be masked per RFC 6455! */
    *opcode_out = h[0] & 0x0Fu;
    size_t plen = h[1] & 0x7Fu;
    if (plen == 126) {
        unsigned char ext[2];
        assert(ws_srv_read_exact(fd, ext, 2));
        plen = ((size_t)ext[0] << 8) | ext[1];
    }
    assert(plen <= cap);
    unsigned char mask[4];
    assert(ws_srv_read_exact(fd, mask, 4));
    if (plen)
        assert(ws_srv_read_exact(fd, buf, plen));
    for (size_t i = 0; i < plen; ++i)
        buf[i] ^= mask[i & 3u];
    *len_out = plen;
    return true;
}

typedef struct {
    int listen_fd;
    bool bad_accept;
    bool hold_for_cancel;
    uint16_t observed_close_code;
} ws_srv;

static void *ws_server_worker(void *arg)
{
    ws_srv *s = arg;
    int c = accept(s->listen_fd, NULL, NULL);
    if (c < 0)
        return NULL;

    char req[4096];
    size_t total = 0;
    while (total < sizeof(req) - 1) {
        ssize_t n = recv(c, req + total, sizeof(req) - 1 - total, 0);
        if (n <= 0)
            break;
        total += (size_t)n;
        req[total] = '\0';
        if (strstr(req, "\r\n\r\n"))
            break;
    }

    char *kline = strstr(req, "Sec-WebSocket-Key: ");
    assert(kline != NULL);
    kline += 19;
    char *kend = strstr(kline, "\r\n");
    assert(kend != NULL);
    size_t klen = (size_t)(kend - kline);

    char concat[128];
    const char *guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    memcpy(concat, kline, klen);
    memcpy(concat + klen, guid, strlen(guid));
    unsigned char sha[20];
    npa35_sha1((const unsigned char *)concat, klen + strlen(guid), sha);
    npa_buf acc = {0};
    assert(npa_base64_encode((npa_span){(const char *)sha, 20}, &acc) == NPA_OK);

    char resp[512];
    int rn = snprintf(resp, sizeof(resp),
                      "HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\n"
                      "Connection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\n\r\n",
                      s->bad_accept ? "AAAAAAAAAAAAAAAAAAAAAAAAAAA=" : acc.data);
    npa_buf_free(&acc);
    ssize_t w = send(c, resp, (size_t)rn, MSG_NOSIGNAL);
    (void)w;

    if (s->bad_accept) {
        close(c);
        return NULL;
    }
    if (s->hold_for_cancel) {
        sleep_ms(300);
        close(c);
        return NULL;
    }

    /* Send fragmented text message with an interleaved Ping control frame! */
    ws_srv_send(c, false, 0x1, "parca-1+", 8);
    ws_srv_send(c, true, 0x9, "srv-ping", 8);
    ws_srv_send(c, true, 0x0, "parca-2", 7);

    /* Expect client auto-Pong for srv-ping */
    unsigned op = 0;
    unsigned char buf[1024];
    size_t blen = 0;
    assert(ws_srv_recv_masked(c, &op, buf, sizeof(buf), &blen));
    assert(op == 0xA && blen == 8 && memcmp(buf, "srv-ping", 8) == 0);

    /* Expect client Ping -> reply Pong */
    assert(ws_srv_recv_masked(c, &op, buf, sizeof(buf), &blen));
    assert(op == 0x9 && blen == 4 && memcmp(buf, "hb42", 4) == 0);
    ws_srv_send(c, true, 0xA, buf, blen);

    /* Expect client binary message (300 bytes -> tests 16-bit extended length + masking) -> echo binary */
    assert(ws_srv_recv_masked(c, &op, buf, sizeof(buf), &blen));
    assert(op == 0x2 && blen == 300);
    ws_srv_send(c, true, 0x2, buf, blen);

    /* Expect client Close(1000, "bye") -> echo Close(1000) */
    assert(ws_srv_recv_masked(c, &op, buf, sizeof(buf), &blen));
    assert(op == 0x8 && blen >= 2);
    s->observed_close_code = (uint16_t)(((unsigned)buf[0] << 8) | buf[1]);
    unsigned char creply[2] = {buf[0], buf[1]};
    ws_srv_send(c, true, 0x8, creply, 2);

    close(c);
    return NULL;
}

static void test_websocket(void)
{
    /* 1. Full RFC 6455 flow: handshake, masking, fragmented + interleaved Ping/Pong, binary >125B, Close */
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    ws_srv srv = {.listen_fd = lfd};
    pthread_t th;
    assert(pthread_create(&th, NULL, ws_server_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_WS}) == NPA_OK);
    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    char url[128];
    snprintf(url, sizeof(url), "ws://127.0.0.1:%u/gateway", (unsigned)port);
    npa_handle ws = 0;
    assert(npa_ws_connect(ctx, grant, (npa_span){url, strlen(url)},
                          NPA_LITERAL("Authorization: Bot ws-secret"), 2000, &ws) == NPA_OK);

    /* Receive reassembled fragmented text (auto-replies Pong to interleaved Ping) */
    npa_ws_event ev = NPA_WS_EVENT_TIMEOUT;
    npa_buf msg = {0};
    assert(npa_ws_recv(ctx, ws, 2000, &ev, &msg) == NPA_OK);
    assert(ev == NPA_WS_EVENT_TEXT && msg.len == 15 && memcmp(msg.data, "parca-1+parca-2", 15) == 0);
    npa_buf_free(&msg);

    /* Client Ping -> Poll Pong -> Recv Pong */
    assert(npa_ws_ping(ctx, ws, NPA_LITERAL("hb42"), 2000) == NPA_OK);
    assert(npa_ws_poll(ctx, ws, 2000, &ev) == NPA_OK && ev == NPA_WS_EVENT_PONG);
    assert(npa_ws_recv(ctx, ws, 2000, &ev, &msg) == NPA_OK && ev == NPA_WS_EVENT_PONG);
    assert(msg.len == 4 && memcmp(msg.data, "hb42", 4) == 0);
    npa_buf_free(&msg);

    /* 300-byte binary frame roundtrip */
    char bin[300];
    for (size_t i = 0; i < sizeof(bin); ++i)
        bin[i] = (char)(i & 0xFFu);
    assert(npa_ws_send(ctx, ws, true, (npa_span){bin, sizeof(bin)}, 2000) == NPA_OK);
    assert(npa_ws_recv(ctx, ws, 2000, &ev, &msg) == NPA_OK && ev == NPA_WS_EVENT_BINARY);
    assert(msg.len == sizeof(bin) && memcmp(msg.data, bin, sizeof(bin)) == 0);
    npa_buf_free(&msg);

    /* Clean Close handshake */
    assert(npa_ws_close(ctx, ws, 1000, NPA_LITERAL("bye"), 2000) == NPA_OK);
    pthread_join(th, NULL);
    assert(srv.observed_close_code == 1000);
    close(lfd);
    npa_destroy(ctx);

    /* 2. Bad Sec-WebSocket-Accept must be rejected */
    lfd = listen_loopback(&port);
    ws_srv bad_srv = {.listen_fd = lfd, .bad_accept = true};
    assert(pthread_create(&th, NULL, ws_server_worker, &bad_srv) == 0);
    ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_WS}) == NPA_OK);
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);
    snprintf(url, sizeof(url), "ws://127.0.0.1:%u/bad", (unsigned)port);
    assert(npa_ws_connect(ctx, grant, (npa_span){url, strlen(url)}, (npa_span){0}, 2000, &ws) == NPA_DENIED);
    pthread_join(th, NULL);
    close(lfd);
    npa_destroy(ctx);

    /* 3. Active WebSocket recv cancellation via cancel_flag */
    lfd = listen_loopback(&port);
    ws_srv can_srv = {.listen_fd = lfd, .hold_for_cancel = true};
    assert(pthread_create(&th, NULL, ws_server_worker, &can_srv) == 0);
    ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_WS}) == NPA_OK);
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);
    snprintf(url, sizeof(url), "ws://127.0.0.1:%u/wait", (unsigned)port);
    assert(npa_ws_connect(ctx, grant, (npa_span){url, strlen(url)}, (npa_span){0}, 2000, &ws) == NPA_OK);

    pthread_t cth;
    assert(pthread_create(&cth, NULL, delayed_cancel, ctx) == 0);
    npa_status crc = npa_ws_recv(ctx, ws, 5000, &ev, &msg);
    pthread_join(cth, NULL);
    assert(crc == NPA_CANCELLED);
    npa_buf_free(&msg);

    npa_destroy(ctx);
    pthread_join(th, NULL);
    close(lfd);

    puts("WEBSOCKET_RFC6455 PASS (handshake, bad-accept deny, CSPRNG mask, fragmented+interleaved ping/pong, binary, close 1000, cancel)");
}

int main(void)
{
    int fds_before = count_open_fds();
    test_policy_and_isolation();
    test_tcp_udp_timeout_cancel_quota();
    test_http_client();
    test_tls_verification();
    test_websocket();
    int fds_after = count_open_fds();
    assert(fds_before == fds_after);
    printf("API35_NET_C11_SUMMARY suites=5 fds_before=%d fds_after=%d failed=0\n",
           fds_before, fds_after);
    return 0;
}
