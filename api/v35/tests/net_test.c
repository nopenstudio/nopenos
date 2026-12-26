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

/* ---------------- 6. Security Audit Regression Suites (F1 - F9) ---------------- */

typedef struct {
    int listen_fd;
    X509 *cert;
    EVP_PKEY *key;
    int mode; /* 0 = unclean EOF truncation, 1 = clean close_notify EOF, 2 = TLS 1.1 only */
} f1_tls_srv;

static void *f1_tls_worker(void *arg)
{
    f1_tls_srv *s = arg;
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    assert(sctx != NULL);
    if (s->mode == 2) {
        assert(SSL_CTX_set_min_proto_version(sctx, TLS1_VERSION) == 1);
        assert(SSL_CTX_set_max_proto_version(sctx, TLS1_1_VERSION) == 1);
    } else {
        assert(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION) == 1);
    }
    assert(SSL_CTX_use_certificate(sctx, s->cert) == 1);
    assert(SSL_CTX_use_PrivateKey(sctx, s->key) == 1);

    int c = accept(s->listen_fd, NULL, NULL);
    if (c >= 0) {
        SSL *ssl = SSL_new(sctx);
        SSL_set_fd(ssl, c);
        if (SSL_accept(ssl) == 1) {
            char req[1024];
            int n = SSL_read(ssl, req, sizeof(req) - 1);
            if (n > 0) {
                if (s->mode == 0) {
                    const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntruncated";
                    SSL_write(ssl, resp, (int)strlen(resp));
                    /* Deliberately omit SSL_shutdown() to simulate MITM TCP FIN truncation! */
                } else {
                    const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclean-eof";
                    SSL_write(ssl, resp, (int)strlen(resp));
                    SSL_shutdown(ssl);
                }
            }
        }
        SSL_free(ssl);
        close(c);
    }
    SSL_CTX_free(sctx);
    return NULL;
}

static void test_f1_tls_truncation_and_min_version(void)
{
    EVP_PKEY *ca_key = gen_rsa_key();
    X509 *ca_cert = make_cert(ca_key, ca_key, NULL, "F1 Test Root CA", NULL, true, -3600, 86400);
    npa_buf ca_pem = cert_to_pem(ca_cert);
    npa_span ca_span = {ca_pem.data, ca_pem.len};
    EVP_PKEY *srv_key = gen_rsa_key();
    X509 *srv_cert = make_cert(srv_key, ca_key, ca_cert, "127.0.0.1", "IP:127.0.0.1", false, -3600, 86400);

    for (int mode = 0; mode < 3; ++mode) {
        uint16_t port = 0;
        int lfd = listen_loopback(&port);
        f1_tls_srv srv = {.listen_fd = lfd, .cert = srv_cert, .key = srv_key, .mode = mode};
        pthread_t th;
        assert(pthread_create(&th, NULL, f1_tls_worker, &srv) == 0);

        bool allow = true;
        nopen_api_ctx_t *ctx = make_ctx(&allow);
        npa_net_allow_rule rule = {NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_HTTPS};
        npa_net_config cfg = {.rules = &rule, .rule_count = 1, .ca_pem = ca_span};
        assert(npa_net_configure(ctx, &cfg) == NPA_OK);
        npa_handle grant = 0;
        assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

        char url[128];
        snprintf(url, sizeof(url), "https://127.0.0.1:%u/f1", (unsigned)port);
        npa_handle req = 0, resp = 0;
        assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
        npa_status rc = npa_http_request_send(ctx, req, &resp);
        if (mode == 0) {
            /* F1: Unclean TLS truncation without close_notify MUST fail with NPA_IO! */
            assert(rc == NPA_IO);
        } else if (mode == 1) {
            /* Clean close_notify EOF-delimited HTTP response MUST succeed. */
            assert(rc == NPA_OK);
            npa_span body = {0};
            assert(npa_http_response_body(ctx, resp, &body) == NPA_OK);
            assert(body.len == 9 && memcmp(body.data, "clean-eof", 9) == 0);
            assert(npa_net_close(ctx, resp) == NPA_OK);
        } else {
            /* TLS 1.1 server MUST be rejected. */
            assert(rc != NPA_OK);
        }
        assert(npa_net_close(ctx, req) == NPA_OK);
        npa_destroy(ctx);
        pthread_join(th, NULL);
        close(lfd);
    }

    npa_buf_free(&ca_pem);
    X509_free(srv_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);
    puts("F1_TLS_TRUNCATION PASS (unclean EOF rejected as NPA_IO, clean close_notify OK, TLS 1.1 rejected)");
}

typedef struct {
    int listen_fd;
    X509 *cert;
    EVP_PKEY *key;
    uint16_t target_port;
} f2_tls_redir_srv;

static void *f2_https_downgrade_worker(void *arg)
{
    f2_tls_redir_srv *s = arg;
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    assert(sctx != NULL);
    assert(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION) == 1);
    assert(SSL_CTX_use_certificate(sctx, s->cert) == 1);
    assert(SSL_CTX_use_PrivateKey(sctx, s->key) == 1);

    int c = accept(s->listen_fd, NULL, NULL);
    if (c >= 0) {
        SSL *ssl = SSL_new(sctx);
        SSL_set_fd(ssl, c);
        if (SSL_accept(ssl) == 1) {
            char req[1024];
            if (SSL_read(ssl, req, sizeof(req) - 1) > 0) {
                char resp[256];
                int n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/plain\r\nContent-Length: 0\r\n\r\n",
                                 (unsigned)s->target_port);
                SSL_write(ssl, resp, n);
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(c);
    }
    SSL_CTX_free(sctx);
    return NULL;
}

typedef struct {
    int listen_fd;
    uint16_t dest_port;
    bool is_dest;
    bool leaked_auth;
    bool leaked_proxy_auth;
    bool leaked_cookie;
    bool saw_keep;
} f2_http_redir_srv;

static void *f2_http_redir_worker(void *arg)
{
    f2_http_redir_srv *s = arg;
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
    char resp[256];
    int n;
    if (!s->is_dest) {
        n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/dest\r\nContent-Length: 0\r\n\r\n",
                     (unsigned)s->dest_port);
    } else {
        s->leaked_auth = strstr(req, "Authorization:") != NULL || strstr(req, "authorization:") != NULL;
        s->leaked_proxy_auth = strstr(req, "Proxy-Authorization:") != NULL || strstr(req, "proxy-authorization:") != NULL;
        s->leaked_cookie = strstr(req, "Cookie:") != NULL || strstr(req, "cookie:") != NULL;
        s->saw_keep = strstr(req, "X-Keep: yes") != NULL;
        n = snprintf(resp, sizeof(resp), "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nstripped");
    }
    ssize_t w = send(c, resp, (size_t)n, MSG_NOSIGNAL);
    (void)w;
    close(c);
    return NULL;
}

static void test_f2_https_downgrade_and_proxy_auth_strip(void)
{
    /* 1. HTTPS -> HTTP redirect downgrade MUST be denied even if HTTP port is allowed */
    EVP_PKEY *ca_key = gen_rsa_key();
    X509 *ca_cert = make_cert(ca_key, ca_key, NULL, "F2 Test Root CA", NULL, true, -3600, 86400);
    npa_buf ca_pem = cert_to_pem(ca_cert);
    npa_span ca_span = {ca_pem.data, ca_pem.len};
    EVP_PKEY *srv_key = gen_rsa_key();
    X509 *srv_cert = make_cert(srv_key, ca_key, ca_cert, "127.0.0.1", "IP:127.0.0.1", false, -3600, 86400);

    uint16_t tls_port = 0, dummy_plain_port = 0;
    int tls_lfd = listen_loopback(&tls_port);
    int plain_lfd = listen_loopback(&dummy_plain_port);
    f2_tls_redir_srv tsrv = {.listen_fd = tls_lfd, .cert = srv_cert, .key = srv_key, .target_port = dummy_plain_port};
    pthread_t th1;
    assert(pthread_create(&th1, NULL, f2_https_downgrade_worker, &tsrv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    npa_net_allow_rule rules[2] = {
        {NPA_LITERAL("127.0.0.1"), tls_port, tls_port, NPA_NET_PROTO_HTTPS},
        {NPA_LITERAL("127.0.0.1"), dummy_plain_port, dummy_plain_port, NPA_NET_PROTO_HTTP},
    };
    npa_net_config cfg = {.rules = rules, .rule_count = 2, .ca_pem = ca_span};
    assert(npa_net_configure(ctx, &cfg) == NPA_OK);
    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    char url[128];
    snprintf(url, sizeof(url), "https://127.0.0.1:%u/start", (unsigned)tls_port);
    npa_handle req = 0, resp = 0;
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_DENIED);
    assert(npa_net_close(ctx, req) == NPA_OK);
    npa_destroy(ctx);
    pthread_join(th1, NULL);
    close(tls_lfd);
    close(plain_lfd);

    npa_buf_free(&ca_pem);
    X509_free(srv_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);

    /* 2. Cross-origin redirect strips Authorization, Proxy-Authorization, and Cookie */
    uint16_t p1 = 0, p2 = 0;
    int fd1 = listen_loopback(&p1);
    int fd2 = listen_loopback(&p2);
    f2_http_redir_srv s1 = {.listen_fd = fd1, .dest_port = p2, .is_dest = false};
    f2_http_redir_srv s2 = {.listen_fd = fd2, .is_dest = true};
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, f2_http_redir_worker, &s1) == 0);
    assert(pthread_create(&t2, NULL, f2_http_redir_worker, &s2) == 0);

    ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), p1, p1, NPA_NET_PROTO_HTTP}) == NPA_OK);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), p2, p2, NPA_NET_PROTO_HTTP}) == NPA_OK);
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    snprintf(url, sizeof(url), "http://127.0.0.1:%u/orig", (unsigned)p1);
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("Authorization"), NPA_LITERAL("Bot super-secret")) == NPA_OK);
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("Proxy-Authorization"), NPA_LITERAL("Basic c2VjcmV0")) == NPA_OK);
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("Cookie"), NPA_LITERAL("sid=xyz")) == NPA_OK);
    assert(npa_http_request_header(ctx, req, NPA_LITERAL("X-Keep"), NPA_LITERAL("yes")) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
    unsigned code = 0;
    assert(npa_http_response_status(ctx, resp, &code) == NPA_OK && code == 200);
    assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);
    npa_destroy(ctx);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    close(fd1);
    close(fd2);

    assert(!s2.leaked_auth && !s2.leaked_proxy_auth && !s2.leaked_cookie && s2.saw_keep);
    puts("F2_REDIRECT_HARDENING PASS (HTTPS->HTTP downgrade DENIED; Auth/Proxy-Auth/Cookie stripped cross-origin)");
}

static void assert_ipv4_private(const char *ip, bool expected)
{
    struct in_addr a;
    assert(inet_pton(AF_INET, ip, &a) == 1);
    assert(npa_plat_ip_is_private(false, (const unsigned char *)&a) == expected);
}

static void assert_ipv6_private(const char *ip, bool expected)
{
    struct in6_addr a;
    assert(inet_pton(AF_INET6, ip, &a) == 1);
    assert(npa_plat_ip_is_private(true, (const unsigned char *)&a) == expected);
}

static void test_f3_host_validation_and_dns_ssrf(void)
{
    /* URL parser hardening */
    npa35_url u = {0};
    assert(npa35_parse_url(NPA_LITERAL("http://allowed.com@127.0.0.1:80/"), false, &u) == NPA_INVALID);
    assert(npa35_parse_url(NPA_LITERAL("http://127.0.0.1\\@allowed.com/"), false, &u) == NPA_INVALID);
    assert(npa35_parse_url(NPA_LITERAL("http://..example.com/"), false, &u) == NPA_INVALID);
    assert(npa35_parse_url(NPA_LITERAL("http://example.com../"), false, &u) == NPA_INVALID);
    assert(npa35_parse_url(NPA_LITERAL("http://[not-ipv6]:80/"), false, &u) == NPA_INVALID);
    const char nul_url[] = "http://example.com\0evil/";
    assert(npa35_parse_url((npa_span){nul_url, sizeof(nul_url) - 1u}, false, &u) == NPA_INVALID);

    /* Trailing FQDN dot normalized cleanly */
    assert(npa35_parse_url(NPA_LITERAL("http://LOCALHOST.:8080/ok"), false, &u) == NPA_OK);
    assert(strcmp(u.host, "localhost") == 0 && u.port == 8080);
    npa35_url_free(&u);

    /* Allowlist & wildcard hardening */
    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("*"), 443, 443, NPA_NET_PROTO_HTTPS}) == NPA_INVALID);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("*.com"), 443, 443, NPA_NET_PROTO_HTTPS}) == NPA_INVALID);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("*..example.com"), 443, 443, NPA_NET_PROTO_HTTPS}) == NPA_INVALID);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("*.127.0.0.1"), 443, 443, NPA_NET_PROTO_HTTPS}) == NPA_INVALID);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("*.example.com"), 443, 443, NPA_NET_PROTO_HTTPS}) == NPA_OK);

    assert(npa_net_check_access(ctx, grant, NPA_NET_PROTO_HTTPS, (npa_net_peer){NPA_LITERAL("..example.com"), 443}) == NPA_DENIED);
    assert(npa_net_check_access(ctx, grant, NPA_NET_PROTO_HTTPS, (npa_net_peer){NPA_LITERAL("a..example.com"), 443}) == NPA_DENIED);
    const char nul_host[] = "127.0.0.1\0.example.com";
    assert(npa_net_check_access(ctx, grant, NPA_NET_PROTO_HTTPS,
                                (npa_net_peer){{nul_host, sizeof(nul_host) - 1u}, 443}) == NPA_DENIED);
    assert(npa_net_check_access(ctx, grant, NPA_NET_PROTO_HTTPS, (npa_net_peer){NPA_LITERAL("sub.example.com."), 443}) == NPA_OK);

    /* Private IP allow flag must be FALSE for domain/wildcard rules, TRUE for explicit IP/localhost */
    npa35_state *st = npa35_get_state(ctx);
    assert(st != NULL);
    bool allow_priv = true;
    assert(npa35_host_allowed(st, NPA_NET_PROTO_HTTPS, (npa_net_peer){NPA_LITERAL("sub.example.com"), 443}, &allow_priv));
    assert(!allow_priv);

    /* IPv4 & IPv6 SSRF range classification */
    assert_ipv4_private("127.0.0.1", true);
    assert_ipv4_private("0.0.0.1", true);
    assert_ipv4_private("10.1.2.3", true);
    assert_ipv4_private("100.64.0.1", true);
    assert_ipv4_private("169.254.169.254", true);
    assert_ipv4_private("172.16.0.1", true);
    assert_ipv4_private("192.168.1.1", true);
    assert_ipv4_private("224.0.0.1", true);
    assert_ipv4_private("93.184.216.34", false);
    assert_ipv4_private("172.32.0.1", false);

    assert_ipv6_private("::", true);
    assert_ipv6_private("::1", true);
    assert_ipv6_private("fc00::1", true);
    assert_ipv6_private("fd12::1", true);
    assert_ipv6_private("fe80::1", true);
    assert_ipv6_private("::ffff:127.0.0.1", true);
    assert_ipv6_private("::ffff:169.254.169.254", true);
    assert_ipv6_private("::ffff:10.0.0.1", true);
    assert_ipv6_private("2606:2800:220:1:248:1893:25c8:1946", false);

    /* Live post-DNS rebinding guard: resolving "localhost" -> 127.0.0.1 with reject_private_resolved=true MUST return NPA_DENIED */
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    npa_sock_t sock = NPA_INVALID_SOCK;
    assert(npa_plat_connect(ctx, st->platform_data, "localhost", port, false, true, 1000, &sock) == NPA_DENIED);
    assert(sock == NPA_INVALID_SOCK);
    close(lfd);

    npa_destroy(ctx);
    puts("F3_HOST_AND_DNS_SSRF PASS (URL/wildcard NUL/dotdot/backslash rejected; private/mapped IPv4+IPv6 & DNS rebinding DENIED)");
}

typedef struct {
    int listen_fd;
    int count;
} f4_http_srv;

static void *f4_http_worker(void *arg)
{
    f4_http_srv *s = arg;
    for (int i = 0; i < s->count; ++i) {
        int c = accept(s->listen_fd, NULL, NULL);
        if (c < 0)
            break;
        char req[2048];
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
        const char *resp = NULL;
        if (strncmp(req, "GET /dup-cl ", 12) == 0) {
            resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 10\r\n\r\n1234567890";
        } else if (strncmp(req, "GET /cl-te ", 11) == 0) {
            resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        } else if (strncmp(req, "GET /te-nonfinal ", 17) == 0) {
            resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        } else if (strncmp(req, "GET /te-dup ", 12) == 0) {
            resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        } else if (strncmp(req, "GET /te-multi-ok ", 17) == 0) {
            resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        } else {
            resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        }
        ssize_t w = send(c, resp, strlen(resp), MSG_NOSIGNAL);
        (void)w;
        close(c);
    }
    return NULL;
}

static void test_f4_http_smuggling_and_api1_headers(void)
{
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    f4_http_srv srv = {.listen_fd = lfd, .count = 5};
    pthread_t th;
    assert(pthread_create(&th, NULL, f4_http_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_HTTP}) == NPA_OK);
    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    const char *bad_paths[4] = {"/dup-cl", "/cl-te", "/te-nonfinal", "/te-dup"};
    char url[128];
    for (size_t i = 0; i < 4; ++i) {
        snprintf(url, sizeof(url), "http://127.0.0.1:%u%s", (unsigned)port, bad_paths[i]);
        npa_handle req = 0, resp = 0;
        assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
        assert(npa_http_request_send(ctx, req, &resp) == NPA_IO);
        assert(npa_net_close(ctx, req) == NPA_OK);
    }

    /* Multi-line valid Transfer-Encoding: identity + chunked MUST decode properly */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/te-multi-ok", (unsigned)port);
    npa_handle req = 0, resp = 0;
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_send(ctx, req, &resp) == NPA_OK);
    npa_span body = {0};
    assert(npa_http_response_body(ctx, resp, &body) == NPA_OK);
    assert(body.len == 5 && memcmp(body.data, "hello", 5) == 0);
    assert(npa_net_close(ctx, req) == NPA_OK && npa_net_close(ctx, resp) == NPA_OK);

    /* API 1 vtable HTTP smuggling header injection rejections */
    const npa_net_api1 *v1 = npa_net_api1_vtable();
    npa_span bad_hdrs[4] = {
        NPA_LITERAL("Host: evil.com"),
        NPA_LITERAL("Content-Length: 99"),
        NPA_LITERAL("Transfer-Encoding: chunked"),
        NPA_LITERAL("X-Test: ok\rSmuggled: 1"),
    };
    for (size_t i = 0; i < 4; ++i) {
        npa_http_request v1req = {
            .method = NPA_LITERAL("POST"),
            .target = NPA_LITERAL("/x"),
            .peer = {NPA_LITERAL("127.0.0.1"), port},
            .headers = bad_hdrs[i],
        };
        npa_handle h = 0;
        assert(v1->http(ctx, grant, &v1req, &h) == NPA_INVALID);
    }

    pthread_join(th, NULL);
    close(lfd);
    npa_destroy(ctx);
    puts("F4_HTTP_FRAMING PASS (dup CL, CL+TE, non-final TE, dup chunked rejected; multi-TE decoded; API1 smuggling blocked)");
}

typedef struct {
    int listen_fd;
    X509 *cert;
    EVP_PKEY *key;
    size_t expected_len;
    bool integrity_ok;
} f5_tls_bp_srv;

static void *f5_tls_backpressure_worker(void *arg)
{
    f5_tls_bp_srv *s = arg;
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    assert(sctx != NULL);
    assert(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION) == 1);
    assert(SSL_CTX_use_certificate(sctx, s->cert) == 1);
    assert(SSL_CTX_use_PrivateKey(sctx, s->key) == 1);

    int c = accept(s->listen_fd, NULL, NULL);
    if (c >= 0) {
        int small = 16384;
        (void)setsockopt(c, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
        SSL *ssl = SSL_new(sctx);
        SSL_set_fd(ssl, c);
        if (SSL_accept(ssl) == 1) {
            /* Stall reading so the client's non-blocking TLS writes hit real kernel EAGAIN */
            sleep_ms(80);
            unsigned char buf[8192];
            size_t total = 0;
            bool ok = true;
            while (total < s->expected_len) {
                int r = SSL_read(ssl, buf, (int)sizeof(buf));
                if (r <= 0) {
                    ok = false;
                    break;
                }
                for (int i = 0; i < r; ++i) {
                    unsigned char exp = (unsigned char)(((total + (size_t)i) * 31u + 7u) & 0xFFu);
                    if (buf[i] != exp) {
                        ok = false;
                        break;
                    }
                }
                total += (size_t)r;
                if (!ok)
                    break;
            }
            s->integrity_ok = ok && (total == s->expected_len);
            if (s->integrity_ok) {
                const char *ack = "OK";
                SSL_write(ssl, ack, 2);
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(c);
    }
    SSL_CTX_free(sctx);
    return NULL;
}

static void test_f5_tls_eagain_backpressure(void)
{
    EVP_PKEY *ca_key = gen_rsa_key();
    X509 *ca_cert = make_cert(ca_key, ca_key, NULL, "F5 Test Root CA", NULL, true, -3600, 86400);
    npa_buf ca_pem = cert_to_pem(ca_cert);
    npa_span ca_span = {ca_pem.data, ca_pem.len};
    EVP_PKEY *srv_key = gen_rsa_key();
    X509 *srv_cert = make_cert(srv_key, ca_key, ca_cert, "127.0.0.1", "IP:127.0.0.1", false, -3600, 86400);

    const size_t payload_len = 256u * 1024u;
    unsigned char *payload = malloc(payload_len);
    assert(payload != NULL);
    for (size_t i = 0; i < payload_len; ++i)
        payload[i] = (unsigned char)((i * 31u + 7u) & 0xFFu);

    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    f5_tls_bp_srv srv = {.listen_fd = lfd, .cert = srv_cert, .key = srv_key, .expected_len = payload_len};
    pthread_t th;
    assert(pthread_create(&th, NULL, f5_tls_backpressure_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    npa_net_allow_rule rule = {NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_TLS};
    npa_net_config cfg = {.rules = &rule, .rule_count = 1, .ca_pem = ca_span};
    assert(npa_net_configure(ctx, &cfg) == NPA_OK);
    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    npa_handle conn = 0;
    assert(npa_net_tcp_connect(ctx, grant, (npa_net_peer){NPA_LITERAL("127.0.0.1"), port}, true, 2000, &conn) == NPA_OK);

    /* Shrink client SO_SNDBUF so non-blocking TLS writes deterministically trigger EAGAIN in flush_wbio */
    npa_slot *cslot = npa_slot_for(ctx, conn);
    assert(cslot != NULL && cslot->data != NULL);
    int small_snd = 8192;
    (void)setsockopt(((npa35_conn *)cslot->data)->sock, SOL_SOCKET, SO_SNDBUF, &small_snd, sizeof(small_snd));

    /* Blast with timeout_ms=0 to exercise non-blocking EAGAIN backpressure in flush_wbio */
    size_t off = 0;
    unsigned eagain_hits = 0;
    while (off < payload_len) {
        size_t sent = 0;
        npa_status rc = npa_net_send(ctx, conn, (npa_span){(const char *)payload + off, payload_len - off}, 0, &sent);
        if (rc == NPA_EMPTY) {
            ++eagain_hits;
            sleep_ms(5);
            continue;
        }
        assert(rc == NPA_OK && sent > 0);
        off += sent;
    }
    assert(eagain_hits > 0);
    /* Flush any final staged ciphertext bytes */
    size_t flush_sent = 0;
    assert(npa_net_send(ctx, conn, (npa_span){NULL, 0}, 3000, &flush_sent) == NPA_OK);

    char ack[4] = {0};
    size_t got = 0;
    assert(npa_net_recv(ctx, conn, ack, sizeof(ack), 3000, &got) == NPA_OK && got == 2 && memcmp(ack, "OK", 2) == 0);
    assert(npa_net_close(ctx, conn) == NPA_OK);

    npa_destroy(ctx);
    pthread_join(th, NULL);
    close(lfd);
    free(payload);

    assert(srv.integrity_ok);
    npa_buf_free(&ca_pem);
    X509_free(srv_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);
    printf("F5_TLS_BACKPRESSURE PASS (256KiB intact over TLS, eagain_hits=%u, zero record corruption)\n", eagain_hits);
}

static void test_f6_sensitive_wipe(void)
{
    char secret[64];
    memset(secret, 'S', sizeof(secret));
    npa35_wipe(secret, sizeof(secret));
    for (size_t i = 0; i < sizeof(secret); ++i)
        assert(secret[i] == 0);

    npa_buf b = {0};
    assert(npa_alloc_buf(32, &b) == NPA_OK);
    memset(b.data, 'K', b.len);
    npa35_buf_wipe_free(&b);
    assert(b.data == NULL && b.len == 0);
    puts("F6_SENSITIVE_WIPE PASS (npa35_wipe and npa35_buf_wipe_free zero buffers)");
}

typedef struct {
    int listen_fd;
    int scenario;
    /* 0: status 1019, 1: 1-byte close, 2: 0-byte frag bomb, 3: ping flood,
     * 4: MSB=1 64-bit len, 5: Ping >125B, 6: FIN=0 Ping, 7: RSV1=1, 8: masked server frame, 9: unknown opcode 0x3 */
} f7_ws_srv;

static void *f7_ws_worker(void *arg)
{
    f7_ws_srv *s = arg;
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
    const char *status_line = (s->scenario == 0) ? "HTTP/1.1 1019 Bogus" : "HTTP/1.1 101 Switching Protocols";
    int rn = snprintf(resp, sizeof(resp),
                      "%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
                      status_line, acc.data);
    npa_buf_free(&acc);
    ssize_t w = send(c, resp, (size_t)rn, MSG_NOSIGNAL);
    (void)w;

    if (s->scenario == 1) {
        const unsigned char bad_close[3] = {0x88, 0x01, 0x41};
        w = send(c, bad_close, sizeof(bad_close), MSG_NOSIGNAL);
    } else if (s->scenario == 2) {
        const unsigned char start[2] = {0x01, 0x00};
        const unsigned char cont[2] = {0x00, 0x00};
        w = send(c, start, 2, MSG_NOSIGNAL);
        for (int i = 0; i < 1100; ++i) {
            if (send(c, cont, 2, MSG_NOSIGNAL) <= 0)
                break;
        }
    } else if (s->scenario == 3) {
        const unsigned char ping[2] = {0x89, 0x00};
        for (int i = 0; i < 40; ++i) {
            if (send(c, ping, 2, MSG_NOSIGNAL) <= 0)
                break;
        }
        /* Keep socket open and drain client Pong replies until client closes on NPA_LIMIT */
        char drain[256];
        while (recv(c, drain, sizeof(drain), 0) > 0) {
        }
    } else if (s->scenario == 4) {
        const unsigned char msb_len[10] = {0x82, 0x7F, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
        w = send(c, msb_len, sizeof(msb_len), MSG_NOSIGNAL);
    } else if (s->scenario == 5) {
        const unsigned char big_ping[4] = {0x89, 0x7E, 0x00, 0x7E};
        w = send(c, big_ping, sizeof(big_ping), MSG_NOSIGNAL);
    } else if (s->scenario == 6) {
        const unsigned char frag_ping[2] = {0x09, 0x00};
        w = send(c, frag_ping, sizeof(frag_ping), MSG_NOSIGNAL);
    } else if (s->scenario == 7) {
        const unsigned char rsv1[2] = {0xC1, 0x00};
        w = send(c, rsv1, sizeof(rsv1), MSG_NOSIGNAL);
    } else if (s->scenario == 8) {
        const unsigned char masked[6] = {0x81, 0x80, 0x01, 0x02, 0x03, 0x04};
        w = send(c, masked, sizeof(masked), MSG_NOSIGNAL);
    } else if (s->scenario == 9) {
        const unsigned char bad_op[2] = {0x83, 0x00};
        w = send(c, bad_op, sizeof(bad_op), MSG_NOSIGNAL);
    }
    (void)w;
    close(c);
    return NULL;
}

static void test_f7_websocket_hardening(void)
{
    for (int sc = 0; sc <= 9; ++sc) {
        uint16_t port = 0;
        int lfd = listen_loopback(&port);
        f7_ws_srv srv = {.listen_fd = lfd, .scenario = sc};
        pthread_t th;
        assert(pthread_create(&th, NULL, f7_ws_worker, &srv) == 0);

        bool allow = true;
        nopen_api_ctx_t *ctx = make_ctx(&allow);
        assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_WS}) == NPA_OK);
        npa_handle grant = 0;
        assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

        char url[128];
        snprintf(url, sizeof(url), "ws://127.0.0.1:%u/f7", (unsigned)port);
        npa_handle ws = 0;
        npa_status rc = npa_ws_connect(ctx, grant, (npa_span){url, strlen(url)}, (npa_span){0}, 2000, &ws);
        if (sc == 0) {
            assert(rc == NPA_IO);
        } else {
            assert(rc == NPA_OK);
            npa_ws_event ev = NPA_WS_EVENT_TIMEOUT;
            npa_buf msg = {0};
            npa_status rrc = npa_ws_recv(ctx, ws, 2000, &ev, &msg);
            if (sc == 2 || sc == 3)
                assert(rrc == NPA_LIMIT);
            else
                assert(rrc == NPA_IO);
            npa_buf_free(&msg);
            assert(npa_net_close(ctx, ws) == NPA_OK);
        }
        npa_destroy(ctx);
        pthread_join(th, NULL);
        close(lfd);
    }
    puts("F7_WS_HARDENING PASS (1019 status, 1B close, 0B frag bomb, ping flood, MSB64, >125B/FIN=0 ctrl, RSV1, server mask, bad opcode rejected)");
}

typedef struct {
    int listen_fd;
    uint16_t port;
    atomic_bool stop;
} f8_slow_redir_srv;

static void *f8_slow_redir_worker(void *arg)
{
    f8_slow_redir_srv *s = arg;
    for (int hop = 0; hop < 4; ++hop) {
        int c = accept(s->listen_fd, NULL, NULL);
        if (c < 0)
            break;
        char req[1024];
        ssize_t n = recv(c, req, sizeof(req) - 1, 0);
        (void)n;
        sleep_ms(65);
        char resp[256];
        int rn;
        if (hop < 3) {
            rn = snprintf(resp, sizeof(resp),
                          "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/hop%d\r\nContent-Length: 0\r\n\r\n",
                          (unsigned)s->port, hop + 1);
        } else {
            rn = snprintf(resp, sizeof(resp), "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate");
        }
        ssize_t w = send(c, resp, (size_t)rn, MSG_NOSIGNAL);
        (void)w;
        close(c);
        if (atomic_load_explicit(&s->stop, memory_order_acquire))
            break;
    }
    return NULL;
}

static void test_f8_total_deadline_and_dns_cap(void)
{
    /* 1. Shared deadline across redirect chain */
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    f8_slow_redir_srv srv = {.listen_fd = lfd, .port = port};
    atomic_init(&srv.stop, false);
    pthread_t th;
    assert(pthread_create(&th, NULL, f8_slow_redir_worker, &srv) == 0);

    bool allow = true;
    nopen_api_ctx_t *ctx = make_ctx(&allow);
    assert(npa_net_allow(ctx, (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), port, port, NPA_NET_PROTO_HTTP}) == NPA_OK);
    npa_handle grant = 0;
    assert(npa_open(ctx, NPA_NETWORK, &grant) == NPA_OK);

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/hop0", (unsigned)port);
    npa_handle req = 0, resp = 0;
    assert(npa_http_request_new(ctx, grant, NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &req) == NPA_OK);
    assert(npa_http_request_timeout(ctx, req, 140) == NPA_OK);
    uint64_t t0 = npa_plat_now_ms();
    npa_status rc = npa_http_request_send(ctx, req, &resp);
    uint64_t dt = npa_plat_now_ms() - t0;
    assert(rc == NPA_EMPTY && dt < 350);
    assert(npa_net_close(ctx, req) == NPA_OK);

    atomic_store_explicit(&srv.stop, true, memory_order_release);
    shutdown(lfd, SHUT_RDWR);
    pthread_join(th, NULL);
    close(lfd);

    /* 2. Concurrent DNS worker thread cap enforcement */
    npa35_state *st = npa35_get_state(ctx);
    assert(st != NULL && st->platform_data != NULL);
    npa_dns_tracker *tracker = (npa_dns_tracker *)st->platform_data;
    atomic_store_explicit(&tracker->active, NPA_NET_MAX_DNS_THREADS, memory_order_release);
    npa_sock_t sock = NPA_INVALID_SOCK;
    assert(npa_plat_connect(ctx, st->platform_data, "localhost", 80, false, false, 500, &sock) == NPA_LIMIT);
    atomic_store_explicit(&tracker->active, 0u, memory_order_release);

    npa_destroy(ctx);
    printf("F8_DEADLINE_AND_DNS_CAP PASS (redirect chain timed out in %llums with 140ms budget; DNS cap returned NPA_LIMIT)\n",
           (unsigned long long)dt);
}

static void test_f9_ca_store_ignores_env(void)
{
    EVP_PKEY *ca_key = gen_rsa_key();
    X509 *ca_cert = make_cert(ca_key, ca_key, NULL, "F9 Env Spoof Root CA", NULL, true, -3600, 86400);
    npa_buf ca_pem = cert_to_pem(ca_cert);
    EVP_PKEY *srv_key = gen_rsa_key();
    X509 *srv_cert = make_cert(srv_key, ca_key, ca_cert, "127.0.0.1", "IP:127.0.0.1", false, -3600, 86400);

    char tmp_ca[128];
    snprintf(tmp_ca, sizeof(tmp_ca), "/tmp/nopen_f9_ca_%ld.pem", (long)getpid());
    FILE *fp = fopen(tmp_ca, "wb");
    assert(fp != NULL);
    assert(fwrite(ca_pem.data, 1, ca_pem.len, fp) == ca_pem.len);
    fclose(fp);

    /* Inject attacker CA via SSL_CERT_FILE/SSL_CERT_DIR env vars; system store MUST ignore them! */
    assert(setenv("SSL_CERT_FILE", tmp_ca, 1) == 0);
    assert(setenv("SSL_CERT_DIR", "/tmp", 1) == 0);
    npa_status rc = run_https_probe((npa_span){0}, srv_cert, srv_key, "127.0.0.1");
    unsetenv("SSL_CERT_FILE");
    unsetenv("SSL_CERT_DIR");
    unlink(tmp_ca);

    assert(rc == NPA_DENIED);

    npa_buf_free(&ca_pem);
    X509_free(srv_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);
    puts("F9_CA_STORE_ENV_IMMUNITY PASS (SSL_CERT_FILE/SSL_CERT_DIR env injection ignored, untrusted CA DENIED)");
}

int main(void)
{
    int fds_before = count_open_fds();
    test_policy_and_isolation();
    test_tcp_udp_timeout_cancel_quota();
    test_http_client();
    test_tls_verification();
    test_websocket();
    test_f1_tls_truncation_and_min_version();
    test_f2_https_downgrade_and_proxy_auth_strip();
    test_f3_host_validation_and_dns_ssrf();
    test_f4_http_smuggling_and_api1_headers();
    test_f5_tls_eagain_backpressure();
    test_f6_sensitive_wipe();
    test_f7_websocket_hardening();
    test_f8_total_deadline_and_dns_cap();
    test_f9_ca_store_ignores_env();
    int fds_after = count_open_fds();
    assert(fds_before == fds_after);
    printf("API35_NET_C11_SUMMARY suites=14 fds_before=%d fds_after=%d failed=0\n",
           fds_before, fds_after);
    return 0;
}
