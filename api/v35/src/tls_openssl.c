#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <sys/stat.h>
#endif

#include "tls.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <limits.h>
#include <stdlib.h>
#include <string.h>

struct npa_tls_ctx {
    SSL_CTX *ctx;
};

struct npa_tls_conn {
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    npa_sock_t sock;
    bool peer_eof;
    /* Persistent encrypted output staging buffer (F5): preserves unsent ciphertext across EAGAIN. */
    unsigned char out_buf[16384];
    size_t out_pos;
    size_t out_len;
};

const char *npa_tls_backend_name(void)
{
    return "OpenSSL 3.x (TLS 1.2/1.3, memory-BIO non-blocking)";
}

static npa_status load_pem_certs(SSL_CTX *ctx, npa_span pem)
{
    if (!pem.data || pem.len == 0 || pem.len > INT_MAX)
        return NPA_INVALID;
    BIO *bio = BIO_new_mem_buf(pem.data, (int)pem.len);
    if (!bio)
        return NPA_NOMEM;
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (!store) {
        BIO_free(bio);
        return NPA_IO;
    }
    size_t loaded = 0;
    for (;;) {
        X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (!cert)
            break;
        if (X509_STORE_add_cert(store, cert) == 1) {
            ++loaded;
        } else {
            unsigned long err = ERR_peek_last_error();
            if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE)
                ++loaded;
        }
        X509_free(cert);
    }
    ERR_clear_error();
    BIO_free(bio);
    return loaded > 0 ? NPA_OK : NPA_INVALID;
}

static npa_status load_system_cas(SSL_CTX *ctx)
{
#if defined(__ANDROID__)
    static const char *const android_dirs[] = {
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts"
    };
    bool any = false;
    for (size_t i = 0; i < sizeof(android_dirs) / sizeof(*android_dirs); ++i) {
        struct stat st;
        if (stat(android_dirs[i], &st) == 0 && S_ISDIR(st.st_mode)) {
            if (SSL_CTX_load_verify_dir(ctx, android_dirs[i]) == 1)
                any = true;
            else
                ERR_clear_error();
        }
    }
    return any ? NPA_OK : NPA_IO;
#elif defined(_WIN32)
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        ERR_clear_error();
        return NPA_IO;
    }
    return NPA_OK;
#else
    /* F9: Load explicit absolute system CA stores rather than trusting SSL_CERT_FILE/SSL_CERT_DIR env vars. */
    static const char *const ca_files[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem"
    };
    bool any = false;
    for (size_t i = 0; i < sizeof(ca_files) / sizeof(*ca_files); ++i) {
        struct stat st;
        if (stat(ca_files[i], &st) == 0 && S_ISREG(st.st_mode)) {
            if (SSL_CTX_load_verify_file(ctx, ca_files[i]) == 1) {
                any = true;
                break;
            }
            ERR_clear_error();
        }
    }
    if (!any) {
        struct stat st;
        if (stat("/etc/ssl/certs", &st) == 0 && S_ISDIR(st.st_mode)) {
            if (SSL_CTX_load_verify_dir(ctx, "/etc/ssl/certs") == 1)
                any = true;
            else
                ERR_clear_error();
        }
    }
    return any ? NPA_OK : NPA_IO;
#endif
}

npa_status npa_tls_ctx_create(const char *ca_file, npa_span ca_pem, npa_tls_ctx **out)
{
    if (!out)
        return NPA_INVALID;
    *out = NULL;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return NPA_NOMEM;

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NPA_IO;
    }
    /* Strict mandatory certificate verification; never disabled. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(ctx, 16);

    npa_status rc = NPA_OK;
    if (ca_pem.len > 0) {
        rc = load_pem_certs(ctx, ca_pem);
    } else if (ca_file && *ca_file) {
        if (SSL_CTX_load_verify_file(ctx, ca_file) != 1) {
            ERR_clear_error();
            rc = NPA_IO;
        }
    } else {
        rc = load_system_cas(ctx);
    }
    if (rc != NPA_OK) {
        SSL_CTX_free(ctx);
        return rc;
    }

    npa_tls_ctx *wrap = calloc(1, sizeof(*wrap));
    if (!wrap) {
        SSL_CTX_free(ctx);
        return NPA_NOMEM;
    }
    wrap->ctx = ctx;
    *out = wrap;
    return NPA_OK;
}

void npa_tls_ctx_destroy(npa_tls_ctx *tls_ctx)
{
    if (!tls_ctx)
        return;
    if (tls_ctx->ctx)
        SSL_CTX_free(tls_ctx->ctx);
    free(tls_ctx);
}

static npa_status flush_wbio(nopen_api_ctx_t *ctx, npa_tls_conn *tls,
                             uint64_t deadline_ms, bool has_deadline)
{
    for (;;) {
        if (tls->out_pos == tls->out_len) {
            tls->out_pos = 0;
            tls->out_len = 0;
            size_t pending = BIO_ctrl_pending(tls->wbio);
            if (pending == 0)
                return NPA_OK;
            int take = pending > sizeof(tls->out_buf) ? (int)sizeof(tls->out_buf) : (int)pending;
            int n = BIO_read(tls->wbio, tls->out_buf, take);
            if (n <= 0)
                return NPA_OK;
            tls->out_len = (size_t)n;
        }
        while (tls->out_pos < tls->out_len) {
            if (npa_cancelled(ctx))
                return NPA_CANCELLED;
            size_t sent = 0;
            npa_status rc = npa_plat_send_nb(tls->sock,
                                             tls->out_buf + tls->out_pos,
                                             tls->out_len - tls->out_pos,
                                             &sent);
            if (rc == NPA_OK) {
                tls->out_pos += sent;
                continue;
            }
            if (rc != NPA_EMPTY)
                return rc;
            if (!has_deadline)
                return NPA_EMPTY;
            uint64_t now = npa_plat_now_ms();
            if (now >= deadline_ms)
                return NPA_EMPTY;
            uint32_t rev = 0;
            rc = npa_plat_poll(ctx, tls->sock, NPA_WAIT_WRITE, (uint32_t)(deadline_ms - now), &rev);
            if (rc != NPA_OK)
                return rc;
            if (rev & NPA_WAIT_ERR)
                return NPA_IO;
        }
    }
}

static npa_status pump_rbio(nopen_api_ctx_t *ctx, npa_tls_conn *tls,
                            uint64_t deadline_ms, bool has_deadline)
{
    char buf[16384];
    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t got = 0;
        npa_status rc = npa_plat_recv_nb(tls->sock, buf, sizeof(buf), &got);
        if (rc == NPA_OK) {
            if (got == 0) {
                tls->peer_eof = true;
                return NPA_OK;
            }
            size_t off = 0;
            while (off < got) {
                int w = BIO_write(tls->rbio, buf + off, (int)(got - off));
                if (w <= 0)
                    return NPA_IO;
                off += (size_t)w;
            }
            return NPA_OK;
        }
        if (rc != NPA_EMPTY)
            return rc;
        if (!has_deadline)
            return NPA_EMPTY;
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline_ms)
            return NPA_EMPTY;
        uint32_t rev = 0;
        rc = npa_plat_poll(ctx, tls->sock, NPA_WAIT_READ, (uint32_t)(deadline_ms - now), &rev);
        if (rc != NPA_OK)
            return rc;
        if (rev & NPA_WAIT_ERR)
            return NPA_IO;
    }
}

npa_status npa_tls_connect(nopen_api_ctx_t *ctx, npa_tls_ctx *tls_ctx,
                           npa_sock_t sock, const char *hostname,
                           uint32_t timeout_ms, npa_tls_conn **out)
{
    if (!ctx || !tls_ctx || !tls_ctx->ctx || sock == NPA_INVALID_SOCK ||
        !hostname || !*hostname || !out)
        return NPA_INVALID;
    *out = NULL;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;

    SSL *ssl = SSL_new(tls_ctx->ctx);
    if (!ssl)
        return NPA_NOMEM;
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        return NPA_NOMEM;
    }
    BIO_set_mem_eof_return(rbio, -1);
    BIO_set_mem_eof_return(wbio, -1);
    SSL_set_bio(ssl, rbio, wbio);

    /* Mandatory hostname or IP SAN verification + SNI for DNS names. */
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (!param) {
        SSL_free(ssl);
        return NPA_IO;
    }
    if (X509_VERIFY_PARAM_set1_ip_asc(param, hostname) != 1) {
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (X509_VERIFY_PARAM_set1_host(param, hostname, strlen(hostname)) != 1 ||
            SSL_set_tlsext_host_name(ssl, hostname) != 1) {
            SSL_free(ssl);
            return NPA_INVALID;
        }
    }
    SSL_set_verify(ssl, SSL_VERIFY_PEER, NULL);
    SSL_set_connect_state(ssl);

    npa_tls_conn *conn = calloc(1, sizeof(*conn));
    if (!conn) {
        SSL_free(ssl);
        return NPA_NOMEM;
    }
    conn->ssl = ssl;
    conn->rbio = rbio;
    conn->wbio = wbio;
    conn->sock = sock;

    uint64_t deadline = npa_plat_now_ms() + (timeout_ms ? timeout_ms : 15000u);
    npa_status rc = NPA_IO;
    for (;;) {
        if (npa_cancelled(ctx)) {
            rc = NPA_CANCELLED;
            break;
        }
        int r = SSL_do_handshake(ssl);
        npa_status frc = flush_wbio(ctx, conn, deadline, true);
        if (r == 1) {
            if (frc != NPA_OK) {
                rc = frc;
                break;
            }
            long vr = SSL_get_verify_result(ssl);
            X509 *peer = SSL_get1_peer_certificate(ssl);
            bool verified = (vr == X509_V_OK && peer != NULL);
            if (peer)
                X509_free(peer);
            rc = verified ? NPA_OK : NPA_DENIED;
            break;
        }
        int err = SSL_get_error(ssl, r);
        if (frc != NPA_OK) {
            rc = frc;
            break;
        }
        if (err == SSL_ERROR_WANT_READ) {
            rc = pump_rbio(ctx, conn, deadline, true);
            if (rc != NPA_OK)
                break;
            if (conn->peer_eof) {
                rc = NPA_IO;
                break;
            }
        } else if (err == SSL_ERROR_WANT_WRITE) {
            continue;
        } else {
            long vr = SSL_get_verify_result(ssl);
            ERR_clear_error();
            rc = (vr != X509_V_OK) ? NPA_DENIED : NPA_IO;
            break;
        }
    }

    if (rc != NPA_OK) {
        SSL_free(ssl);
        free(conn);
        return rc;
    }
    *out = conn;
    return NPA_OK;
}

npa_status npa_tls_write(nopen_api_ctx_t *ctx, npa_tls_conn *tls,
                         const void *data, size_t len, uint32_t timeout_ms, size_t *done)
{
    if (!ctx || !tls || !tls->ssl || !done || (!data && len))
        return NPA_INVALID;
    *done = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;

    bool has_deadline = timeout_ms > 0;
    uint64_t deadline = has_deadline ? npa_plat_now_ms() + timeout_ms : 0;

    /* F5: Always flush any staged ciphertext before encrypting new plaintext. */
    npa_status pre = flush_wbio(ctx, tls, deadline, has_deadline);
    if (pre != NPA_OK)
        return pre;
    if (len == 0)
        return NPA_OK;

    int chunk = len > 16384u ? 16384 : (int)len;
    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        int r = SSL_write(tls->ssl, data, chunk);
        npa_status frc = flush_wbio(ctx, tls, deadline, has_deadline);
        if (r > 0) {
            *done = (size_t)r;
            /* If non-blocking flush hit EAGAIN, ciphertext remains safely staged in out_buf/wbio. */
            if (frc == NPA_EMPTY && !has_deadline)
                return NPA_OK;
            return frc;
        }
        if (frc != NPA_OK)
            return frc;
        int err = SSL_get_error(tls->ssl, r);
        if (err == SSL_ERROR_WANT_WRITE)
            continue;
        if (err == SSL_ERROR_WANT_READ) {
            npa_status prc = pump_rbio(ctx, tls, deadline, has_deadline);
            if (prc != NPA_OK)
                return prc;
            if (tls->peer_eof)
                return NPA_IO;
            continue;
        }
        ERR_clear_error();
        return NPA_IO;
    }
}

npa_status npa_tls_read(nopen_api_ctx_t *ctx, npa_tls_conn *tls,
                        void *buf, size_t cap, uint32_t timeout_ms, size_t *done)
{
    if (!ctx || !tls || !tls->ssl || !done || (!buf && cap))
        return NPA_INVALID;
    *done = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    if (cap == 0)
        return NPA_OK;

    bool has_deadline = timeout_ms > 0;
    uint64_t deadline = has_deadline ? npa_plat_now_ms() + timeout_ms : 0;
    int want = cap > 16384u ? 16384 : (int)cap;

    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        (void)flush_wbio(ctx, tls, deadline, has_deadline);
        int r = SSL_read(tls->ssl, buf, want);
        (void)flush_wbio(ctx, tls, deadline, has_deadline);
        if (r > 0) {
            *done = (size_t)r;
            return NPA_OK;
        }
        int err = SSL_get_error(tls->ssl, r);
        if (err == SSL_ERROR_ZERO_RETURN) {
            /* Clean TLS close_notify received. */
            tls->peer_eof = true;
            *done = 0;
            return NPA_OK;
        }
        if (err == SSL_ERROR_WANT_READ) {
            /* F1: TCP EOF without TLS close_notify is an unclean truncation error (NPA_IO). */
            if (tls->peer_eof && BIO_ctrl_pending(tls->rbio) == 0)
                return NPA_IO;
            npa_status prc = pump_rbio(ctx, tls, deadline, has_deadline);
            if (prc != NPA_OK)
                return prc;
            if (tls->peer_eof && BIO_ctrl_pending(tls->rbio) == 0)
                return NPA_IO;
            continue;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            npa_status frc = flush_wbio(ctx, tls, deadline, has_deadline);
            if (frc != NPA_OK)
                return frc;
            continue;
        }
        ERR_clear_error();
        return NPA_IO;
    }
}

bool npa_tls_has_pending(const npa_tls_conn *tls)
{
    if (!tls || !tls->ssl)
        return false;
    return SSL_pending(tls->ssl) > 0 || BIO_ctrl_pending(tls->rbio) > 0;
}

static void best_effort_flush_close(npa_tls_conn *tls)
{
    for (int iter = 0; iter < 8; ++iter) {
        if (tls->out_pos == tls->out_len) {
            tls->out_pos = 0;
            tls->out_len = 0;
            size_t pending = BIO_ctrl_pending(tls->wbio);
            if (pending == 0)
                break;
            int take = pending > sizeof(tls->out_buf) ? (int)sizeof(tls->out_buf) : (int)pending;
            int n = BIO_read(tls->wbio, tls->out_buf, take);
            if (n <= 0)
                break;
            tls->out_len = (size_t)n;
        }
        size_t sent = 0;
        npa_status rc = npa_plat_send_nb(tls->sock, tls->out_buf + tls->out_pos,
                                         tls->out_len - tls->out_pos, &sent);
        if (rc != NPA_OK || sent == 0)
            break;
        tls->out_pos += sent;
    }
}

void npa_tls_close(npa_tls_conn *tls)
{
    if (!tls)
        return;
    if (tls->ssl) {
        best_effort_flush_close(tls);
        (void)SSL_shutdown(tls->ssl);
        best_effort_flush_close(tls);
        SSL_free(tls->ssl);
    }
    free(tls);
}
