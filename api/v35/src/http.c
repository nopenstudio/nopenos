#include "internal35.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    npa_buf name;
    npa_buf value;
} http_hdr;

typedef struct {
    npa_handle grant;
    npa_buf method;
    npa_buf url;
    http_hdr *headers;
    size_t header_count;
    size_t header_cap;
    npa_buf body;
    uint32_t timeout_ms;
} http_req_obj;

typedef struct {
    unsigned status_code;
    npa_buf raw_headers;
    npa_buf body;
    size_t api1_read_pos;
} http_resp_obj;

static void http_req_drop(nopen_api_ctx_t *ctx, void *data)
{
    (void)ctx;
    http_req_obj *r = data;
    if (!r)
        return;
    npa35_buf_wipe_free(&r->method);
    npa35_buf_wipe_free(&r->url);
    for (size_t i = 0; i < r->header_count; ++i) {
        npa35_buf_wipe_free(&r->headers[i].name);
        npa35_buf_wipe_free(&r->headers[i].value);
    }
    free(r->headers);
    npa35_buf_wipe_free(&r->body);
    free(r);
}

static void http_resp_drop(nopen_api_ctx_t *ctx, void *data)
{
    (void)ctx;
    http_resp_obj *r = data;
    if (!r)
        return;
    npa_buf_free(&r->raw_headers);
    npa_buf_free(&r->body);
    free(r);
}

static bool method_valid(npa_span m)
{
    static const char *const allowed[] = {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
    };
    for (size_t i = 0; i < sizeof(allowed) / sizeof(*allowed); ++i) {
        size_t len = strlen(allowed[i]);
        if (m.len == len && memcmp(m.data, allowed[i], len) == 0)
            return true;
    }
    return false;
}

static bool forbidden_request_header(npa_span name)
{
    return npa35_ascii_ieq(name, NPA_LITERAL("Content-Length")) ||
           npa35_ascii_ieq(name, NPA_LITERAL("Transfer-Encoding")) ||
           npa35_ascii_ieq(name, NPA_LITERAL("Host"));
}

static npa_status copy_span_buf(npa_span s, npa_buf *out)
{
    npa_status rc = npa_alloc_buf(s.len, out);
    if (rc != NPA_OK)
        return rc;
    if (s.len)
        memcpy(out->data, s.data, s.len);
    return NPA_OK;
}

npa_status npa_http_request_new(nopen_api_ctx_t *ctx, npa_handle grant,
                                npa_span method, npa_span url, npa_handle *out)
{
    if (!ctx || !out || !npa_span_valid(method) || !npa_span_valid(url) || !method_valid(method))
        return NPA_INVALID;
    npa_status rc = npa35_verify_grant(ctx, grant);
    if (rc != NPA_OK)
        return rc;

    npa35_url parsed;
    rc = npa35_parse_url(url, false, &parsed);
    if (rc != NPA_OK)
        return rc;
    npa35_url_free(&parsed);

    http_req_obj *req = calloc(1, sizeof(*req));
    if (!req)
        return NPA_NOMEM;
    req->grant = grant;
    rc = copy_span_buf(method, &req->method);
    if (rc == NPA_OK)
        rc = copy_span_buf(url, &req->url);
    if (rc != NPA_OK) {
        http_req_drop(ctx, req);
        return rc;
    }
    rc = npa_insert_owned(ctx, NPA35_HTTP_REQ_SLOT, req, http_req_drop, out);
    if (rc != NPA_OK)
        http_req_drop(ctx, req);
    return rc;
}

static http_req_obj *req_for(nopen_api_ctx_t *ctx, npa_handle h)
{
    npa_slot *s = npa_slot_for(ctx, h);
    return (s && s->kind == NPA35_HTTP_REQ_SLOT) ? (http_req_obj *)s->data : NULL;
}

static http_resp_obj *resp_for(nopen_api_ctx_t *ctx, npa_handle h)
{
    npa_slot *s = npa_slot_for(ctx, h);
    return (s && s->kind == NPA35_HTTP_RESP_SLOT) ? (http_resp_obj *)s->data : NULL;
}

npa_status npa_http_request_header(nopen_api_ctx_t *ctx, npa_handle h,
                                   npa_span name, npa_span value)
{
    if (!ctx || !npa35_header_safe(name, true) || !npa35_header_safe(value, false))
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    http_req_obj *req = req_for(ctx, h);
    if (!req)
        return NPA_DENIED;
    if (req->header_count >= 128u)
        return NPA_LIMIT;
    if (forbidden_request_header(name))
        return NPA_INVALID;

    if (req->header_count == req->header_cap) {
        size_t ncap = req->header_cap ? req->header_cap * 2u : 8u;
        http_hdr *next = realloc(req->headers, ncap * sizeof(*next));
        if (!next)
            return NPA_NOMEM;
        req->headers = next;
        req->header_cap = ncap;
    }
    http_hdr hdr = {0};
    npa_status rc = copy_span_buf(name, &hdr.name);
    if (rc == NPA_OK)
        rc = copy_span_buf(value, &hdr.value);
    if (rc != NPA_OK) {
        npa35_buf_wipe_free(&hdr.name);
        npa35_buf_wipe_free(&hdr.value);
        return rc;
    }
    req->headers[req->header_count++] = hdr;
    return NPA_OK;
}

npa_status npa_http_request_body(nopen_api_ctx_t *ctx, npa_handle h, npa_span body)
{
    if (!ctx || !npa_span_valid(body))
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    http_req_obj *req = req_for(ctx, h);
    if (!req)
        return NPA_DENIED;
    npa_buf copy = {0};
    npa_status rc = copy_span_buf(body, &copy);
    if (rc != NPA_OK)
        return rc;
    npa35_buf_wipe_free(&req->body);
    req->body = copy;
    return NPA_OK;
}

npa_status npa_http_request_timeout(nopen_api_ctx_t *ctx, npa_handle h, uint32_t timeout_ms)
{
    if (!ctx)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    http_req_obj *req = req_for(ctx, h);
    if (!req)
        return NPA_DENIED;
    req->timeout_ms = timeout_ms;
    return NPA_OK;
}

static bool has_header(const http_hdr *hdrs, size_t count, npa_span name)
{
    for (size_t i = 0; i < count; ++i) {
        if (npa35_ascii_ieq((npa_span){hdrs[i].name.data, hdrs[i].name.len}, name))
            return true;
    }
    return false;
}

static npa_status parse_u64_decimal(npa_span s, uint64_t *out)
{
    if (s.len == 0)
        return NPA_INVALID;
    uint64_t val = 0;
    for (size_t i = 0; i < s.len; ++i) {
        char c = s.data[i];
        if (c < '0' || c > '9')
            return NPA_INVALID;
        uint64_t d = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - d) / 10u)
            return NPA_LIMIT;
        val = val * 10u + d;
    }
    *out = val;
    return NPA_OK;
}

/* F4: Strict RFC 9112 response framing parser across ALL header lines.
 * Rejects duplicate/conflicting Content-Length, CL+TE coexistence, invalid TE tokens,
 * non-final chunked encoding, and duplicate chunked encoding.
 */
static npa_status parse_response_framing(npa_span raw_headers,
                                         bool *is_chunked_out,
                                         bool *has_cl_out,
                                         uint64_t *cl_val_out)
{
    *is_chunked_out = false;
    *has_cl_out = false;
    *cl_val_out = 0;

    size_t cl_count = 0;
    uint64_t cl_val = 0;
    size_t te_token_count = 0;
    size_t chunked_count = 0;
    npa_span last_te = {0};

    size_t pos = 0;
    while (pos < raw_headers.len) {
        size_t end = pos;
        while (end < raw_headers.len && raw_headers.data[end] != '\n')
            ++end;
        size_t llen = end - pos;
        if (llen > 0 && raw_headers.data[pos + llen - 1] == '\r')
            --llen;
        const char *line = raw_headers.data + pos;
        const char *colon = memchr(line, ':', llen);
        if (colon) {
            npa_span key = {line, (size_t)(colon - line)};
            size_t voff = (size_t)(colon - line) + 1u;
            size_t vend = llen;
            while (voff < vend && (line[voff] == ' ' || line[voff] == '\t'))
                ++voff;
            while (vend > voff && (line[vend - 1] == ' ' || line[vend - 1] == '\t'))
                --vend;
            npa_span val = {line + voff, vend - voff};

            if (npa35_ascii_ieq(key, NPA_LITERAL("Content-Length"))) {
                ++cl_count;
                if (cl_count > 1u)
                    return NPA_IO;
                uint64_t parsed = 0;
                npa_status prc = parse_u64_decimal(val, &parsed);
                if (prc != NPA_OK)
                    return prc == NPA_LIMIT ? NPA_LIMIT : NPA_IO;
                cl_val = parsed;
            } else if (npa35_ascii_ieq(key, NPA_LITERAL("Transfer-Encoding"))) {
                if (val.len == 0)
                    return NPA_IO;
                size_t tp = 0;
                while (tp < val.len) {
                    size_t comma = tp;
                    while (comma < val.len && val.data[comma] != ',')
                        ++comma;
                    size_t ts = tp, te = comma;
                    while (ts < te && (val.data[ts] == ' ' || val.data[ts] == '\t'))
                        ++ts;
                    while (te > ts && (val.data[te - 1] == ' ' || val.data[te - 1] == '\t'))
                        --te;
                    if (ts == te)
                        return NPA_IO;
                    npa_span tok = {val.data + ts, te - ts};
                    ++te_token_count;
                    if (npa35_ascii_ieq(tok, NPA_LITERAL("chunked")))
                        ++chunked_count;
                    last_te = tok;
                    tp = comma < val.len ? comma + 1u : val.len;
                }
            }
        }
        pos = end < raw_headers.len ? end + 1u : raw_headers.len;
    }

    if (te_token_count > 0 && cl_count > 0)
        return NPA_IO;
    if (te_token_count > 0) {
        if (chunked_count != 1u || !npa35_ascii_ieq(last_te, NPA_LITERAL("chunked")))
            return NPA_IO;
        *is_chunked_out = true;
        return NPA_OK;
    }
    if (cl_count == 1u) {
        *has_cl_out = true;
        *cl_val_out = cl_val;
    }
    return NPA_OK;
}

typedef struct {
    npa35_conn *conn;
    char buf[16384];
    size_t pos;
    size_t len;
    uint64_t deadline_ms;
} http_reader;

static npa_status reader_fill(nopen_api_ctx_t *ctx, http_reader *rd, bool *eof)
{
    *eof = false;
    if (rd->pos < rd->len)
        return NPA_OK;
    rd->pos = 0;
    rd->len = 0;
    uint64_t now = npa_plat_now_ms();
    if (now >= rd->deadline_ms)
        return NPA_EMPTY;
    size_t got = 0;
    npa_status rc = npa35_transport_read_some(ctx, rd->conn, rd->buf, sizeof(rd->buf),
                                              (uint32_t)(rd->deadline_ms - now), &got);
    if (rc != NPA_OK)
        return rc;
    if (got == 0) {
        *eof = true;
        return NPA_OK;
    }
    rd->len = got;
    return NPA_OK;
}

static npa_status reader_read_line(nopen_api_ctx_t *ctx, http_reader *rd,
                                   npa_builder *line, size_t max_len)
{
    line->len = 0;
    if (line->data)
        line->data[0] = '\0';
    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        bool eof = false;
        npa_status rc = reader_fill(ctx, rd, &eof);
        if (rc != NPA_OK)
            return rc;
        if (eof)
            return NPA_IO;
        while (rd->pos < rd->len) {
            char c = rd->buf[rd->pos++];
            rc = npa_add(line, &c, 1, max_len);
            if (rc != NPA_OK)
                return rc;
            if (c == '\n')
                return NPA_OK;
        }
    }
}

static npa_status reader_read_exact(nopen_api_ctx_t *ctx, http_reader *rd,
                                    npa_builder *out, size_t need, size_t max_total)
{
    size_t rem = need;
    while (rem > 0) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        bool eof = false;
        npa_status rc = reader_fill(ctx, rd, &eof);
        if (rc != NPA_OK)
            return rc;
        if (eof)
            return NPA_IO;
        size_t avail = rd->len - rd->pos;
        size_t take = avail < rem ? avail : rem;
        rc = npa_add(out, rd->buf + rd->pos, take, max_total);
        if (rc != NPA_OK)
            return rc;
        rd->pos += take;
        rem -= take;
    }
    return NPA_OK;
}

static npa_status decode_chunked(nopen_api_ctx_t *ctx, http_reader *rd,
                                 npa_builder *body, size_t max_body, size_t max_hdr)
{
    npa_builder line = {0};
    npa_status rc = NPA_OK;
    for (;;) {
        rc = reader_read_line(ctx, rd, &line, 4096u);
        if (rc != NPA_OK)
            break;
        if (line.len < 2 || line.data[line.len - 2] != '\r' || line.data[line.len - 1] != '\n') {
            rc = NPA_IO;
            break;
        }
        size_t slen = line.len - 2u;
        const char *semi = memchr(line.data, ';', slen);
        if (semi)
            slen = (size_t)(semi - line.data);
        while (slen > 0 && (line.data[slen - 1] == ' ' || line.data[slen - 1] == '\t'))
            --slen;
        if (slen == 0) {
            rc = NPA_IO;
            break;
        }
        uint64_t chunk_size = 0;
        for (size_t i = 0; i < slen; ++i) {
            unsigned char c = (unsigned char)line.data[i];
            unsigned v;
            if (c >= '0' && c <= '9')
                v = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                v = (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                v = (unsigned)(c - 'A' + 10);
            else {
                rc = NPA_IO;
                break;
            }
            if (chunk_size > (UINT64_MAX - v) / 16u) {
                rc = NPA_LIMIT;
                break;
            }
            chunk_size = chunk_size * 16u + v;
        }
        if (rc != NPA_OK)
            break;
        if (chunk_size == 0) {
            size_t trailer_bytes = 0;
            for (;;) {
                rc = reader_read_line(ctx, rd, &line, 4096u);
                if (rc != NPA_OK)
                    break;
                trailer_bytes += line.len;
                if (trailer_bytes > max_hdr) {
                    rc = NPA_LIMIT;
                    break;
                }
                if (line.len == 2 && line.data[0] == '\r' && line.data[1] == '\n')
                    break;
            }
            break;
        }
        if (chunk_size > max_body || chunk_size > max_body - body->len) {
            rc = NPA_LIMIT;
            break;
        }
        rc = reader_read_exact(ctx, rd, body, (size_t)chunk_size, max_body);
        if (rc != NPA_OK)
            break;
        rc = reader_read_line(ctx, rd, &line, 16u);
        if (rc != NPA_OK)
            break;
        if (line.len != 2 || line.data[0] != '\r' || line.data[1] != '\n') {
            rc = NPA_IO;
            break;
        }
    }
    free(line.data);
    return rc;
}

static npa_status resolve_redirect_url(const npa35_url *base, npa_span loc, npa_buf *out)
{
    if (!npa_span_valid(loc) || loc.len == 0)
        return NPA_INVALID;
    if (loc.len > 7 && (npa35_ascii_ieq((npa_span){loc.data, 7}, NPA_LITERAL("http://")) ||
                        (loc.len > 8 && npa35_ascii_ieq((npa_span){loc.data, 8}, NPA_LITERAL("https://"))))) {
        return copy_span_buf(loc, out);
    }
    if (loc.data[0] == '/') {
        npa_builder b = {0};
        char port_part[16] = {0};
        uint16_t def_port = base->is_tls ? 443 : 80;
        if (base->port != def_port)
            snprintf(port_part, sizeof(port_part), ":%u", (unsigned)base->port);
        bool is_v6 = strchr(base->host, ':') != NULL;
        npa_status rc = npa_add(&b, base->scheme, strlen(base->scheme), 8192u);
        if (rc == NPA_OK) rc = npa_add(&b, "://", 3, 8192u);
        if (rc == NPA_OK && is_v6) rc = npa_add(&b, "[", 1, 8192u);
        if (rc == NPA_OK) rc = npa_add(&b, base->host, strlen(base->host), 8192u);
        if (rc == NPA_OK && is_v6) rc = npa_add(&b, "]", 1, 8192u);
        if (rc == NPA_OK && port_part[0]) rc = npa_add(&b, port_part, strlen(port_part), 8192u);
        if (rc == NPA_OK) rc = npa_add(&b, loc.data, loc.len, 8192u);
        if (rc == NPA_OK)
            rc = npa_finish(&b, out);
        free(b.data);
        return rc;
    }
    return NPA_INVALID;
}

static npa_status http_execute_once(nopen_api_ctx_t *ctx, npa_handle grant,
                                    const npa35_state *st, npa_span method,
                                    const npa35_url *u,
                                    const http_hdr *hdrs, size_t hdr_count,
                                    bool strip_auth, npa_span body,
                                    uint64_t deadline, http_resp_obj *out)
{
    uint64_t now = npa_plat_now_ms();
    if (now >= deadline)
        return NPA_EMPTY;

    uint32_t proto = u->is_tls ? NPA_NET_PROTO_HTTPS : NPA_NET_PROTO_HTTP;
    npa35_conn conn = {.sock = NPA_INVALID_SOCK};
    npa_status rc = npa35_transport_open(ctx, grant, proto, u->host, u->port,
                                         u->is_tls, false, (uint32_t)(deadline - now), &conn);
    if (rc != NPA_OK)
        return rc;

    npa_builder wire = {0};
    size_t max_req = st->max_header_bytes + body.len + 1024u;
    if (max_req > NPA_MAX_BYTES)
        max_req = NPA_MAX_BYTES;

    rc = npa_add(&wire, method.data, method.len, max_req);
    if (rc == NPA_OK) rc = npa_add(&wire, " ", 1, max_req);
    if (rc == NPA_OK) rc = npa_add(&wire, u->target, strlen(u->target), max_req);
    if (rc == NPA_OK) rc = npa_add(&wire, " HTTP/1.1\r\nHost: ", 17, max_req);
    bool is_v6 = strchr(u->host, ':') != NULL;
    if (rc == NPA_OK && is_v6) rc = npa_add(&wire, "[", 1, max_req);
    if (rc == NPA_OK) rc = npa_add(&wire, u->host, strlen(u->host), max_req);
    if (rc == NPA_OK && is_v6) rc = npa_add(&wire, "]", 1, max_req);
    uint16_t def_port = u->is_tls ? 443 : 80;
    if (rc == NPA_OK && u->port != def_port) {
        char pb[16];
        int n = snprintf(pb, sizeof(pb), ":%u", (unsigned)u->port);
        rc = npa_add(&wire, pb, (size_t)n, max_req);
    }
    if (rc == NPA_OK) rc = npa_add(&wire, "\r\nConnection: close\r\n", 21, max_req);
    if (rc == NPA_OK && !has_header(hdrs, hdr_count, NPA_LITERAL("User-Agent")))
        rc = npa_add(&wire, "User-Agent: NopenOS-Net/3.5\r\n", 29, max_req);

    for (size_t i = 0; rc == NPA_OK && i < hdr_count; ++i) {
        npa_span hn = {hdrs[i].name.data, hdrs[i].name.len};
        /* F2: Strip Authorization, Proxy-Authorization, and Cookie on cross-origin redirect. */
        if (strip_auth && (npa35_ascii_ieq(hn, NPA_LITERAL("Authorization")) ||
                           npa35_ascii_ieq(hn, NPA_LITERAL("Proxy-Authorization")) ||
                           npa35_ascii_ieq(hn, NPA_LITERAL("Cookie"))))
            continue;
        rc = npa_add(&wire, hdrs[i].name.data, hdrs[i].name.len, max_req);
        if (rc == NPA_OK) rc = npa_add(&wire, ": ", 2, max_req);
        if (rc == NPA_OK) rc = npa_add(&wire, hdrs[i].value.data, hdrs[i].value.len, max_req);
        if (rc == NPA_OK) rc = npa_add(&wire, "\r\n", 2, max_req);
    }

    if (rc == NPA_OK && (body.len > 0 ||
                         npa35_ascii_ieq(method, NPA_LITERAL("POST")) ||
                         npa35_ascii_ieq(method, NPA_LITERAL("PUT")) ||
                         npa35_ascii_ieq(method, NPA_LITERAL("PATCH")))) {
        char cl[64];
        int n = snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", body.len);
        rc = npa_add(&wire, cl, (size_t)n, max_req);
    }
    if (rc == NPA_OK) rc = npa_add(&wire, "\r\n", 2, max_req);

    now = npa_plat_now_ms();
    if (rc == NPA_OK && now >= deadline)
        rc = NPA_EMPTY;
    if (rc == NPA_OK)
        rc = npa35_transport_write_all(ctx, &conn, wire.data, wire.len, (uint32_t)(deadline - now));
    /* F6: Wipe serialized request headers containing credentials before freeing. */
    npa35_wipe(wire.data, wire.cap);
    free(wire.data);

    if (rc == NPA_OK && body.len > 0) {
        now = npa_plat_now_ms();
        if (now >= deadline)
            rc = NPA_EMPTY;
        else
            rc = npa35_transport_write_all(ctx, &conn, body.data, body.len, (uint32_t)(deadline - now));
    }

    http_reader rd = {.conn = &conn, .deadline_ms = deadline};
    npa_builder line = {0};
    npa_builder raw_hdrs = {0};
    npa_builder resp_body = {0};
    unsigned status_code = 0;
    unsigned interim_count = 0;

    while (rc == NPA_OK) {
        rc = reader_read_line(ctx, &rd, &line, 4096u);
        if (rc != NPA_OK)
            break;
        if (line.len < 12 || memcmp(line.data, "HTTP/1.", 7) != 0 ||
            (line.data[7] != '0' && line.data[7] != '1') || line.data[8] != ' ' ||
            !isdigit((unsigned char)line.data[9]) ||
            !isdigit((unsigned char)line.data[10]) ||
            !isdigit((unsigned char)line.data[11])) {
            rc = NPA_IO;
            break;
        }
        status_code = (unsigned)((line.data[9] - '0') * 100 +
                                 (line.data[10] - '0') * 10 +
                                 (line.data[11] - '0'));
        raw_hdrs.len = 0;
        if (raw_hdrs.data)
            raw_hdrs.data[0] = '\0';
        for (;;) {
            rc = reader_read_line(ctx, &rd, &line, st->max_header_bytes);
            if (rc != NPA_OK)
                break;
            if ((line.len == 2 && line.data[0] == '\r' && line.data[1] == '\n') ||
                (line.len == 1 && line.data[0] == '\n'))
                break;
            rc = npa_add(&raw_hdrs, line.data, line.len, st->max_header_bytes);
            if (rc != NPA_OK)
                break;
        }
        if (rc != NPA_OK)
            break;
        if (status_code == 100) {
            if (++interim_count > 8u) {
                rc = NPA_LIMIT;
                break;
            }
            continue;
        }
        break;
    }

    if (rc == NPA_OK) {
        bool no_body = npa35_ascii_ieq(method, NPA_LITERAL("HEAD")) ||
                       status_code == 204 || status_code == 304 ||
                       (status_code >= 100 && status_code < 200);
        if (!no_body) {
            npa_span hdr_span = {raw_hdrs.data ? raw_hdrs.data : "", raw_hdrs.len};
            bool is_chunked = false, has_cl = false;
            uint64_t expected = 0;
            rc = parse_response_framing(hdr_span, &is_chunked, &has_cl, &expected);
            if (rc == NPA_OK && is_chunked) {
                rc = decode_chunked(ctx, &rd, &resp_body, st->max_read_bytes, st->max_header_bytes);
            } else if (rc == NPA_OK && has_cl) {
                if (expected > st->max_read_bytes)
                    rc = NPA_LIMIT;
                else if (expected > 0)
                    rc = reader_read_exact(ctx, &rd, &resp_body, (size_t)expected, st->max_read_bytes);
            } else if (rc == NPA_OK) {
                for (;;) {
                    if (npa_cancelled(ctx)) {
                        rc = NPA_CANCELLED;
                        break;
                    }
                    bool eof = false;
                    rc = reader_fill(ctx, &rd, &eof);
                    if (rc != NPA_OK || eof)
                        break;
                    size_t avail = rd.len - rd.pos;
                    rc = npa_add(&resp_body, rd.buf + rd.pos, avail, st->max_read_bytes);
                    if (rc != NPA_OK)
                        break;
                    rd.pos += avail;
                }
            }
        }
    }

    npa35_transport_close(ctx, &conn);
    free(line.data);

    if (rc == NPA_OK) {
        out->status_code = status_code;
        rc = npa_finish(&raw_hdrs, &out->raw_headers);
        if (rc == NPA_OK)
            rc = npa_finish(&resp_body, &out->body);
        if (rc != NPA_OK) {
            npa_buf_free(&out->raw_headers);
            npa_buf_free(&out->body);
        }
    }
    free(raw_hdrs.data);
    free(resp_body.data);
    return rc;
}

static npa_status http_execute_with_redirects(nopen_api_ctx_t *ctx, npa_handle grant,
                                              npa_span initial_method, npa_span initial_url,
                                              const http_hdr *hdrs, size_t hdr_count,
                                              npa_span initial_body, uint32_t timeout_ms,
                                              http_resp_obj **out_resp)
{
    npa35_state *st = npa35_get_state(ctx);
    if (!st)
        return NPA_DENIED;
    npa_status rc = npa35_verify_grant(ctx, grant);
    if (rc != NPA_OK)
        return rc;

    npa_buf cur_url = {0};
    rc = copy_span_buf(initial_url, &cur_url);
    if (rc != NPA_OK)
        return rc;

    npa_span cur_method = initial_method;
    npa_span cur_body = initial_body;
    bool strip_auth = false;

    npa35_url orig_u = {0};
    rc = npa35_parse_url(initial_url, false, &orig_u);
    if (rc != NPA_OK) {
        npa_buf_free(&cur_url);
        return rc;
    }

    http_resp_obj *resp = calloc(1, sizeof(*resp));
    if (!resp) {
        npa35_url_free(&orig_u);
        npa_buf_free(&cur_url);
        return NPA_NOMEM;
    }

    /* F8: Single absolute deadline across all DNS/TCP/TLS/HTTP/redirect hops. */
    uint32_t eff_timeout = timeout_ms ? timeout_ms : st->default_timeout_ms;
    uint64_t total_deadline = npa_plat_now_ms() + eff_timeout;

    uint32_t hops = 0;
    for (;;) {
        if (npa_plat_now_ms() >= total_deadline) {
            rc = NPA_EMPTY;
            break;
        }
        npa35_url u = {0};
        rc = npa35_parse_url((npa_span){cur_url.data, cur_url.len}, false, &u);
        if (rc != NPA_OK)
            break;

        npa_buf_free(&resp->raw_headers);
        npa_buf_free(&resp->body);
        resp->status_code = 0;

        rc = http_execute_once(ctx, grant, st, cur_method, &u, hdrs, hdr_count,
                               strip_auth, cur_body, total_deadline, resp);
        if (rc != NPA_OK) {
            npa35_url_free(&u);
            break;
        }

        bool is_redir = (resp->status_code == 301 || resp->status_code == 302 ||
                         resp->status_code == 303 || resp->status_code == 307 ||
                         resp->status_code == 308);
        if (!is_redir) {
            npa35_url_free(&u);
            break;
        }

        npa_span loc = {0};
        if (npa35_header_find((npa_span){resp->raw_headers.data, resp->raw_headers.len},
                              NPA_LITERAL("Location"), &loc) != NPA_OK) {
            npa35_url_free(&u);
            break;
        }

        if (hops >= st->max_redirects) {
            npa35_url_free(&u);
            rc = NPA_LIMIT;
            break;
        }
        ++hops;

        bool cur_was_tls = u.is_tls;
        npa_buf next_url = {0};
        rc = resolve_redirect_url(&u, loc, &next_url);
        npa35_url_free(&u);
        if (rc != NPA_OK)
            break;

        npa35_url next_u = {0};
        rc = npa35_parse_url((npa_span){next_url.data, next_url.len}, false, &next_u);
        if (rc != NPA_OK) {
            npa_buf_free(&next_url);
            break;
        }
        /* F2: Strictly forbid HTTPS -> HTTP downgrade redirects. */
        if ((orig_u.is_tls || cur_was_tls) && !next_u.is_tls) {
            npa35_url_free(&next_u);
            npa_buf_free(&next_url);
            rc = NPA_DENIED;
            break;
        }
        /* F2: Strip credentials if scheme, host, or port changed from origin. */
        if (next_u.is_tls != orig_u.is_tls || next_u.port != orig_u.port ||
            !npa35_ascii_ieq((npa_span){next_u.host, strlen(next_u.host)},
                             (npa_span){orig_u.host, strlen(orig_u.host)})) {
            strip_auth = true;
        }
        npa35_url_free(&next_u);

        if (resp->status_code == 303 ||
            ((resp->status_code == 301 || resp->status_code == 302) &&
             npa35_ascii_ieq(cur_method, NPA_LITERAL("POST")))) {
            cur_method = NPA_LITERAL("GET");
            cur_body = (npa_span){0};
        }

        npa_buf_free(&cur_url);
        cur_url = next_url;
    }

    npa35_url_free(&orig_u);
    npa_buf_free(&cur_url);
    if (rc != NPA_OK) {
        http_resp_drop(ctx, resp);
        return rc;
    }
    *out_resp = resp;
    return NPA_OK;
}

npa_status npa_http_request_send(nopen_api_ctx_t *ctx, npa_handle h, npa_handle *resp_out)
{
    if (!ctx || !resp_out)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    http_req_obj *req = req_for(ctx, h);
    if (!req)
        return NPA_DENIED;

    http_resp_obj *resp = NULL;
    npa_status rc = http_execute_with_redirects(
        ctx, req->grant,
        (npa_span){req->method.data, req->method.len},
        (npa_span){req->url.data, req->url.len},
        req->headers, req->header_count,
        (npa_span){req->body.data, req->body.len},
        req->timeout_ms, &resp);
    if (rc != NPA_OK)
        return rc;

    rc = npa_insert_owned(ctx, NPA35_HTTP_RESP_SLOT, resp, http_resp_drop, resp_out);
    if (rc != NPA_OK)
        http_resp_drop(ctx, resp);
    return rc;
}

npa_status npa_http_response_status(nopen_api_ctx_t *ctx, npa_handle h, unsigned *status_out)
{
    if (!ctx || !status_out)
        return NPA_INVALID;
    http_resp_obj *r = resp_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    *status_out = r->status_code;
    return NPA_OK;
}

npa_status npa_http_response_header(nopen_api_ctx_t *ctx, npa_handle h,
                                    npa_span name, npa_buf *value_out)
{
    if (!ctx || !npa_span_valid(name) || !name.len || !value_out)
        return NPA_INVALID;
    http_resp_obj *r = resp_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    npa_span val = {0};
    npa_status rc = npa35_header_find((npa_span){r->raw_headers.data, r->raw_headers.len}, name, &val);
    if (rc != NPA_OK)
        return rc;
    return copy_span_buf(val, value_out);
}

npa_status npa_http_response_headers_raw(nopen_api_ctx_t *ctx, npa_handle h, npa_span *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    http_resp_obj *r = resp_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    *out = (npa_span){r->raw_headers.data ? r->raw_headers.data : "", r->raw_headers.len};
    return NPA_OK;
}

npa_status npa_http_response_body(nopen_api_ctx_t *ctx, npa_handle h, npa_span *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    http_resp_obj *r = resp_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    *out = (npa_span){r->body.data ? r->body.data : "", r->body.len};
    return NPA_OK;
}

npa_status npa_http_url_encode(nopen_api_ctx_t *ctx, npa_span input, npa_buf *out)
{
    if (!npa_span_valid(input) || !out)
        return NPA_INVALID;
    if (ctx && npa_cancelled(ctx))
        return NPA_CANCELLED;
    static const char hex[] = "0123456789ABCDEF";
    npa_builder b = {0};
    npa_status rc = NPA_OK;
    for (size_t i = 0; i < input.len && rc == NPA_OK; ++i) {
        unsigned char c = (unsigned char)input.data[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            char ch = (char)c;
            rc = npa_add(&b, &ch, 1, NPA_MAX_BYTES);
        } else {
            char enc[3] = {'%', hex[c >> 4], hex[c & 15]};
            rc = npa_add(&b, enc, 3, NPA_MAX_BYTES);
        }
    }
    if (rc == NPA_OK)
        rc = npa_finish(&b, out);
    free(b.data);
    return rc;
}

/* ---------------- API 1 Phase 2 HTTP VTable Bridge ---------------- */

npa_status npa35_api1_http_start(nopen_api_ctx_t *ctx, npa_handle grant,
                                 const npa_http_request *req, npa_handle *out)
{
    if (!ctx || !req || !out || !npa_span_valid(req->method) ||
        !npa_span_valid(req->target) || !npa_span_valid(req->headers) ||
        !npa_span_valid(req->body) || !npa_span_valid(req->peer.host) ||
        !method_valid(req->method) || req->peer.port == 0)
        return NPA_INVALID;

    char norm_host[256];
    size_t norm_len = 0;
    bool host_is_ip = false;
    if (!npa35_normalize_host(req->peer.host, norm_host, &norm_len, &host_is_ip))
        return NPA_INVALID;

    npa_builder url = {0};
    char pb[16];
    int pn = snprintf(pb, sizeof(pb), ":%u", (unsigned)req->peer.port);
    bool is_v6 = strchr(norm_host, ':') != NULL;
    npa_status rc = npa_add(&url, "http://", 7, 8192u);
    if (rc == NPA_OK && is_v6) rc = npa_add(&url, "[", 1, 8192u);
    if (rc == NPA_OK) rc = npa_add(&url, norm_host, norm_len, 8192u);
    if (rc == NPA_OK && is_v6) rc = npa_add(&url, "]", 1, 8192u);
    if (rc == NPA_OK) rc = npa_add(&url, pb, (size_t)pn, 8192u);
    if (rc == NPA_OK) {
        if (req->target.len == 0 || req->target.data[0] != '/')
            rc = npa_add(&url, "/", 1, 8192u);
        if (rc == NPA_OK && req->target.len)
            rc = npa_add(&url, req->target.data, req->target.len, 8192u);
    }
    if (rc != NPA_OK) {
        free(url.data);
        return rc;
    }

    http_hdr *hdrs = NULL;
    size_t hcount = 0, hcap = 0;
    size_t pos = 0;
    while (rc == NPA_OK && pos < req->headers.len) {
        size_t end = pos;
        while (end < req->headers.len && req->headers.data[end] != '\n')
            ++end;
        size_t llen = end - pos;
        if (llen > 0 && req->headers.data[pos + llen - 1] == '\r')
            --llen;
        if (llen > 0) {
            const char *line = req->headers.data + pos;
            const char *colon = memchr(line, ':', llen);
            if (!colon) {
                rc = NPA_INVALID;
                break;
            }
            npa_span k = {line, (size_t)(colon - line)};
            size_t voff = (size_t)(colon - line) + 1u;
            while (voff < llen && (line[voff] == ' ' || line[voff] == '\t'))
                ++voff;
            npa_span v = {line + voff, llen - voff};
            /* F4: Reject smuggling-sensitive Host/Content-Length/Transfer-Encoding in API 1 bridge too. */
            if (!npa35_header_safe(k, true) || !npa35_header_safe(v, false) ||
                forbidden_request_header(k)) {
                rc = NPA_INVALID;
                break;
            }
            if (hcount >= 128u) {
                rc = NPA_LIMIT;
                break;
            }
            if (hcount == hcap) {
                size_t ncap = hcap ? hcap * 2u : 8u;
                http_hdr *next = realloc(hdrs, ncap * sizeof(*next));
                if (!next) {
                    rc = NPA_NOMEM;
                    break;
                }
                hdrs = next;
                hcap = ncap;
            }
            http_hdr item = {0};
            rc = copy_span_buf(k, &item.name);
            if (rc == NPA_OK) rc = copy_span_buf(v, &item.value);
            if (rc != NPA_OK) {
                npa35_buf_wipe_free(&item.name);
                npa35_buf_wipe_free(&item.value);
                break;
            }
            hdrs[hcount++] = item;
        }
        pos = end < req->headers.len ? end + 1u : req->headers.len;
    }

    http_resp_obj *resp = NULL;
    if (rc == NPA_OK) {
        rc = http_execute_with_redirects(ctx, grant, req->method,
                                         (npa_span){url.data, url.len},
                                         hdrs, hcount, req->body, 0, &resp);
    }
    for (size_t i = 0; i < hcount; ++i) {
        npa35_buf_wipe_free(&hdrs[i].name);
        npa35_buf_wipe_free(&hdrs[i].value);
    }
    free(hdrs);
    free(url.data);

    if (rc != NPA_OK)
        return rc;
    rc = npa_insert_owned(ctx, NPA35_API1_HTTP_SLOT, resp, http_resp_drop, out);
    if (rc != NPA_OK)
        http_resp_drop(ctx, resp);
    return rc;
}

static http_resp_obj *api1_http_for(nopen_api_ctx_t *ctx, npa_handle h)
{
    npa_slot *s = npa_slot_for(ctx, h);
    return (s && s->kind == NPA35_API1_HTTP_SLOT) ? (http_resp_obj *)s->data : NULL;
}

npa_status npa35_api1_http_response(nopen_api_ctx_t *ctx, npa_handle h,
                                    npa_http_response *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    http_resp_obj *r = api1_http_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    out->status_code = r->status_code;
    out->headers = (npa_span){r->raw_headers.data ? r->raw_headers.data : "", r->raw_headers.len};
    return NPA_OK;
}

npa_status npa35_api1_http_poll(nopen_api_ctx_t *ctx, npa_handle h,
                                uint32_t timeout_ms, npa_net_state *out)
{
    (void)timeout_ms;
    if (!ctx || !out)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    http_resp_obj *r = api1_http_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    *out = r->api1_read_pos < r->body.len ? NPA_NET_READY : NPA_NET_EOF;
    return NPA_OK;
}

npa_status npa35_api1_http_receive(nopen_api_ctx_t *ctx, npa_handle h,
                                   char *buf, size_t cap, size_t *out)
{
    if (!ctx || !out || (!buf && cap))
        return NPA_INVALID;
    *out = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    http_resp_obj *r = api1_http_for(ctx, h);
    if (!r)
        return NPA_DENIED;
    if (r->api1_read_pos >= r->body.len)
        return NPA_OK;
    size_t avail = r->body.len - r->api1_read_pos;
    size_t take = avail < cap ? avail : cap;
    if (take) {
        memcpy(buf, r->body.data + r->api1_read_pos, take);
        r->api1_read_pos += take;
    }
    *out = take;
    return NPA_OK;
}
