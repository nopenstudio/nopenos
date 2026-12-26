#include "internal35.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void npa35_wipe(void *ptr, size_t len)
{
    if (!ptr || len == 0)
        return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--)
        *p++ = 0;
}

void npa35_buf_wipe_free(npa_buf *buf)
{
    if (!buf)
        return;
    if (buf->data && buf->len)
        npa35_wipe(buf->data, buf->len);
    npa_buf_free(buf);
}

static unsigned char ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

bool npa35_ascii_ieq(npa_span a, npa_span b)
{
    if (a.len != b.len)
        return false;
    for (size_t i = 0; i < a.len; ++i) {
        if (ascii_lower((unsigned char)a.data[i]) != ascii_lower((unsigned char)b.data[i]))
            return false;
    }
    return true;
}

bool npa35_header_safe(npa_span s, bool is_name)
{
    if (!npa_span_valid(s))
        return false;
    if (is_name && s.len == 0)
        return false;
    for (size_t i = 0; i < s.len; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        if (c == '\r' || c == '\n' || c == '\0')
            return false;
        if (is_name) {
            if (c <= 0x20 || c >= 0x7f || c == ':')
                return false;
        } else {
            if (c < 0x20 && c != '\t')
                return false;
            if (c == 0x7f)
                return false;
        }
    }
    return true;
}

npa_status npa35_header_find(npa_span raw_headers, npa_span name, npa_span *value_out)
{
    if (!npa_span_valid(raw_headers) || !npa_span_valid(name) || !name.len || !value_out)
        return NPA_INVALID;
    size_t pos = 0;
    while (pos < raw_headers.len) {
        size_t end = pos;
        while (end < raw_headers.len && raw_headers.data[end] != '\n')
            ++end;
        size_t line_len = end - pos;
        if (line_len > 0 && raw_headers.data[pos + line_len - 1] == '\r')
            --line_len;
        const char *line = raw_headers.data + pos;
        const char *colon = memchr(line, ':', line_len);
        if (colon) {
            npa_span key = {line, (size_t)(colon - line)};
            if (npa35_ascii_ieq(key, name)) {
                size_t val_off = (size_t)(colon - line) + 1u;
                size_t val_end = line_len;
                while (val_off < val_end && (line[val_off] == ' ' || line[val_off] == '\t'))
                    ++val_off;
                while (val_end > val_off && (line[val_end - 1] == ' ' || line[val_end - 1] == '\t'))
                    --val_end;
                *value_out = (npa_span){line + val_off, val_end - val_off};
                return NPA_OK;
            }
        }
        pos = end < raw_headers.len ? end + 1u : raw_headers.len;
    }
    return NPA_NOT_FOUND;
}

/* F3: Strict RFC 3986 / RFC 1123 host normalization and validation.
 * Rejects embedded NUL, backslash, control chars, empty/double labels (".."),
 * leading dots, and normalizes at most one trailing DNS root dot.
 */
bool npa35_normalize_host(npa_span raw, char out[256], size_t *out_len, bool *is_ip)
{
    if (!npa_span_valid(raw) || raw.len == 0 || raw.len >= 256u || !out || !out_len || !is_ip)
        return false;

    char tmp[256];
    for (size_t i = 0; i < raw.len; ++i) {
        unsigned char c = (unsigned char)raw.data[i];
        if (c <= 0x20 || c >= 0x7f || c == '\\' || c == '/' || c == '@' || c == '?' || c == '#' || c == '*')
            return false;
        tmp[i] = (char)ascii_lower(c);
    }
    tmp[raw.len] = '\0';

    if (npa_plat_is_ip_literal(tmp)) {
        memcpy(out, tmp, raw.len + 1u);
        *out_len = raw.len;
        *is_ip = true;
        return true;
    }

    /* Non-IP hostnames must not contain ':' */
    if (memchr(tmp, ':', raw.len) != NULL)
        return false;

    /* Normalize at most one trailing dot (FQDN form), rejecting empty or double trailing dots. */
    size_t len = raw.len;
    if (len > 0 && tmp[len - 1] == '.') {
        --len;
        tmp[len] = '\0';
        if (len == 0 || tmp[len - 1] == '.')
            return false;
    }
    if (len == 0 || len > 253u || tmp[0] == '.')
        return false;

    size_t label_len = 0;
    for (size_t i = 0; i <= len; ++i) {
        char c = (i < len) ? tmp[i] : '.';
        if (c == '.') {
            if (label_len == 0 || label_len > 63u)
                return false;
            if (tmp[i - label_len] == '-' || tmp[i - 1] == '-')
                return false;
            label_len = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                return false;
            ++label_len;
        }
    }

    memcpy(out, tmp, len + 1u);
    *out_len = len;
    *is_ip = false;
    return true;
}

/* Pure C11 FIPS 180-4 SHA-1 used exclusively for RFC 6455 Sec-WebSocket-Accept. */
static uint32_t rol32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

void npa35_sha1(const unsigned char *data, size_t len, unsigned char out[20])
{
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu,
             h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    uint64_t bitlen = (uint64_t)len * 8u;
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    unsigned char block[64];

    for (size_t offset = 0; offset < total; offset += 64u) {
        memset(block, 0, sizeof(block));
        if (offset < len) {
            size_t take = len - offset;
            if (take > 64u)
                take = 64u;
            memcpy(block, data + offset, take);
            if (take < 64u)
                block[take] = 0x80u;
        } else if (offset == len) {
            block[0] = 0x80u;
        }
        if (offset + 64u == total) {
            for (int i = 0; i < 8; ++i)
                block[56 + i] = (unsigned char)((bitlen >> (56 - i * 8)) & 0xFFu);
        }

        uint32_t w[80];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)block[i * 4] << 24) |
                   ((uint32_t)block[i * 4 + 1] << 16) |
                   ((uint32_t)block[i * 4 + 2] << 8) |
                   ((uint32_t)block[i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i)
            w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);

        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            uint32_t temp = rol32(a, 5u) + f + e + k + w[i];
            e = d;
            d = c;
            c = rol32(b, 30u);
            b = a;
            a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        out[i * 4] = (unsigned char)((hs[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (unsigned char)((hs[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (unsigned char)((hs[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (unsigned char)(hs[i] & 0xFFu);
    }
}

static char *dup_span(npa_span s)
{
    char *p = malloc(s.len + 1u);
    if (!p)
        return NULL;
    if (s.len)
        memcpy(p, s.data, s.len);
    p[s.len] = '\0';
    return p;
}

void npa35_url_free(npa35_url *u)
{
    if (!u)
        return;
    free(u->scheme);
    free(u->host);
    free(u->target);
    *u = (npa35_url){0};
}

npa_status npa35_parse_url(npa_span raw, bool ws_mode, npa35_url *out)
{
    if (!npa_span_valid(raw) || raw.len == 0 || raw.len > 8192u || !out)
        return NPA_INVALID;
    *out = (npa35_url){0};

    /* Reject CR/LF/NUL/whitespace/DEL in URLs to prevent request smuggling. */
    for (size_t i = 0; i < raw.len; ++i) {
        unsigned char c = (unsigned char)raw.data[i];
        if (c <= 0x20 || c >= 0x7f)
            return NPA_INVALID;
    }

    const char *sep = NULL;
    for (size_t i = 0; i + 2 < raw.len; ++i) {
        if (raw.data[i] == ':' && raw.data[i + 1] == '/' && raw.data[i + 2] == '/') {
            sep = raw.data + i;
            break;
        }
    }
    if (!sep || sep == raw.data)
        return NPA_INVALID;

    npa_span scheme = {raw.data, (size_t)(sep - raw.data)};
    bool is_tls = false;
    uint16_t default_port = 0;
    if (!ws_mode) {
        if (npa35_ascii_ieq(scheme, NPA_LITERAL("http"))) {
            is_tls = false;
            default_port = 80;
        } else if (npa35_ascii_ieq(scheme, NPA_LITERAL("https"))) {
            is_tls = true;
            default_port = 443;
        } else {
            return NPA_INVALID;
        }
    } else {
        if (npa35_ascii_ieq(scheme, NPA_LITERAL("ws"))) {
            is_tls = false;
            default_port = 80;
        } else if (npa35_ascii_ieq(scheme, NPA_LITERAL("wss"))) {
            is_tls = true;
            default_port = 443;
        } else {
            return NPA_INVALID;
        }
    }

    const char *auth_start = sep + 3;
    const char *raw_end = raw.data + raw.len;
    const char *path_start = auth_start;
    while (path_start < raw_end && *path_start != '/' && *path_start != '?' && *path_start != '#')
        ++path_start;

    if (path_start == auth_start)
        return NPA_INVALID;

    /* Reject userinfo (@) and backslash (\) in authority to prevent SSRF/confusion (F3). */
    size_t auth_len = (size_t)(path_start - auth_start);
    if (memchr(auth_start, '@', auth_len) != NULL ||
        memchr(auth_start, '\\', auth_len) != NULL)
        return NPA_INVALID;

    npa_span host_span = {0};
    uint16_t port = default_port;
    if (*auth_start == '[') {
        const char *close_b = memchr(auth_start + 1, ']', auth_len - 1u);
        if (!close_b || close_b == auth_start + 1)
            return NPA_INVALID;
        host_span = (npa_span){auth_start + 1, (size_t)(close_b - (auth_start + 1))};
        const char *after = close_b + 1;
        if (after < path_start) {
            if (*after != ':' || after + 1 >= path_start)
                return NPA_INVALID;
            unsigned long p = 0;
            for (const char *q = after + 1; q < path_start; ++q) {
                if (*q < '0' || *q > '9')
                    return NPA_INVALID;
                p = p * 10u + (unsigned long)(*q - '0');
                if (p > 65535u)
                    return NPA_INVALID;
            }
            if (p == 0)
                return NPA_INVALID;
            port = (uint16_t)p;
        }
    } else {
        const char *colon = memchr(auth_start, ':', auth_len);
        if (colon) {
            host_span = (npa_span){auth_start, (size_t)(colon - auth_start)};
            if (colon + 1 >= path_start)
                return NPA_INVALID;
            unsigned long p = 0;
            for (const char *q = colon + 1; q < path_start; ++q) {
                if (*q < '0' || *q > '9')
                    return NPA_INVALID;
                p = p * 10u + (unsigned long)(*q - '0');
                if (p > 65535u)
                    return NPA_INVALID;
            }
            if (p == 0)
                return NPA_INVALID;
            port = (uint16_t)p;
        } else {
            host_span = (npa_span){auth_start, auth_len};
        }
    }

    char norm_host[256];
    size_t norm_len = 0;
    bool host_is_ip = false;
    if (!npa35_normalize_host(host_span, norm_host, &norm_len, &host_is_ip))
        return NPA_INVALID;
    /* Bracketed host MUST be an IPv6 literal. */
    if (*auth_start == '[' && (!host_is_ip || strchr(norm_host, ':') == NULL))
        return NPA_INVALID;

    /* Strip #fragment if present. */
    const char *frag = memchr(path_start, '#', (size_t)(raw_end - path_start));
    const char *target_end = frag ? frag : raw_end;
    size_t target_len = (size_t)(target_end - path_start);

    out->scheme = dup_span(scheme);
    out->host = dup_span((npa_span){norm_host, norm_len});
    if (target_len == 0) {
        out->target = dup_span(NPA_LITERAL("/"));
    } else if (*path_start == '?') {
        out->target = malloc(target_len + 2u);
        if (out->target) {
            out->target[0] = '/';
            memcpy(out->target + 1, path_start, target_len);
            out->target[target_len + 1] = '\0';
        }
    } else {
        out->target = dup_span((npa_span){path_start, target_len});
    }
    if (!out->scheme || !out->host || !out->target) {
        npa35_url_free(out);
        return NPA_NOMEM;
    }
    out->port = port;
    out->is_tls = is_tls;
    return NPA_OK;
}

static void net_state_destroy(nopen_api_ctx_t *ctx, void *ptr)
{
    (void)ctx;
    npa35_state *st = ptr;
    if (!st)
        return;
    if (st->tls_ctx)
        npa_tls_ctx_destroy(st->tls_ctx);
    free(st->ca_file);
    npa_buf_free(&st->ca_pem);
    for (size_t i = 0; i < st->rule_count; ++i)
        free(st->rules[i].pattern);
    free(st->rules);
    npa_plat_net_cleanup(st->platform_data);
    free(st);
}

npa35_state *npa35_get_state(nopen_api_ctx_t *ctx)
{
    return ctx ? (npa35_state *)ctx->net_state : NULL;
}

npa_status npa35_ensure_state(nopen_api_ctx_t *ctx, npa35_state **out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    if (ctx->net_state) {
        *out = (npa35_state *)ctx->net_state;
        return NPA_OK;
    }
    npa35_state *st = calloc(1, sizeof(*st));
    if (!st)
        return NPA_NOMEM;
    npa_status p = npa_plat_net_init(&st->platform_data);
    if (p != NPA_OK) {
        free(st);
        return p;
    }
    st->max_connections = NPA_NET_DEFAULT_MAX_CONNECTIONS;
    st->default_timeout_ms = NPA_NET_DEFAULT_TIMEOUT_MS;
    st->max_read_bytes = NPA_NET_DEFAULT_MAX_READ_BYTES;
    st->max_header_bytes = NPA_NET_DEFAULT_MAX_HEADER_BYTES;
    st->max_ws_message_bytes = NPA_NET_DEFAULT_MAX_WS_FRAME;
    st->max_redirects = NPA_NET_DEFAULT_MAX_REDIRECTS;
    st->tls_dirty = true;
    ctx->net_state = st;
    ctx->net_destroy = net_state_destroy;
    *out = st;
    return NPA_OK;
}

npa_status npa35_ensure_tls_ctx(npa35_state *st, npa_tls_ctx **out)
{
    if (!st || !out)
        return NPA_INVALID;
    if (st->tls_ctx && !st->tls_dirty) {
        *out = st->tls_ctx;
        return NPA_OK;
    }
    npa_tls_ctx *next = NULL;
    npa_span pem = {st->ca_pem.data, st->ca_pem.len};
    npa_status rc = npa_tls_ctx_create(st->ca_file, pem, &next);
    if (rc != NPA_OK)
        return rc;
    if (st->tls_ctx)
        npa_tls_ctx_destroy(st->tls_ctx);
    st->tls_ctx = next;
    st->tls_dirty = false;
    *out = st->tls_ctx;
    return NPA_OK;
}

static npa_status add_rule_internal(npa35_state *st, npa_net_allow_rule rule)
{
    if (!npa_span_valid(rule.host_pattern) || rule.host_pattern.len == 0 ||
        rule.host_pattern.len >= 256u || rule.port_min == 0)
        return NPA_INVALID;
    uint16_t pmax = rule.port_max ? rule.port_max : rule.port_min;
    if (pmax < rule.port_min)
        return NPA_INVALID;

    bool wildcard = false;
    bool allow_private = false;
    char norm[256];
    size_t norm_len = 0;
    bool is_ip = false;
    npa_span pat = rule.host_pattern;

    if (pat.len >= 2 && pat.data[0] == '*' && pat.data[1] == '.') {
        wildcard = true;
        npa_span suffix = {pat.data + 2, pat.len - 2u};
        char norm_suf[256];
        size_t suf_len = 0;
        /* F3: Wildcard suffix must be a valid non-IP domain with at least two labels (e.g. *.example.com). */
        if (!npa35_normalize_host(suffix, norm_suf, &suf_len, &is_ip) ||
            is_ip || memchr(norm_suf, '.', suf_len) == NULL || suf_len + 2u >= sizeof(norm))
            return NPA_INVALID;
        norm[0] = '*';
        norm[1] = '.';
        memcpy(norm + 2, norm_suf, suf_len + 1u);
        norm_len = suf_len + 2u;
        allow_private = false;
    } else {
        if (!npa35_normalize_host(pat, norm, &norm_len, &is_ip))
            return NPA_INVALID;
        /* Explicit IP literals or exact "localhost" are allowed to connect to loopback/private IPs. */
        allow_private = is_ip || (norm_len == 9u && memcmp(norm, "localhost", 9u) == 0);
    }

    if (st->rule_count == st->rule_cap) {
        size_t ncap = st->rule_cap ? st->rule_cap * 2u : 8u;
        if (ncap > 1024u)
            return NPA_LIMIT;
        npa35_rule *next = realloc(st->rules, ncap * sizeof(*next));
        if (!next)
            return NPA_NOMEM;
        st->rules = next;
        st->rule_cap = ncap;
    }

    char *copy = dup_span((npa_span){norm, norm_len});
    if (!copy)
        return NPA_NOMEM;

    st->rules[st->rule_count++] = (npa35_rule){
        .pattern = copy,
        .pattern_len = norm_len,
        .wildcard = wildcard,
        .allow_private_ip = allow_private,
        .port_min = rule.port_min,
        .port_max = pmax,
        .protocols = rule.protocols ? rule.protocols : NPA_NET_PROTO_ALL,
    };
    return NPA_OK;
}

npa_status npa_net_configure(nopen_api_ctx_t *ctx, const npa_net_config *config)
{
    if (!ctx)
        return NPA_INVALID;
    npa35_state *st = NULL;
    npa_status rc = npa35_ensure_state(ctx, &st);
    if (rc != NPA_OK)
        return rc;
    if (!config)
        return NPA_OK;

    if (config->max_connections > NPA_NET_HARD_MAX_CONNECTIONS ||
        config->max_read_bytes > NPA_NET_HARD_MAX_BYTES ||
        config->max_header_bytes > NPA_NET_HARD_MAX_BYTES ||
        config->max_ws_message_bytes > NPA_NET_HARD_MAX_BYTES ||
        config->max_redirects > NPA_NET_HARD_MAX_REDIRECTS)
        return NPA_RANGE;

    if (config->max_connections)
        st->max_connections = config->max_connections;
    if (config->default_timeout_ms)
        st->default_timeout_ms = config->default_timeout_ms;
    if (config->max_read_bytes)
        st->max_read_bytes = config->max_read_bytes;
    if (config->max_header_bytes)
        st->max_header_bytes = config->max_header_bytes;
    if (config->max_ws_message_bytes)
        st->max_ws_message_bytes = config->max_ws_message_bytes;
    if (config->max_redirects)
        st->max_redirects = config->max_redirects;

    if (config->ca_file) {
        rc = npa_net_set_ca_file(ctx, config->ca_file);
        if (rc != NPA_OK)
            return rc;
    }
    if (config->ca_pem.len) {
        rc = npa_net_set_ca_pem(ctx, config->ca_pem);
        if (rc != NPA_OK)
            return rc;
    }
    for (size_t i = 0; i < config->rule_count; ++i) {
        rc = add_rule_internal(st, config->rules[i]);
        if (rc != NPA_OK)
            return rc;
    }
    return NPA_OK;
}

npa_status npa_net_allow(nopen_api_ctx_t *ctx, npa_net_allow_rule rule)
{
    if (!ctx)
        return NPA_INVALID;
    npa35_state *st = NULL;
    npa_status rc = npa35_ensure_state(ctx, &st);
    if (rc != NPA_OK)
        return rc;
    return add_rule_internal(st, rule);
}

npa_status npa_net_set_ca_pem(nopen_api_ctx_t *ctx, npa_span pem)
{
    if (!ctx || !npa_span_valid(pem) || pem.len == 0)
        return NPA_INVALID;
    npa35_state *st = NULL;
    npa_status rc = npa35_ensure_state(ctx, &st);
    if (rc != NPA_OK)
        return rc;
    npa_buf copy;
    rc = npa_alloc_buf(pem.len, &copy);
    if (rc != NPA_OK)
        return rc;
    memcpy(copy.data, pem.data, pem.len);
    npa_buf_free(&st->ca_pem);
    st->ca_pem = copy;
    st->tls_dirty = true;
    return NPA_OK;
}

npa_status npa_net_set_ca_file(nopen_api_ctx_t *ctx, const char *path)
{
    if (!ctx || !path || !*path)
        return NPA_INVALID;
    npa35_state *st = NULL;
    npa_status rc = npa35_ensure_state(ctx, &st);
    if (rc != NPA_OK)
        return rc;
    char *copy = dup_span((npa_span){path, strlen(path)});
    if (!copy)
        return NPA_NOMEM;
    free(st->ca_file);
    st->ca_file = copy;
    st->tls_dirty = true;
    return NPA_OK;
}

const char *npa_net_tls_backend(void)
{
    return npa_tls_backend_name();
}

npa_status npa35_verify_grant(nopen_api_ctx_t *ctx, npa_handle grant)
{
    if (!ctx)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa_slot *slot = npa_slot_for(ctx, grant);
    if (!slot || slot->kind != (uint32_t)NPA_NETWORK)
        return NPA_DENIED;
    return NPA_OK;
}

bool npa35_host_allowed(const npa35_state *st, uint32_t proto_bit, npa_net_peer peer,
                        bool *allow_private_out)
{
    if (allow_private_out)
        *allow_private_out = false;
    if (!st || peer.port == 0 || st->rule_count == 0)
        return false;

    char host[256];
    size_t hlen = 0;
    bool host_is_ip = false;
    if (!npa35_normalize_host(peer.host, host, &hlen, &host_is_ip))
        return false;

    bool matched = false;
    bool allow_priv = false;
    for (size_t i = 0; i < st->rule_count; ++i) {
        const npa35_rule *r = &st->rules[i];
        if ((r->protocols & proto_bit) == 0)
            continue;
        if (peer.port < r->port_min || peer.port > r->port_max)
            continue;
        bool hit = false;
        if (!r->wildcard) {
            if (hlen == r->pattern_len && memcmp(host, r->pattern, r->pattern_len) == 0)
                hit = true;
        } else if (!host_is_ip) {
            /* "*.example.com" matches valid subdomains "a.example.com" / "a.b.example.com",
             * never "example.com", "..example.com", or IP literals.
             */
            const char *suffix = r->pattern + 1; /* ".example.com" */
            size_t slen = r->pattern_len - 1u;
            if (hlen > slen && memcmp(host + (hlen - slen), suffix, slen) == 0)
                hit = true;
        }
        if (hit) {
            matched = true;
            if (r->allow_private_ip)
                allow_priv = true;
        }
    }
    if (matched && allow_private_out)
        *allow_private_out = allow_priv;
    return matched;
}

npa_status npa_net_check_access(nopen_api_ctx_t *ctx, npa_handle grant,
                                uint32_t protocol_bit, npa_net_peer peer)
{
    npa_status rc = npa35_verify_grant(ctx, grant);
    if (rc != NPA_OK)
        return rc;
    npa35_state *st = npa35_get_state(ctx);
    if (!npa35_host_allowed(st, protocol_bit, peer, NULL))
        return NPA_DENIED;
    return NPA_OK;
}

npa_status npa35_transport_open(nopen_api_ctx_t *ctx, npa_handle grant,
                                uint32_t proto_bit, const char *host, uint16_t port,
                                bool use_tls, bool is_udp, uint32_t timeout_ms,
                                npa35_conn *out)
{
    if (!ctx || !host || !*host || port == 0 || !out)
        return NPA_INVALID;
    *out = (npa35_conn){.sock = NPA_INVALID_SOCK};
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;

    npa_status rc = npa35_verify_grant(ctx, grant);
    if (rc != NPA_OK)
        return rc;

    npa35_state *st = npa35_get_state(ctx);
    bool allow_private = false;
    char norm_host[256];
    size_t norm_len = 0;
    bool host_is_ip = false;
    if (!npa35_normalize_host((npa_span){host, strlen(host)}, norm_host, &norm_len, &host_is_ip))
        return NPA_INVALID;
    if (!st || !npa35_host_allowed(st, proto_bit, (npa_net_peer){{norm_host, norm_len}, port}, &allow_private))
        return NPA_DENIED;
    if (st->active_connections >= st->max_connections)
        return NPA_LIMIT;

    /* F8: Single deadline shared across DNS + TCP connect + TLS handshake. */
    uint32_t eff_timeout = timeout_ms ? timeout_ms : st->default_timeout_ms;
    uint64_t deadline = npa_plat_now_ms() + eff_timeout;

    npa_sock_t sock = NPA_INVALID_SOCK;
    rc = npa_plat_connect(ctx, st->platform_data, norm_host, port, is_udp,
                          !allow_private, eff_timeout, &sock);
    if (rc != NPA_OK)
        return rc;

    npa_tls_conn *tls = NULL;
    if (use_tls) {
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline) {
            npa_plat_close(sock);
            return NPA_EMPTY;
        }
        npa_tls_ctx *tls_ctx = NULL;
        rc = npa35_ensure_tls_ctx(st, &tls_ctx);
        if (rc == NPA_OK)
            rc = npa_tls_connect(ctx, tls_ctx, sock, norm_host, (uint32_t)(deadline - now), &tls);
        if (rc != NPA_OK) {
            npa_plat_close(sock);
            return rc;
        }
    }

    st->active_connections++;
    *out = (npa35_conn){
        .sock = sock,
        .tls = tls,
        .is_udp = is_udp,
        .eof = false,
        .failed = false,
        .counted = true,
    };
    return NPA_OK;
}

void npa35_transport_close(nopen_api_ctx_t *ctx, npa35_conn *conn)
{
    if (!conn)
        return;
    if (conn->tls) {
        npa_tls_close(conn->tls);
        conn->tls = NULL;
    }
    if (conn->sock != NPA_INVALID_SOCK) {
        npa_plat_close(conn->sock);
        conn->sock = NPA_INVALID_SOCK;
    }
    if (conn->counted) {
        npa35_state *st = npa35_get_state(ctx);
        if (st && st->active_connections > 0)
            st->active_connections--;
        conn->counted = false;
    }
}

npa_status npa35_transport_write_all(nopen_api_ctx_t *ctx, npa35_conn *conn,
                                     const void *data, size_t len, uint32_t timeout_ms)
{
    if (!ctx || !conn || conn->sock == NPA_INVALID_SOCK)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    if (len == 0)
        return NPA_OK;

    const unsigned char *p = data;
    size_t sent = 0;
    uint64_t deadline = timeout_ms ? npa_plat_now_ms() + timeout_ms : 0;

    while (sent < len) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        uint32_t rem = 0;
        if (timeout_ms) {
            uint64_t now = npa_plat_now_ms();
            if (now >= deadline)
                return NPA_EMPTY;
            rem = (uint32_t)(deadline - now);
        }
        size_t chunk = 0;
        npa_status rc;
        if (conn->tls) {
            rc = npa_tls_write(ctx, conn->tls, p + sent, len - sent, rem, &chunk);
        } else {
            rc = npa_plat_send_nb(conn->sock, p + sent, len - sent, &chunk);
            if (rc == NPA_EMPTY) {
                if (timeout_ms == 0)
                    return NPA_EMPTY;
                uint32_t rev = 0;
                rc = npa_plat_poll(ctx, conn->sock, NPA_WAIT_WRITE, rem, &rev);
                if (rc != NPA_OK)
                    return rc;
                if (rev & NPA_WAIT_ERR) {
                    conn->failed = true;
                    return NPA_IO;
                }
                continue;
            }
        }
        if (rc != NPA_OK) {
            if (rc == NPA_IO)
                conn->failed = true;
            return rc;
        }
        if (chunk == 0) {
            conn->failed = true;
            return NPA_IO;
        }
        sent += chunk;
    }
    return NPA_OK;
}

npa_status npa35_transport_read_some(nopen_api_ctx_t *ctx, npa35_conn *conn,
                                     void *buf, size_t cap, uint32_t timeout_ms, size_t *done)
{
    if (!ctx || !conn || conn->sock == NPA_INVALID_SOCK || !done || (!buf && cap))
        return NPA_INVALID;
    *done = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    if (cap == 0)
        return NPA_OK;
    if (conn->eof)
        return NPA_OK;

    if (conn->tls) {
        npa_status rc = npa_tls_read(ctx, conn->tls, buf, cap, timeout_ms, done);
        if (rc == NPA_OK && *done == 0)
            conn->eof = true;
        else if (rc == NPA_IO)
            conn->failed = true;
        return rc;
    }

    uint64_t deadline = timeout_ms ? npa_plat_now_ms() + timeout_ms : 0;
    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        npa_status rc = npa_plat_recv_nb(conn->sock, buf, cap, done);
        if (rc == NPA_OK) {
            if (*done == 0 && !conn->is_udp)
                conn->eof = true;
            return NPA_OK;
        }
        if (rc != NPA_EMPTY) {
            conn->failed = true;
            return rc;
        }
        if (timeout_ms == 0)
            return NPA_EMPTY;
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline)
            return NPA_EMPTY;
        uint32_t rev = 0;
        rc = npa_plat_poll(ctx, conn->sock, NPA_WAIT_READ, (uint32_t)(deadline - now), &rev);
        if (rc != NPA_OK)
            return rc;
        if (rev & NPA_WAIT_ERR) {
            conn->failed = true;
            return NPA_IO;
        }
    }
}

npa_status npa35_transport_poll(nopen_api_ctx_t *ctx, npa35_conn *conn,
                                uint32_t timeout_ms, npa_net_state *state)
{
    if (!ctx || !conn || !state)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    if (conn->failed) {
        *state = NPA_NET_FAILED;
        return NPA_OK;
    }
    if (conn->eof) {
        *state = NPA_NET_EOF;
        return NPA_OK;
    }
    if (conn->tls && npa_tls_has_pending(conn->tls)) {
        *state = NPA_NET_READY;
        return NPA_OK;
    }
    uint32_t rev = 0;
    npa_status rc = npa_plat_poll(ctx, conn->sock, NPA_WAIT_READ, timeout_ms, &rev);
    if (rc == NPA_CANCELLED)
        return NPA_CANCELLED;
    if (rc == NPA_EMPTY) {
        *state = NPA_NET_PENDING;
        return NPA_OK;
    }
    if (rc != NPA_OK || (rev & NPA_WAIT_ERR)) {
        conn->failed = true;
        *state = NPA_NET_FAILED;
        return NPA_OK;
    }
    if ((rev & NPA_WAIT_HUP) && !(rev & NPA_WAIT_READ)) {
        conn->eof = true;
        *state = NPA_NET_EOF;
        return NPA_OK;
    }
    *state = NPA_NET_READY;
    return NPA_OK;
}

static void conn_slot_drop(nopen_api_ctx_t *ctx, void *data)
{
    npa35_conn *c = data;
    if (!c)
        return;
    npa35_transport_close(ctx, c);
    free(c);
}

static npa_status open_conn_handle(nopen_api_ctx_t *ctx, npa_handle grant,
                                   uint32_t proto_bit, npa_net_peer peer,
                                   bool use_tls, bool is_udp,
                                   uint32_t timeout_ms, npa_handle *out)
{
    if (!ctx || !out || peer.port == 0)
        return NPA_INVALID;
    char norm_host[256];
    size_t norm_len = 0;
    bool host_is_ip = false;
    if (!npa35_normalize_host(peer.host, norm_host, &norm_len, &host_is_ip))
        return NPA_INVALID;

    npa35_conn *c = calloc(1, sizeof(*c));
    if (!c)
        return NPA_NOMEM;
    c->sock = NPA_INVALID_SOCK;
    npa_status rc = npa35_transport_open(ctx, grant, proto_bit, norm_host, peer.port,
                                         use_tls, is_udp, timeout_ms, c);
    if (rc != NPA_OK) {
        free(c);
        return rc;
    }
    rc = npa_insert_owned(ctx, NPA35_CONN_SLOT, c, conn_slot_drop, out);
    if (rc != NPA_OK)
        conn_slot_drop(ctx, c);
    return rc;
}

npa_status npa_net_tcp_connect(nopen_api_ctx_t *ctx, npa_handle grant,
                               npa_net_peer peer, bool use_tls,
                               uint32_t timeout_ms, npa_handle *out)
{
    uint32_t proto = use_tls ? NPA_NET_PROTO_TLS : NPA_NET_PROTO_TCP;
    return open_conn_handle(ctx, grant, proto, peer, use_tls, false, timeout_ms, out);
}

npa_status npa_net_udp_open(nopen_api_ctx_t *ctx, npa_handle grant,
                            npa_net_peer peer, npa_handle *out)
{
    return open_conn_handle(ctx, grant, NPA_NET_PROTO_UDP, peer, false, true, 0, out);
}

static npa35_conn *conn_for(nopen_api_ctx_t *ctx, npa_handle h)
{
    npa_slot *s = npa_slot_for(ctx, h);
    return (s && s->kind == NPA35_CONN_SLOT) ? (npa35_conn *)s->data : NULL;
}

npa_status npa_net_poll(nopen_api_ctx_t *ctx, npa_handle h,
                        uint32_t timeout_ms, npa_net_state *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa_slot *s = npa_slot_for(ctx, h);
    if (!s)
        return NPA_DENIED;
    if (s->kind == NPA35_CONN_SLOT)
        return npa35_transport_poll(ctx, (npa35_conn *)s->data, timeout_ms, out);
    if (s->kind == NPA35_API1_HTTP_SLOT)
        return npa35_api1_http_poll(ctx, h, timeout_ms, out);
    return NPA_DENIED;
}

npa_status npa_net_send(nopen_api_ctx_t *ctx, npa_handle h,
                        npa_span data, uint32_t timeout_ms, size_t *sent)
{
    if (!ctx || !npa_span_valid(data) || !sent)
        return NPA_INVALID;
    *sent = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa35_conn *c = conn_for(ctx, h);
    if (!c)
        return NPA_DENIED;
    if (c->tls)
        return npa_tls_write(ctx, c->tls, data.data, data.len, timeout_ms, sent);
    if (data.len == 0)
        return NPA_OK;

    uint64_t deadline = timeout_ms ? npa_plat_now_ms() + timeout_ms : 0;
    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        npa_status rc = npa_plat_send_nb(c->sock, data.data, data.len, sent);
        if (rc == NPA_OK)
            return NPA_OK;
        if (rc != NPA_EMPTY) {
            c->failed = true;
            return rc;
        }
        if (timeout_ms == 0)
            return NPA_EMPTY;
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline)
            return NPA_EMPTY;
        uint32_t rev = 0;
        rc = npa_plat_poll(ctx, c->sock, NPA_WAIT_WRITE, (uint32_t)(deadline - now), &rev);
        if (rc != NPA_OK)
            return rc;
        if (rev & NPA_WAIT_ERR) {
            c->failed = true;
            return NPA_IO;
        }
    }
}

npa_status npa_net_recv(nopen_api_ctx_t *ctx, npa_handle h,
                        char *buf, size_t cap, uint32_t timeout_ms, size_t *received)
{
    if (!ctx || !received || (!buf && cap))
        return NPA_INVALID;
    *received = 0;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa_slot *s = npa_slot_for(ctx, h);
    if (!s)
        return NPA_DENIED;
    if (s->kind == NPA35_API1_HTTP_SLOT)
        return npa35_api1_http_receive(ctx, h, buf, cap, received);
    if (s->kind != NPA35_CONN_SLOT)
        return NPA_DENIED;
    npa35_state *st = npa35_get_state(ctx);
    size_t max_r = st ? st->max_read_bytes : NPA_NET_DEFAULT_MAX_READ_BYTES;
    if (cap > max_r)
        return NPA_LIMIT;
    return npa35_transport_read_some(ctx, (npa35_conn *)s->data, buf, cap, timeout_ms, received);
}

npa_status npa_net_recv_buf(nopen_api_ctx_t *ctx, npa_handle conn,
                            size_t max_bytes, uint32_t timeout_ms, npa_buf *out)
{
    if (!ctx || !out || max_bytes == 0)
        return NPA_INVALID;
    npa35_state *st = npa35_get_state(ctx);
    size_t cap_limit = st ? st->max_read_bytes : NPA_NET_DEFAULT_MAX_READ_BYTES;
    if (max_bytes > cap_limit)
        return NPA_LIMIT;
    npa_buf tmp;
    npa_status rc = npa_alloc_buf(max_bytes, &tmp);
    if (rc != NPA_OK)
        return rc;
    size_t got = 0;
    rc = npa_net_recv(ctx, conn, tmp.data, max_bytes, timeout_ms, &got);
    if (rc != NPA_OK) {
        npa_buf_free(&tmp);
        return rc;
    }
    tmp.len = got;
    tmp.data[got] = '\0';
    *out = tmp;
    return NPA_OK;
}

npa_status npa_net_close(nopen_api_ctx_t *ctx, npa_handle handle)
{
    return npa_close(ctx, handle);
}

/* ---------------- API 1 Phase 2 VTable Implementation ---------------- */

static npa_status v1_open(nopen_api_ctx_t *ctx, npa_handle grant,
                          npa_net_protocol proto, npa_net_peer peer, npa_handle *out)
{
    if (proto == NPA_TCP)
        return npa_net_tcp_connect(ctx, grant, peer, false, 0, out);
    if (proto == NPA_UDP)
        return npa_net_udp_open(ctx, grant, peer, out);
    return NPA_INVALID;
}

static npa_status v1_send(nopen_api_ctx_t *ctx, npa_handle h, npa_span data, size_t *out)
{
    return npa_net_send(ctx, h, data, 0, out);
}

static npa_status v1_receive(nopen_api_ctx_t *ctx, npa_handle h, char *buf, size_t cap, size_t *out)
{
    return npa_net_recv(ctx, h, buf, cap, 0, out);
}

static const npa_net_api1 g_api1_vtable = {
    .byte_size = sizeof(npa_net_api1),
    .api_version = NOPEN_OS_API_VERSION,
    .open = v1_open,
    .http = npa35_api1_http_start,
    .http_response = npa35_api1_http_response,
    .poll = npa_net_poll,
    .send = v1_send,
    .receive = v1_receive,
    .close = npa_net_close,
};

const npa_net_api1 *npa_net_api1_vtable(void)
{
    return &g_api1_vtable;
}
