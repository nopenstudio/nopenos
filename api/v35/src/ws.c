#include "internal35.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define NPA_WS_MAX_FRAGMENTS 1024u
#define NPA_WS_MAX_CONSECUTIVE_PINGS 32u

typedef struct {
    npa35_conn conn;
    unsigned char *rx;
    size_t rx_pos;
    size_t rx_len;
    size_t rx_cap;
    npa_builder frag;
    unsigned frag_opcode;
    size_t frag_count;
    bool has_pending;
    npa_ws_event pending_event;
    npa_buf pending_payload;
    bool close_sent;
    bool closed;
    uint16_t close_code;
    size_t max_message_bytes;
} ws_obj;

static void ws_drop(nopen_api_ctx_t *ctx, void *data)
{
    ws_obj *ws = data;
    if (!ws)
        return;
    npa35_transport_close(ctx, &ws->conn);
    /* F6: Wipe WebSocket receive/fragment buffers before freeing. */
    npa35_wipe(ws->rx, ws->rx_cap);
    free(ws->rx);
    npa35_wipe(ws->frag.data, ws->frag.cap);
    free(ws->frag.data);
    npa35_buf_wipe_free(&ws->pending_payload);
    free(ws);
}

static ws_obj *ws_for(nopen_api_ctx_t *ctx, npa_handle h)
{
    npa_slot *s = npa_slot_for(ctx, h);
    return (s && s->kind == NPA35_WS_SLOT) ? (ws_obj *)s->data : NULL;
}

static npa_status ws_rx_ensure(nopen_api_ctx_t *ctx, ws_obj *ws, size_t need, uint64_t deadline_ms, bool has_deadline)
{
    while (ws->rx_len - ws->rx_pos < need) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        if (ws->rx_pos > 0) {
            size_t avail = ws->rx_len - ws->rx_pos;
            if (avail > 0)
                memmove(ws->rx, ws->rx + ws->rx_pos, avail);
            ws->rx_pos = 0;
            ws->rx_len = avail;
        }
        size_t want_cap = ws->rx_len + 16384u;
        if (want_cap < need)
            want_cap = need;
        if (want_cap > ws->rx_cap) {
            size_t ncap = ws->rx_cap ? ws->rx_cap * 2u : 16384u;
            if (ncap < want_cap)
                ncap = want_cap;
            if (ncap > ws->max_message_bytes + 65536u)
                ncap = ws->max_message_bytes + 65536u;
            if (ncap < need)
                return NPA_LIMIT;
            unsigned char *next = realloc(ws->rx, ncap);
            if (!next)
                return NPA_NOMEM;
            ws->rx = next;
            ws->rx_cap = ncap;
        }
        uint32_t rem = 0;
        if (has_deadline) {
            uint64_t now = npa_plat_now_ms();
            if (now >= deadline_ms)
                return NPA_EMPTY;
            rem = (uint32_t)(deadline_ms - now);
        }
        size_t got = 0;
        npa_status rc = npa35_transport_read_some(ctx, &ws->conn, ws->rx + ws->rx_len,
                                                  ws->rx_cap - ws->rx_len, rem, &got);
        if (rc != NPA_OK)
            return rc;
        if (got == 0) {
            ws->closed = true;
            return NPA_IO;
        }
        ws->rx_len += got;
    }
    return NPA_OK;
}

static npa_status ws_send_raw_frame(nopen_api_ctx_t *ctx, ws_obj *ws,
                                    unsigned opcode, const void *payload, size_t len,
                                    uint32_t timeout_ms, bool allow_zero_nonblock)
{
    if (opcode >= 0x8 && len > 125u)
        return NPA_RANGE;
    if (len > ws->max_message_bytes)
        return NPA_LIMIT;

    /* RFC 6455 §5.3: Every client-to-server frame MUST be masked with fresh CSPRNG key. */
    unsigned char mask[4];
    npa_status rc = npa_plat_random(ctx, mask, sizeof(mask));
    if (rc != NPA_OK)
        return rc;

    unsigned char hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = (unsigned char)(0x80u | (opcode & 0x0Fu));
    if (len <= 125u) {
        hdr[hlen++] = (unsigned char)(0x80u | len);
    } else if (len <= 65535u) {
        hdr[hlen++] = (unsigned char)(0x80u | 126u);
        hdr[hlen++] = (unsigned char)((len >> 8) & 0xFFu);
        hdr[hlen++] = (unsigned char)(len & 0xFFu);
    } else {
        uint64_t l64 = (uint64_t)len;
        hdr[hlen++] = (unsigned char)(0x80u | 127u);
        for (int i = 7; i >= 0; --i)
            hdr[hlen++] = (unsigned char)((l64 >> (i * 8)) & 0xFFu);
    }
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;

    bool has_deadline = !(allow_zero_nonblock && timeout_ms == 0);
    uint32_t eff_to = has_deadline ? (timeout_ms ? timeout_ms : NPA_NET_DEFAULT_TIMEOUT_MS) : 0;
    uint64_t deadline = has_deadline ? npa_plat_now_ms() + eff_to : 0;

    rc = npa35_transport_write_all(ctx, &ws->conn, hdr, hlen, eff_to);
    if (rc != NPA_OK) {
        npa35_wipe(mask, sizeof(mask));
        return rc;
    }

    const unsigned char *src = payload;
    unsigned char chunk[8192];
    size_t off = 0;
    while (off < len) {
        if (npa_cancelled(ctx)) {
            rc = NPA_CANCELLED;
            break;
        }
        uint32_t rem = 0;
        if (has_deadline) {
            uint64_t now = npa_plat_now_ms();
            if (now >= deadline) {
                rc = NPA_EMPTY;
                break;
            }
            rem = (uint32_t)(deadline - now);
        }
        size_t take = len - off;
        if (take > sizeof(chunk))
            take = sizeof(chunk);
        for (size_t i = 0; i < take; ++i)
            chunk[i] = (unsigned char)(src[off + i] ^ mask[(off + i) & 3u]);
        rc = npa35_transport_write_all(ctx, &ws->conn, chunk, take, rem);
        if (rc != NPA_OK)
            break;
        off += take;
    }
    npa35_wipe(chunk, sizeof(chunk));
    npa35_wipe(mask, sizeof(mask));
    return rc;
}

static bool token_list_has(npa_span val, npa_span tok)
{
    size_t pos = 0;
    while (pos < val.len) {
        while (pos < val.len && (val.data[pos] == ' ' || val.data[pos] == '\t' || val.data[pos] == ','))
            ++pos;
        size_t start = pos;
        while (pos < val.len && val.data[pos] != ',')
            ++pos;
        size_t end = pos;
        while (end > start && (val.data[end - 1] == ' ' || val.data[end - 1] == '\t'))
            --end;
        if (npa35_ascii_ieq((npa_span){val.data + start, end - start}, tok))
            return true;
    }
    return false;
}

npa_status npa_ws_connect(nopen_api_ctx_t *ctx, npa_handle grant,
                          npa_span url, npa_span extra_headers,
                          uint32_t timeout_ms, npa_handle *out)
{
    if (!ctx || !out || !npa_span_valid(url) || !npa_span_valid(extra_headers))
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa35_state *st = npa35_get_state(ctx);
    if (!st)
        return NPA_DENIED;
    npa_status rc = npa35_verify_grant(ctx, grant);
    if (rc != NPA_OK)
        return rc;

    npa35_url u = {0};
    rc = npa35_parse_url(url, true, &u);
    if (rc != NPA_OK)
        return rc;

    /* F8: Single absolute deadline across DNS + TCP + TLS + WS handshake. */
    uint32_t eff_to = timeout_ms ? timeout_ms : st->default_timeout_ms;
    uint64_t deadline = npa_plat_now_ms() + eff_to;

    unsigned char raw_key[16];
    rc = npa_plat_random(ctx, raw_key, sizeof(raw_key));
    if (rc != NPA_OK) {
        npa35_url_free(&u);
        return rc;
    }
    npa_buf ws_key = {0};
    rc = npa_base64_encode((npa_span){(const char *)raw_key, sizeof(raw_key)}, &ws_key);
    npa35_wipe(raw_key, sizeof(raw_key));
    if (rc != NPA_OK) {
        npa35_url_free(&u);
        return rc;
    }

    char accept_in[128];
    size_t guid_len = strlen(WS_GUID);
    memcpy(accept_in, ws_key.data, ws_key.len);
    memcpy(accept_in + ws_key.len, WS_GUID, guid_len);
    unsigned char sha1_digest[20];
    npa35_sha1((const unsigned char *)accept_in, ws_key.len + guid_len, sha1_digest);
    npa35_wipe(accept_in, sizeof(accept_in));
    npa_buf expected_accept = {0};
    rc = npa_base64_encode((npa_span){(const char *)sha1_digest, sizeof(sha1_digest)}, &expected_accept);
    npa35_wipe(sha1_digest, sizeof(sha1_digest));
    if (rc != NPA_OK) {
        npa35_buf_wipe_free(&ws_key);
        npa35_url_free(&u);
        return rc;
    }

    npa_builder req = {0};
    rc = npa_add(&req, "GET ", 4, st->max_header_bytes);
    if (rc == NPA_OK) rc = npa_add(&req, u.target, strlen(u.target), st->max_header_bytes);
    if (rc == NPA_OK) rc = npa_add(&req, " HTTP/1.1\r\nHost: ", 17, st->max_header_bytes);
    bool is_v6 = strchr(u.host, ':') != NULL;
    if (rc == NPA_OK && is_v6) rc = npa_add(&req, "[", 1, st->max_header_bytes);
    if (rc == NPA_OK) rc = npa_add(&req, u.host, strlen(u.host), st->max_header_bytes);
    if (rc == NPA_OK && is_v6) rc = npa_add(&req, "]", 1, st->max_header_bytes);
    uint16_t def_port = u.is_tls ? 443 : 80;
    if (rc == NPA_OK && u.port != def_port) {
        char pb[16];
        int pn = snprintf(pb, sizeof(pb), ":%u", (unsigned)u.port);
        rc = npa_add(&req, pb, (size_t)pn, st->max_header_bytes);
    }
    if (rc == NPA_OK) rc = npa_add(&req, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ", 62, st->max_header_bytes);
    if (rc == NPA_OK) rc = npa_add(&req, ws_key.data, ws_key.len, st->max_header_bytes);
    if (rc == NPA_OK) rc = npa_add(&req, "\r\nSec-WebSocket-Version: 13\r\n", 29, st->max_header_bytes);

    size_t hpos = 0;
    while (rc == NPA_OK && hpos < extra_headers.len) {
        size_t hend = hpos;
        while (hend < extra_headers.len && extra_headers.data[hend] != '\n')
            ++hend;
        size_t llen = hend - hpos;
        if (llen > 0 && extra_headers.data[hpos + llen - 1] == '\r')
            --llen;
        if (llen > 0) {
            const char *line = extra_headers.data + hpos;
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
            if (!npa35_header_safe(k, true) || !npa35_header_safe(v, false) ||
                npa35_ascii_ieq(k, NPA_LITERAL("Host")) ||
                npa35_ascii_ieq(k, NPA_LITERAL("Upgrade")) ||
                npa35_ascii_ieq(k, NPA_LITERAL("Connection")) ||
                npa35_ascii_ieq(k, NPA_LITERAL("Sec-WebSocket-Key")) ||
                npa35_ascii_ieq(k, NPA_LITERAL("Sec-WebSocket-Version"))) {
                rc = NPA_INVALID;
                break;
            }
            rc = npa_add(&req, k.data, k.len, st->max_header_bytes);
            if (rc == NPA_OK) rc = npa_add(&req, ": ", 2, st->max_header_bytes);
            if (rc == NPA_OK) rc = npa_add(&req, v.data, v.len, st->max_header_bytes);
            if (rc == NPA_OK) rc = npa_add(&req, "\r\n", 2, st->max_header_bytes);
        }
        hpos = hend < extra_headers.len ? hend + 1u : extra_headers.len;
    }
    if (rc == NPA_OK)
        rc = npa_add(&req, "\r\n", 2, st->max_header_bytes);

    ws_obj *ws = NULL;
    if (rc == NPA_OK) {
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline) {
            rc = NPA_EMPTY;
        } else {
            ws = calloc(1, sizeof(*ws));
            if (!ws) {
                rc = NPA_NOMEM;
            } else {
                ws->conn.sock = NPA_INVALID_SOCK;
                ws->max_message_bytes = st->max_ws_message_bytes;
                uint32_t proto = u.is_tls ? NPA_NET_PROTO_WSS : NPA_NET_PROTO_WS;
                rc = npa35_transport_open(ctx, grant, proto, u.host, u.port,
                                          u.is_tls, false, (uint32_t)(deadline - now), &ws->conn);
            }
        }
    }

    if (rc == NPA_OK) {
        uint64_t now = npa_plat_now_ms();
        if (now >= deadline)
            rc = NPA_EMPTY;
        else
            rc = npa35_transport_write_all(ctx, &ws->conn, req.data, req.len, (uint32_t)(deadline - now));
    }

    size_t hdr_end = 0;
    bool found_end = false;
    while (rc == NPA_OK && !found_end) {
        if (ws->rx_len > st->max_header_bytes) {
            rc = NPA_LIMIT;
            break;
        }
        rc = ws_rx_ensure(ctx, ws, ws->rx_len + 1u, deadline, true);
        if (rc != NPA_OK)
            break;
        for (size_t i = 0; i + 3 < ws->rx_len; ++i) {
            if (ws->rx[i] == '\r' && ws->rx[i + 1] == '\n' &&
                ws->rx[i + 2] == '\r' && ws->rx[i + 3] == '\n') {
                hdr_end = i + 4u;
                found_end = true;
                break;
            }
        }
    }

    if (rc == NPA_OK) {
        const char *resp = (const char *)ws->rx;
        const char *crlf = memchr(resp, '\n', hdr_end);
        size_t slen = crlf ? (size_t)(crlf - resp) : 0;
        /* F7: Require exact "HTTP/1.1 101 " status code delimiter. */
        if (!crlf || slen < 13 || memcmp(resp, "HTTP/1.1 101 ", 13) != 0) {
            rc = NPA_IO;
        } else {
            size_t off = slen + 1u;
            npa_span hdrs = {resp + off, hdr_end - off};
            npa_span upg = {0}, con = {0}, acc = {0};
            /* F7: Constant-time Sec-WebSocket-Accept comparison. */
            if (npa35_header_find(hdrs, NPA_LITERAL("Upgrade"), &upg) != NPA_OK ||
                !npa35_ascii_ieq(upg, NPA_LITERAL("websocket")) ||
                npa35_header_find(hdrs, NPA_LITERAL("Connection"), &con) != NPA_OK ||
                !token_list_has(con, NPA_LITERAL("upgrade")) ||
                npa35_header_find(hdrs, NPA_LITERAL("Sec-WebSocket-Accept"), &acc) != NPA_OK ||
                !npa2_constant_equal(acc, (npa_span){expected_accept.data, expected_accept.len})) {
                rc = NPA_DENIED;
            } else {
                ws->rx_pos = hdr_end;
            }
        }
    }

    /* F6: Wipe upgrade request buffer (may contain Authorization) and WS key before freeing. */
    npa35_wipe(req.data, req.cap);
    free(req.data);
    npa35_buf_wipe_free(&ws_key);
    npa35_buf_wipe_free(&expected_accept);
    npa35_url_free(&u);

    if (rc != NPA_OK) {
        ws_drop(ctx, ws);
        return rc;
    }

    rc = npa_insert_owned(ctx, NPA35_WS_SLOT, ws, ws_drop, out);
    if (rc != NPA_OK)
        ws_drop(ctx, ws);
    return rc;
}

npa_status npa_ws_send(nopen_api_ctx_t *ctx, npa_handle h,
                       bool binary, npa_span payload, uint32_t timeout_ms)
{
    if (!ctx || !npa_span_valid(payload))
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    ws_obj *ws = ws_for(ctx, h);
    if (!ws)
        return NPA_DENIED;
    if (ws->closed || ws->close_sent)
        return NPA_IO;
    return ws_send_raw_frame(ctx, ws, binary ? 0x2u : 0x1u, payload.data, payload.len, timeout_ms, false);
}

npa_status npa_ws_ping(nopen_api_ctx_t *ctx, npa_handle h,
                       npa_span payload, uint32_t timeout_ms)
{
    if (!ctx || !npa_span_valid(payload))
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    ws_obj *ws = ws_for(ctx, h);
    if (!ws)
        return NPA_DENIED;
    if (ws->closed || ws->close_sent)
        return NPA_IO;
    return ws_send_raw_frame(ctx, ws, 0x9u, payload.data, payload.len, timeout_ms, false);
}

static npa_status ws_read_next(nopen_api_ctx_t *ctx, ws_obj *ws, uint32_t timeout_ms,
                               npa_ws_event *event_out, npa_buf *payload_out)
{
    if (ws->has_pending) {
        *event_out = ws->pending_event;
        *payload_out = ws->pending_payload;
        ws->pending_payload = (npa_buf){0};
        ws->has_pending = false;
        return NPA_OK;
    }
    if (ws->closed) {
        *event_out = NPA_WS_EVENT_CLOSED;
        return npa_alloc_buf(0, payload_out);
    }

    bool has_deadline = timeout_ms > 0;
    uint64_t deadline = has_deadline ? npa_plat_now_ms() + timeout_ms : 0;
    unsigned ping_count = 0;

    for (;;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;

        npa_status rc = ws_rx_ensure(ctx, ws, 2u, deadline, has_deadline);
        if (rc == NPA_EMPTY) {
            *event_out = NPA_WS_EVENT_TIMEOUT;
            return NPA_EMPTY;
        }
        if (rc != NPA_OK)
            return rc;

        unsigned char b0 = ws->rx[ws->rx_pos];
        unsigned char b1 = ws->rx[ws->rx_pos + 1];
        bool fin = (b0 & 0x80u) != 0;
        unsigned rsv = (b0 >> 4) & 0x07u;
        unsigned opcode = b0 & 0x0Fu;
        bool masked = (b1 & 0x80u) != 0;
        uint64_t plen = b1 & 0x7Fu;

        if (rsv != 0 || masked)
            return NPA_IO;

        size_t hdr_len = 2u;
        if (plen == 126u)
            hdr_len += 2u;
        else if (plen == 127u)
            hdr_len += 8u;

        rc = ws_rx_ensure(ctx, ws, hdr_len, deadline, has_deadline);
        if (rc == NPA_EMPTY) {
            *event_out = NPA_WS_EVENT_TIMEOUT;
            return NPA_EMPTY;
        }
        if (rc != NPA_OK)
            return rc;

        if (plen == 126u) {
            plen = ((uint64_t)ws->rx[ws->rx_pos + 2] << 8) |
                   (uint64_t)ws->rx[ws->rx_pos + 3];
        } else if (plen == 127u) {
            plen = 0;
            for (size_t i = 0; i < 8; ++i)
                plen = (plen << 8) | (uint64_t)ws->rx[ws->rx_pos + 2 + i];
            if (plen & (UINT64_C(1) << 63))
                return NPA_IO;
        }

        if (opcode >= 0x8u && (!fin || plen > 125u))
            return NPA_IO;
        if (plen > ws->max_message_bytes)
            return NPA_LIMIT;

        rc = ws_rx_ensure(ctx, ws, hdr_len + (size_t)plen, deadline, has_deadline);
        if (rc == NPA_EMPTY) {
            *event_out = NPA_WS_EVENT_TIMEOUT;
            return NPA_EMPTY;
        }
        if (rc != NPA_OK)
            return rc;

        const unsigned char *frame_data = ws->rx + ws->rx_pos + hdr_len;
        size_t frame_len = (size_t)plen;
        ws->rx_pos += hdr_len + frame_len;

        if (opcode == 0x9u) {
            /* F7: Cap consecutive pings per receive call and keep timeout_ms=0 non-blocking. */
            if (++ping_count > NPA_WS_MAX_CONSECUTIVE_PINGS)
                return NPA_LIMIT;
            uint32_t rem = 0;
            if (has_deadline) {
                uint64_t now = npa_plat_now_ms();
                if (now >= deadline) {
                    *event_out = NPA_WS_EVENT_TIMEOUT;
                    return NPA_EMPTY;
                }
                rem = (uint32_t)(deadline - now);
            }
            rc = ws_send_raw_frame(ctx, ws, 0xAu, frame_data, frame_len, rem, !has_deadline);
            if (rc == NPA_EMPTY && !has_deadline) {
                *event_out = NPA_WS_EVENT_TIMEOUT;
                return NPA_EMPTY;
            }
            if (rc != NPA_OK)
                return rc;
            continue;
        }

        if (opcode == 0xAu) {
            rc = npa_alloc_buf(frame_len, payload_out);
            if (rc != NPA_OK)
                return rc;
            if (frame_len)
                memcpy(payload_out->data, frame_data, frame_len);
            *event_out = NPA_WS_EVENT_PONG;
            return NPA_OK;
        }

        if (opcode == 0x8u) {
            /* F7: RFC 6455 §5.5.1 forbids 1-byte Close payload. */
            if (frame_len == 1u)
                return NPA_IO;
            uint16_t code = 1005u;
            npa_span reason = {0};
            if (frame_len >= 2u) {
                code = (uint16_t)(((unsigned)frame_data[0] << 8) | frame_data[1]);
                reason = (npa_span){(const char *)frame_data + 2, frame_len - 2u};
            }
            ws->close_code = code;
            ws->closed = true;
            if (!ws->close_sent) {
                unsigned char reply[2] = {(unsigned char)(code >> 8), (unsigned char)(code & 0xFFu)};
                uint32_t creply_to = has_deadline ? 1000u : 0u;
                (void)ws_send_raw_frame(ctx, ws, 0x8u, frame_len >= 2u ? reply : NULL,
                                        frame_len >= 2u ? 2u : 0u, creply_to, !has_deadline);
                ws->close_sent = true;
            }
            rc = npa_alloc_buf(reason.len, payload_out);
            if (rc != NPA_OK)
                return rc;
            if (reason.len)
                memcpy(payload_out->data, reason.data, reason.len);
            *event_out = NPA_WS_EVENT_CLOSED;
            return NPA_OK;
        }

        if (opcode == 0x1u || opcode == 0x2u) {
            if (ws->frag_opcode != 0)
                return NPA_IO;
            if (fin) {
                rc = npa_alloc_buf(frame_len, payload_out);
                if (rc != NPA_OK)
                    return rc;
                if (frame_len)
                    memcpy(payload_out->data, frame_data, frame_len);
                *event_out = opcode == 0x2u ? NPA_WS_EVENT_BINARY : NPA_WS_EVENT_TEXT;
                return NPA_OK;
            }
            ws->frag_opcode = opcode;
            ws->frag_count = 1u;
            ws->frag.len = 0;
            rc = npa_add(&ws->frag, (const char *)frame_data, frame_len, ws->max_message_bytes);
            if (rc != NPA_OK)
                return rc;
            continue;
        }

        if (opcode == 0x0u) {
            if (ws->frag_opcode == 0)
                return NPA_IO;
            /* F7: Reject 0-byte / excessive fragmentation bombs. */
            if (++ws->frag_count > NPA_WS_MAX_FRAGMENTS)
                return NPA_LIMIT;
            rc = npa_add(&ws->frag, (const char *)frame_data, frame_len, ws->max_message_bytes);
            if (rc != NPA_OK)
                return rc;
            if (fin) {
                unsigned orig = ws->frag_opcode;
                ws->frag_opcode = 0;
                ws->frag_count = 0;
                rc = npa_finish(&ws->frag, payload_out);
                if (rc != NPA_OK)
                    return rc;
                *event_out = orig == 0x2u ? NPA_WS_EVENT_BINARY : NPA_WS_EVENT_TEXT;
                return NPA_OK;
            }
            continue;
        }

        return NPA_IO;
    }
}

npa_status npa_ws_poll(nopen_api_ctx_t *ctx, npa_handle h,
                       uint32_t timeout_ms, npa_ws_event *event_out)
{
    if (!ctx || !event_out)
        return NPA_INVALID;
    *event_out = NPA_WS_EVENT_TIMEOUT;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    ws_obj *ws = ws_for(ctx, h);
    if (!ws)
        return NPA_DENIED;
    if (ws->has_pending) {
        *event_out = ws->pending_event;
        return NPA_OK;
    }
    if (ws->closed) {
        *event_out = NPA_WS_EVENT_CLOSED;
        return NPA_OK;
    }

    npa_ws_event ev = NPA_WS_EVENT_TIMEOUT;
    npa_buf payload = {0};
    npa_status rc = ws_read_next(ctx, ws, timeout_ms, &ev, &payload);
    if (rc == NPA_EMPTY) {
        *event_out = NPA_WS_EVENT_TIMEOUT;
        return NPA_OK;
    }
    if (rc == NPA_IO && ws->closed) {
        npa35_buf_wipe_free(&payload);
        *event_out = NPA_WS_EVENT_CLOSED;
        return NPA_OK;
    }
    if (rc != NPA_OK) {
        npa35_buf_wipe_free(&payload);
        return rc;
    }
    ws->has_pending = true;
    ws->pending_event = ev;
    ws->pending_payload = payload;
    *event_out = ev;
    return NPA_OK;
}

npa_status npa_ws_recv(nopen_api_ctx_t *ctx, npa_handle h,
                       uint32_t timeout_ms, npa_ws_event *event_out, npa_buf *payload_out)
{
    if (!ctx || !event_out || !payload_out)
        return NPA_INVALID;
    *event_out = NPA_WS_EVENT_TIMEOUT;
    *payload_out = (npa_buf){0};
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    ws_obj *ws = ws_for(ctx, h);
    if (!ws)
        return NPA_DENIED;
    return ws_read_next(ctx, ws, timeout_ms, event_out, payload_out);
}

npa_status npa_ws_close_code(nopen_api_ctx_t *ctx, npa_handle h, uint16_t *code_out)
{
    if (!ctx || !code_out)
        return NPA_INVALID;
    ws_obj *ws = ws_for(ctx, h);
    if (!ws)
        return NPA_DENIED;
    *code_out = ws->close_code;
    return NPA_OK;
}

npa_status npa_ws_close(nopen_api_ctx_t *ctx, npa_handle h,
                        uint16_t code, npa_span reason, uint32_t timeout_ms)
{
    if (!ctx || !npa_span_valid(reason) || reason.len > 123u)
        return NPA_INVALID;
    ws_obj *ws = ws_for(ctx, h);
    if (!ws)
        return NPA_DENIED;
    if (!ws->close_sent && !ws->closed && !npa_cancelled(ctx)) {
        unsigned char payload[125];
        size_t plen = 0;
        if (code != 0) {
            payload[0] = (unsigned char)(code >> 8);
            payload[1] = (unsigned char)(code & 0xFFu);
            plen = 2u;
            if (reason.len) {
                memcpy(payload + 2, reason.data, reason.len);
                plen += reason.len;
            }
        }
        uint32_t eff_to = timeout_ms ? timeout_ms : 2000u;
        (void)ws_send_raw_frame(ctx, ws, 0x8u, payload, plen, eff_to, false);
        ws->close_sent = true;

        uint64_t deadline = npa_plat_now_ms() + (eff_to > 1000u ? 1000u : eff_to);
        while (!ws->closed && !npa_cancelled(ctx)) {
            uint64_t now = npa_plat_now_ms();
            if (now >= deadline)
                break;
            npa_ws_event ev = NPA_WS_EVENT_TIMEOUT;
            npa_buf tmp = {0};
            npa_status rc = ws_read_next(ctx, ws, (uint32_t)(deadline - now), &ev, &tmp);
            npa35_buf_wipe_free(&tmp);
            if (rc != NPA_OK || ev == NPA_WS_EVENT_CLOSED)
                break;
        }
    }
    return npa_close(ctx, h);
}
