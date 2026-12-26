#include "internal35.h"
#include "nopen_script_api35.h"
#include "napp_native.h"
#include "nopen_native_context.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    OP_net_open,
    OP_tcp_connect,
    OP_tls_connect,
    OP_net_send_text,
    OP_net_send_bytes,
    OP_net_recv_text,
    OP_net_recv_bytes,
    OP_net_poll,
    OP_udp_open,
    OP_close,
    OP_http_new,
    OP_http_header,
    OP_http_body_text,
    OP_http_body_bytes,
    OP_http_timeout,
    OP_http_send,
    OP_http_status,
    OP_http_resp_header,
    OP_http_resp_headers,
    OP_http_resp_body_text,
    OP_http_resp_body_bytes,
    OP_http_url_encode,
    OP_ws_connect,
    OP_ws_send_text,
    OP_ws_send_bytes,
    OP_ws_ping,
    OP_ws_poll,
    OP_ws_recv_text,
    OP_ws_recv_bytes,
    OP_ws_close_code,
    OP_ws_close
} operation;

typedef struct {
    uint64_t bits;
    npa_span text;
} argument;

typedef enum { RES_NONE, RES_INT, RES_TEXT, RES_BUF } result_kind;

typedef struct {
    result_kind kind;
    uint64_t bits;
    npa_span text;
    npa_buf buffer;
} result;

typedef struct {
    nopen_api_ctx_t *ctx;
    np_context *vm;
    const np_api_v1 *api;
    const np_call_v1 *call;
} invocation;

static np_status vm_status(npa_status status)
{
    static const np_status table[] = {
        NP_OK, NP_E_TYPE, NP_E_RANGE, NP_E_RESOURCE, NP_E_PERMISSION,
        NP_E_NOT_FOUND, NP_E_NATIVE, NP_E_STOP, NP_E_RESOURCE, NP_E_EMPTY
    };
    return (unsigned)status < sizeof(table) / sizeof(*table) ? table[status] : NP_E_NATIVE;
}

static np_status read_arg(const invocation *inv, np_token tok, char type, argument *out)
{
    if (type == 'P')
        return NP_OK;
    if (type == 'T') {
        const uint8_t *data;
        uint64_t len;
        np_status st = inv->api->text(inv->vm, tok, &data, &len);
        if (st == NP_OK && len <= NPA_MAX_BYTES)
            out->text = (npa_span){(const char *)data, (size_t)len};
        else if (st == NP_OK)
            st = NP_E_RESOURCE;
        return st;
    }
    uint32_t tag;
    np_status st = inv->api->inspect(inv->vm, tok, &tag, &out->bits);
    if (st == NP_OK && tag != NP_TAG_INT)
        return NP_E_TYPE;
    return st;
}

static bool u16_fits(uint64_t v) { return v <= 65535u; }
static bool u32_fits(uint64_t v) { return v <= UINT32_MAX; }
static bool size_fits(uint64_t v) { return v <= SIZE_MAX && v <= INT64_MAX; }

static npa_status operate(const invocation *inv, operation op, const argument a[], result *r)
{
    nopen_api_ctx_t *ctx = inv->ctx;
    switch (op) {
    case OP_net_open:
        if (!nopen_native_policy(inv->vm, inv->call->explicit_args[0], "os", "ag", NP_ROLE_READ))
            return NPA_DENIED;
        r->kind = RES_INT;
        return npa_open(ctx, NPA_NETWORK, &r->bits);

    case OP_tcp_connect:
    case OP_tls_connect:
        if (!u16_fits(a[2].bits) || !u32_fits(a[3].bits))
            return NPA_RANGE;
        r->kind = RES_INT;
        return npa_net_tcp_connect(ctx, a[0].bits, (npa_net_peer){a[1].text, (uint16_t)a[2].bits},
                                   op == OP_tls_connect, (uint32_t)a[3].bits, &r->bits);

    case OP_udp_open:
        if (!u16_fits(a[2].bits))
            return NPA_RANGE;
        r->kind = RES_INT;
        return npa_net_udp_open(ctx, a[0].bits, (npa_net_peer){a[1].text, (uint16_t)a[2].bits}, &r->bits);

    case OP_net_send_text: {
        size_t sent = 0;
        npa_status rc = npa_net_send(ctx, a[0].bits, a[1].text, NPA_NET_DEFAULT_TIMEOUT_MS, &sent);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            r->bits = sent;
        }
        return rc;
    }

    case OP_net_send_bytes: {
        npa_span view;
        npa_status rc = npa2_bytes_view(ctx, a[1].bits, &view);
        if (rc != NPA_OK)
            return rc;
        size_t sent = 0;
        rc = npa_net_send(ctx, a[0].bits, view, NPA_NET_DEFAULT_TIMEOUT_MS, &sent);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            r->bits = sent;
        }
        return rc;
    }

    case OP_net_recv_text:
        if (!size_fits(a[1].bits) || !u32_fits(a[2].bits))
            return NPA_RANGE;
        r->kind = RES_BUF;
        return npa_net_recv_buf(ctx, a[0].bits, (size_t)a[1].bits, (uint32_t)a[2].bits, &r->buffer);

    case OP_net_recv_bytes: {
        if (!size_fits(a[1].bits) || !u32_fits(a[2].bits))
            return NPA_RANGE;
        npa_buf tmp = {0};
        npa_status rc = npa_net_recv_buf(ctx, a[0].bits, (size_t)a[1].bits, (uint32_t)a[2].bits, &tmp);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            rc = npa2_bytes_from(ctx, (npa_span){tmp.data, tmp.len}, &r->bits);
        }
        npa_buf_free(&tmp);
        return rc;
    }

    case OP_net_poll: {
        if (!u32_fits(a[1].bits))
            return NPA_RANGE;
        npa_net_state st = NPA_NET_PENDING;
        npa_status rc = npa_net_poll(ctx, a[0].bits, (uint32_t)a[1].bits, &st);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            r->bits = (uint64_t)st;
        }
        return rc;
    }

    case OP_close:
        r->kind = RES_NONE;
        return npa_net_close(ctx, a[0].bits);

    case OP_http_new:
        r->kind = RES_INT;
        return npa_http_request_new(ctx, a[0].bits, a[1].text, a[2].text, &r->bits);

    case OP_http_header:
        r->kind = RES_NONE;
        return npa_http_request_header(ctx, a[0].bits, a[1].text, a[2].text);

    case OP_http_body_text:
        r->kind = RES_NONE;
        return npa_http_request_body(ctx, a[0].bits, a[1].text);

    case OP_http_body_bytes: {
        npa_span view;
        npa_status rc = npa2_bytes_view(ctx, a[1].bits, &view);
        if (rc != NPA_OK)
            return rc;
        r->kind = RES_NONE;
        return npa_http_request_body(ctx, a[0].bits, view);
    }

    case OP_http_timeout:
        if (!u32_fits(a[1].bits))
            return NPA_RANGE;
        r->kind = RES_NONE;
        return npa_http_request_timeout(ctx, a[0].bits, (uint32_t)a[1].bits);

    case OP_http_send:
        r->kind = RES_INT;
        return npa_http_request_send(ctx, a[0].bits, &r->bits);

    case OP_http_status: {
        unsigned code = 0;
        npa_status rc = npa_http_response_status(ctx, a[0].bits, &code);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            r->bits = code;
        }
        return rc;
    }

    case OP_http_resp_header:
        r->kind = RES_BUF;
        return npa_http_response_header(ctx, a[0].bits, a[1].text, &r->buffer);

    case OP_http_resp_headers:
        r->kind = RES_TEXT;
        return npa_http_response_headers_raw(ctx, a[0].bits, &r->text);

    case OP_http_resp_body_text:
        r->kind = RES_TEXT;
        return npa_http_response_body(ctx, a[0].bits, &r->text);

    case OP_http_resp_body_bytes: {
        npa_span body = {0};
        npa_status rc = npa_http_response_body(ctx, a[0].bits, &body);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            rc = npa2_bytes_from(ctx, body, &r->bits);
        }
        return rc;
    }

    case OP_http_url_encode:
        r->kind = RES_BUF;
        return npa_http_url_encode(ctx, a[0].text, &r->buffer);

    case OP_ws_connect:
        if (!u32_fits(a[3].bits))
            return NPA_RANGE;
        r->kind = RES_INT;
        return npa_ws_connect(ctx, a[0].bits, a[1].text, a[2].text, (uint32_t)a[3].bits, &r->bits);

    case OP_ws_send_text:
        r->kind = RES_NONE;
        return npa_ws_send(ctx, a[0].bits, false, a[1].text, NPA_NET_DEFAULT_TIMEOUT_MS);

    case OP_ws_send_bytes: {
        npa_span view;
        npa_status rc = npa2_bytes_view(ctx, a[1].bits, &view);
        if (rc != NPA_OK)
            return rc;
        r->kind = RES_NONE;
        return npa_ws_send(ctx, a[0].bits, true, view, NPA_NET_DEFAULT_TIMEOUT_MS);
    }

    case OP_ws_ping:
        r->kind = RES_NONE;
        return npa_ws_ping(ctx, a[0].bits, a[1].text, NPA_NET_DEFAULT_TIMEOUT_MS);

    case OP_ws_poll: {
        if (!u32_fits(a[1].bits))
            return NPA_RANGE;
        npa_ws_event ev = NPA_WS_EVENT_TIMEOUT;
        npa_status rc = npa_ws_poll(ctx, a[0].bits, (uint32_t)a[1].bits, &ev);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            r->bits = (uint64_t)ev;
        }
        return rc;
    }

    case OP_ws_recv_text:
    case OP_ws_recv_bytes: {
        if (!u32_fits(a[1].bits))
            return NPA_RANGE;
        uint32_t to = (uint32_t)a[1].bits;
        uint64_t deadline = to ? npa_plat_now_ms() + to : 0;
        for (;;) {
            uint32_t rem = 0;
            if (to) {
                uint64_t now = npa_plat_now_ms();
                if (now >= deadline)
                    return NPA_EMPTY;
                rem = (uint32_t)(deadline - now);
            }
            npa_ws_event ev = NPA_WS_EVENT_TIMEOUT;
            npa_buf payload = {0};
            npa_status rc = npa_ws_recv(ctx, a[0].bits, rem, &ev, &payload);
            if (rc != NPA_OK) {
                npa_buf_free(&payload);
                return rc;
            }
            if (ev == NPA_WS_EVENT_PONG && op == OP_ws_recv_text) {
                /* Skip unsolicited/heartbeat Pong when caller directly awaits next text message. */
                npa_buf_free(&payload);
                if (to == 0)
                    return NPA_EMPTY;
                continue;
            }
            if (ev == NPA_WS_EVENT_CLOSED) {
                npa_buf_free(&payload);
                return NPA_EMPTY;
            }
            if (op == OP_ws_recv_text) {
                r->kind = RES_BUF;
                r->buffer = payload;
                return NPA_OK;
            }
            r->kind = RES_INT;
            rc = npa2_bytes_from(ctx, (npa_span){payload.data, payload.len}, &r->bits);
            npa_buf_free(&payload);
            return rc;
        }
    }

    case OP_ws_close_code: {
        uint16_t code = 0;
        npa_status rc = npa_ws_close_code(ctx, a[0].bits, &code);
        if (rc == NPA_OK) {
            r->kind = RES_INT;
            r->bits = code;
        }
        return rc;
    }

    case OP_ws_close:
        if (!u16_fits(a[1].bits))
            return NPA_RANGE;
        r->kind = RES_NONE;
        return npa_ws_close(ctx, a[0].bits, (uint16_t)a[1].bits, a[2].text, 2000u);
    }
    return NPA_INVALID;
}

static np_status bridge(np_context *vm, const np_api_v1 *api, const np_call_v1 *call,
                        operation op, const char *types)
{
    invocation inv = {nopen_native_host_data(vm), vm, api, call};
    if (!inv.ctx)
        return NP_E_PERMISSION;
    if (npa_cancelled(inv.ctx))
        return NP_E_STOP;
    size_t count = strlen(types);
    if (!call || count > 4 || call->explicit_count != count)
        return NP_E_ARITY;
    argument args[4] = {0};
    result out = {0};
    np_status status = NP_OK;
    for (size_t i = 0; status == NP_OK && i < count; ++i)
        status = read_arg(&inv, call->explicit_args[i], types[i], &args[i]);
    if (status == NP_OK)
        status = vm_status(operate(&inv, op, args, &out));
    if (status == NP_OK && out.kind != RES_NONE) {
        np_token converted;
        if (out.kind == RES_INT) {
            status = api->scalar(vm, NP_TAG_INT, out.bits, &converted);
        } else {
            npa_span text = out.kind == RES_TEXT ? out.text : (npa_span){out.buffer.data, out.buffer.len};
            status = api->make_text(vm, (const uint8_t *)text.data, text.len, &converted);
        }
        if (status == NP_OK)
            status = api->emit(vm, converted);
    }
    npa_buf_free(&out.buffer);
    return status;
}

struct npa_module { const char *provider; const np_module_v1 *module; };

#include "api35_modules.inc"

const np_module_v1 *npa35_script_module(const char *name)
{
    if (name) {
        for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
            if (!strcmp(modules[i].provider, name))
                return modules[i].module;
        }
    }
    return NULL;
}

static bool cancelled(void *runtime) { return nopen_embed_cancel_pending(runtime); }

bool npa35_script_register(nopen_api_ctx_t *ctx, nopen_runtime_t *runtime)
{
    if (!ctx || !runtime || (ctx->cancel_user && ctx->cancel_user != runtime))
        return false;
    for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
        if (!nopen_embed_register_native(runtime, modules[i].provider, modules[i].module, ctx))
            return false;
    }
    ctx->cancel_user = runtime;
    ctx->cancel_probe = cancelled;
    return true;
}
