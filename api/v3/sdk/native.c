#include "nopen_os_api3.h"
#include "napp_native.h"
#include "nopen_native_context.h"
#include <string.h>
#include <stdlib.h>
typedef enum { OP_start, OP_send, OP_receive, OP_result, OP_stop, OP_status,
    OP_timer, OP_interval, OP_event, OP_cancel, OP_sleep, OP_count, OP_topology, OP_pin, OP_unpin } operation;
static np_status status_code(npa_status s) {
    const np_status map[] = {NP_OK, NP_E_TYPE, NP_E_RANGE, NP_E_RESOURCE, NP_E_PERMISSION,
        NP_E_NOT_FOUND, NP_E_NATIVE, NP_E_STOP, NP_E_RESOURCE, NP_E_EMPTY};
    return (unsigned)s < sizeof(map)/sizeof(*map) ? map[s] : NP_E_NATIVE;
}
static np_status value_token(np_context *vm, const np_api_v1 *api, npa_value v, np_token *out) {
    if (v.tag == NPA_INT) return api->scalar(vm, NP_TAG_INT, (uint64_t)v.as.integer, out);
    if (v.tag == NPA_TEXT) {
        npa_span t = npa_string_view(v); return api->make_text(vm, (const uint8_t *)t.data, t.len, out);
    }
    if (v.tag != NPA_LIST || npa_count(v) > 65535) return NP_E_TYPE;
    uint32_t n = (uint32_t)npa_count(v);
    np_token *children = n ? malloc(n * sizeof(*children)) : NULL;
    if (n && !children) return NP_E_RESOURCE;
    np_status status = NP_OK;
    for (uint32_t i = 0; i < n && status == NP_OK; ++i) {
        npa_value item = {0};
        if (npa_at(v, i, &item) != NPA_OK) { status = NP_E_NATIVE; break; }
        status = value_token(vm, api, item, &children[i]);
    }
    if (status == NP_OK) status = api->make_list(vm, children, n, out);
    free(children); return status;
}
/* Provider-local state never goes into a process-global registry. */
#include "internal3.h"
static np_status bridge(np_context *vm, const np_api_v1 *api, const np_call_v1 *call,
                         operation op, const char *types) {
    npa3_state *s = nopen_native_host_data(vm);
    if (!s) return NP_E_PERMISSION;
    if (n3_cancelled(s)) return NP_E_STOP;
    size_t n = strlen(types);
    if (!call || call->explicit_count != n || n > 3) return NP_E_ARITY;
    uint64_t a[3] = {0}, result = 0;
    npa_span text = {0};
    for (size_t i = 0; i < n; ++i) {
        np_status st;
        if (types[i] == 'P') continue;
        if (types[i] == 'T') {
            const uint8_t *p; uint64_t len;
            st = api->text(vm, call->explicit_args[i], &p, &len);
            if (st != NP_OK) return st;
            if (len > NPA_MAX_BYTES) return NP_E_RESOURCE;
            text = (npa_span){(const char *)p, (size_t)len};
        } else {
            uint32_t tag;
            st = api->inspect(vm, call->explicit_args[i], &tag, &a[i]);
            if (st != NP_OK) return st;
            if (tag != NP_TAG_INT) return NP_E_TYPE;
        }
    }
    bool emit = true, applied = false;
    npa_value value = {0};
    npa_status st = NPA_INVALID;
    switch (op) {
    case OP_start: st = npa3_start(s, text, &result); break;
    case OP_send: st = npa3_send(s, a[1], a[0]); emit = false; break;
    case OP_receive: st = npa3_receive(s, a[0], &result); break;
    case OP_result: st = npa3_result(s, a[0], &result); break;
    case OP_stop: st = npa3_stop(s, a[0]); emit = false; break;
    case OP_status: st = npa3_status(s, a[0], &result); break;
    case OP_timer: case OP_interval: st = npa3_timer(s, a[0], op == OP_interval, &result); break;
    case OP_event: st = npa3_event(s, &result); break;
    case OP_cancel: st = npa3_timer_cancel(s, a[0]); emit = false; break;
    case OP_sleep: st = npa3_sleep(s, a[0]); emit = false; break;
    case OP_count: result = npa3_cpu_count(); st = NPA_OK; break;
    case OP_topology: st = npa3_topology(s, &value); break;
    case OP_pin: case OP_unpin:
        st = npa3_affinity(s, a[1], a[2], nopen_native_policy(vm, call->explicit_args[0],
            "os", "gorev.cekirdek", NP_ROLE_READ), op == OP_unpin, &applied);
        result = applied; break;
    }
    np_status status = status_code(st);
    if (status == NP_OK && emit) {
        np_token token;
        status = op == OP_topology ? value_token(vm, api, value, &token) : api->scalar(vm, NP_TAG_INT, result, &token);
        if (status == NP_OK) status = api->emit(vm, token);
    }
    npa_drop(value); return status;
}
struct npa_module { const char *provider; const np_module_v1 *module; };
#include "api3_modules.inc"
const np_module_v1 *npa3_script_module(const char *name) {
    for (size_t i = 0; name && i < sizeof(modules)/sizeof(*modules); ++i)
        if (!strcmp(name, modules[i].provider)) return modules[i].module;
    return NULL;
}
bool npa3_script_register(npa3_state *s) {
    if (!s) return false;
    for (size_t i = 0; i < sizeof(modules)/sizeof(*modules); ++i)
        if (!nopen_embed_register_native(s->runtime, modules[i].provider, modules[i].module, s)) return false;
    return true;
}
