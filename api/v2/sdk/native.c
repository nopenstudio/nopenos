#include "internal2.h"
#include "nopen_script_api2.h"
#include "napp_native.h"
#include "nopen_native_context.h"

typedef enum {
    OP_bytes_new, OP_bytes_len, OP_bytes_slice, OP_bytes_concat, OP_bytes_copy,
    OP_bytes_utf8_in, OP_bytes_hex_in, OP_bytes_b64_in,
    OP_bytes_utf8_out, OP_bytes_hex_out, OP_bytes_b64_out,
    OP_read_u8, OP_read_u16, OP_read_u32, OP_read_u64, OP_read_i32, OP_read_i64, OP_read_f32, OP_read_f64,
    OP_write_u8, OP_write_u16, OP_write_u32, OP_write_u64, OP_write_i32, OP_write_i64, OP_write_f32, OP_write_f64,
    OP_gzip, OP_gunzip, OP_deflate, OP_inflate, OP_zip_new, OP_zip_add, OP_zip_write, OP_zip_open,
    OP_zip_list, OP_zip_read,
    OP_random_open, OP_random, OP_hmac, OP_pbkdf2, OP_equal, OP_seal, OP_unseal,
    OP_regex_compile, OP_regex_matches, OP_regex_find, OP_regex_all, OP_regex_replace, OP_regex_split,
    OP_log_open, OP_log_debug, OP_log_info, OP_log_warn, OP_log_error, OP_log_level, OP_log_read,
    OP_watch_new, OP_watch_us, OP_watch_ns, OP_watch_reset,
    OP_store_open, OP_store_put, OP_store_get, OP_store_has, OP_store_remove, OP_store_keys,
    OP_store_count, OP_store_commit, OP_store_compact, OP_store_close,
    OP_close, OP_version
} operation;

typedef struct { uint64_t bits; npa_span text; } argument;
typedef enum { NONE, INTEGER, REAL, TEXT, VALUE, BUFFER } result_kind;
typedef struct {
    result_kind kind;
    uint64_t bits;
    npa_span text;
    npa_buf buffer;
    npa_value value;
} result;

typedef struct {
    nopen_api_ctx_t *ctx;
    np_context *vm;
    const np_api_v1 *api;
    const np_call_v1 *call;
} invocation;

static np_status vm_status(npa_status status)
{
    static const np_status table[] = {NP_OK, NP_E_TYPE, NP_E_RANGE, NP_E_RESOURCE, NP_E_PERMISSION,
                                      NP_E_NOT_FOUND, NP_E_NATIVE, NP_E_STOP, NP_E_RESOURCE, NP_E_EMPTY};
    return (unsigned)status < sizeof(table) / sizeof(*table) ? table[status] : NP_E_NATIVE;
}

static np_status read_arg(const invocation *inv, np_token tok, char type, argument *out)
{
    if (type == 'P')
        return NP_OK;
    if (type == 'T') {
        const uint8_t *data;
        uint64_t len;
        np_status status = inv->api->text(inv->vm, tok, &data, &len);
        if (status == NP_OK && len <= NPA_MAX_BYTES)
            out->text = (npa_span){(const char *)data, (size_t)len};
        else if (status == NP_OK)
            status = NP_E_RESOURCE;
        return status;
    }
    uint32_t tag;
    np_status status = inv->api->inspect(inv->vm, tok, &tag, &out->bits);
    if (status == NP_OK && tag != (type == 'D' ? NP_TAG_DEC : NP_TAG_INT))
        return NP_E_TYPE;
    return status;
}

static np_status token(const invocation *inv, npa_value x, np_token *out)
{
    if (x.tag == NPA_INT || x.tag == NPA_BOOL)
        return inv->api->scalar(inv->vm, NP_TAG_INT, x.tag == NPA_BOOL ? x.as.boolean : (uint64_t)x.as.integer, out);
    if (x.tag == NPA_TEXT) {
        npa_span text = npa_string_view(x);
        return inv->api->make_text(inv->vm, (const uint8_t *)text.data, text.len, out);
    }
    if (x.tag != NPA_LIST)
        return NP_E_TYPE;
    size_t count = npa_count(x);
    if (count > 65535u)
        return NP_E_RESOURCE;
    np_token *children = count ? malloc(count * sizeof(*children)) : NULL;
    if (count && !children)
        return NP_E_RESOURCE;
    np_status status = NP_OK;
    for (size_t i = 0; i < count && status == NP_OK; ++i)
        status = token(inv, x.as.node->as.items[i], &children[i]);
    if (status == NP_OK)
        status = inv->api->make_list(inv->vm, children, (uint32_t)count, out);
    free(children);
    return status;
}

static bool index_fits(uint64_t bits) { return bits <= SIZE_MAX && bits <= INT64_MAX; }

static npa_status output_bytes(nopen_api_ctx_t *ctx, npa_buf bytes, result *out)
{
    return npa2_bytes_from(ctx, npa2_span(bytes), &out->bits);
}

static npa_status operate_bytes(nopen_api_ctx_t *ctx, operation op, const argument a[], result *r)
{
    r->kind = INTEGER;
    if (op >= OP_read_u8 && op <= OP_write_f64) {
        if (!index_fits(a[1].bits) || a[2].bits > NPA2_BE)
            return NPA_RANGE;
        bool read = op <= OP_read_f64;
        npa2_number number = (npa2_number)(op - (read ? OP_read_u8 : OP_write_u8));
        npa2_order endian = (npa2_order)a[2].bits;
        if (read) {
            r->kind = number >= NPA2_F32 ? REAL : INTEGER;
            return npa2_bytes_read(ctx, a[0].bits, (size_t)a[1].bits, number, endian, &r->bits);
        }
        r->kind = NONE;
        return npa2_bytes_write(ctx, a[0].bits, (size_t)a[1].bits, number, endian, a[3].bits);
    }
    switch (op) {
    case OP_bytes_new:
        return index_fits(a[0].bits) ? npa2_bytes_new(ctx, (size_t)a[0].bits, &r->bits) : NPA_RANGE;
    case OP_bytes_len: {
        npa_span value;
        npa_status status = npa2_bytes_view(ctx, a[0].bits, &value);
        if (status == NPA_OK)
            r->bits = value.len;
        return status;
    }
    case OP_bytes_slice:
        return index_fits(a[1].bits) && index_fits(a[2].bits) ?
               npa2_bytes_slice(ctx, a[0].bits, (size_t)a[1].bits, (size_t)a[2].bits, &r->bits) : NPA_RANGE;
    case OP_bytes_concat: return npa2_bytes_concat(ctx, a[0].bits, a[1].bits, &r->bits);
    case OP_bytes_copy: return npa2_bytes_copy(ctx, a[0].bits, &r->bits);
    case OP_bytes_utf8_in: case OP_bytes_hex_in: case OP_bytes_b64_in:
        return npa2_bytes_decode(ctx, a[0].text, (npa2_encoding)(op - OP_bytes_utf8_in), &r->bits);
    case OP_bytes_utf8_out: case OP_bytes_hex_out: case OP_bytes_b64_out:
        r->kind = BUFFER;
        return npa2_bytes_encode(ctx, a[0].bits, (npa2_encoding)(op - OP_bytes_utf8_out), &r->buffer);
    default: return NPA_INVALID;
    }
}

static npa_status operate_archive(nopen_api_ctx_t *ctx, operation op, const argument a[], result *r)
{
    npa_buf bytes = {0};
    npa_span input;
    npa_status status;
    r->kind = INTEGER;
    if (op == OP_zip_new)
        return npa2_zip_new(ctx, &r->bits);
    if (op == OP_zip_list) {
        r->kind = VALUE;
        return npa2_zip_list(ctx, a[0].bits, &r->value);
    }
    if (op == OP_zip_add) {
        r->kind = NONE;
        status = npa2_bytes_view(ctx, a[2].bits, &input);
        return status == NPA_OK ? npa2_zip_add(ctx, a[0].bits, a[1].text, input) : status;
    }
    if (op == OP_zip_write) {
        status = npa2_zip_write(ctx, a[0].bits, &bytes);
    } else if (op == OP_zip_read) {
        if (!index_fits(a[2].bits))
            return NPA_RANGE;
        status = npa2_zip_read(ctx, a[0].bits, a[1].text, (size_t)a[2].bits, &bytes);
    } else {
        status = npa2_bytes_view(ctx, a[0].bits, &input);
        if (status != NPA_OK)
            return status;
        if (op == OP_zip_open)
            return npa2_zip_open(ctx, input, &r->bits);
        if (!index_fits(a[1].bits))
            return NPA_RANGE;
        switch (op) {
        case OP_gzip: status = npa2_gzip(ctx, input, &bytes); break;
        case OP_gunzip: status = npa2_gunzip(ctx, input, (size_t)a[1].bits, &bytes); break;
        case OP_deflate: status = npa2_deflate(ctx, input, &bytes); break;
        case OP_inflate: status = npa2_inflate(ctx, input, (size_t)a[1].bits, &bytes); break;
        default: return NPA_INVALID;
        }
    }
    if (status == NPA_OK)
        status = output_bytes(ctx, bytes, r);
    npa_buf_free(&bytes);
    return status;
}

static void wipe(npa_buf bytes)
{
    volatile char *p = bytes.data;
    for (size_t i = 0; i < bytes.len; ++i)
        p[i] = 0;
}

static npa_status operate_crypto(const invocation *inv, operation op, const argument a[], size_t count, result *r)
{
    nopen_api_ctx_t *ctx = inv->ctx;
    r->kind = INTEGER;
    if (op == OP_random_open) {
        if (!nopen_native_policy(inv->vm, inv->call->explicit_args[0], "os", "kripto", NP_ROLE_READ))
            return NPA_DENIED;
        return npa2_random_open(ctx, &r->bits);
    }
    if (op == OP_random)
        return index_fits(a[1].bits) ? npa2_random_bytes(ctx, a[0].bits, (size_t)a[1].bits, &r->bits) : NPA_RANGE;

    npa_span x, y;
    npa_status status = npa2_bytes_view(ctx, a[0].bits, &x);
    if (status == NPA_OK)
        status = npa2_bytes_view(ctx, a[1].bits, &y);
    if (status != NPA_OK)
        return status;
    if (op == OP_equal) {
        r->bits = npa2_constant_equal(x, y);
        return NPA_OK;
    }
    if (op == OP_hmac) {
        unsigned char digest[32];
        status = npa2_hmac(ctx, x, y, digest);
        if (status == NPA_OK)
            status = npa2_bytes_from(ctx, (npa_span){(const char *)digest, sizeof(digest)}, &r->bits);
        wipe((npa_buf){(char *)digest, sizeof(digest)});
        return status;
    }

    npa_buf bytes = {0};
    if (op == OP_pbkdf2) {
        if (a[2].bits > UINT32_MAX || !index_fits(a[3].bits))
            return NPA_RANGE;
        status = npa2_pbkdf2(ctx, x, y, (uint32_t)a[2].bits, (size_t)a[3].bits, &bytes);
    } else {
        npa_span aad = {0}, input;
        if (count == 4)
            status = npa2_bytes_view(ctx, a[2].bits, &aad);
        if (status == NPA_OK)
            status = npa2_bytes_view(ctx, a[count - 1].bits, &input);
        if (status == NPA_OK) {
            if (op == OP_seal)
                status = npa2_seal(ctx, x, y, aad, input, &bytes);
            else
                status = npa2_unseal(ctx, x, y, aad, input, &bytes);
        }
    }
    if (status == NPA_OK)
        status = output_bytes(ctx, bytes, r);
    if (op != OP_seal)
        wipe(bytes);
    npa_buf_free(&bytes);
    return status;
}

static npa_status operate_regex(nopen_api_ctx_t *ctx, operation op, const argument a[], result *r)
{
    r->kind = VALUE;
    switch (op) {
    case OP_regex_compile:
        r->kind = INTEGER;
        return npa2_regex_compile(ctx, a[0].text, &r->bits);
    case OP_regex_matches: {
        bool matches;
        npa_status status = npa2_regex_matches(ctx, a[0].bits, a[1].text, &matches);
        if (status == NPA_OK) {
            r->kind = INTEGER;
            r->bits = matches;
        }
        return status;
    }
    case OP_regex_find: {
        npa2_match match;
        npa_status status = npa2_regex_find(ctx, a[0].bits, a[1].text, &match);
        if (status == NPA_NOT_FOUND)
            return npa_list(NULL, 0, &r->value);
        if (status != NPA_OK)
            return status;
        npa_value items[] = {npa_int((int64_t)match.start), npa_int((int64_t)match.length), {0}};
        status = npa_string((npa_span){a[1].text.data ? a[1].text.data + match.start : NULL, match.length}, &items[2]);
        if (status == NPA_OK)
            status = npa_list(items, 3, &r->value);
        npa_drop(items[2]);
        return status;
    }
    case OP_regex_all: return npa2_regex_find_all(ctx, a[0].bits, a[1].text, &r->value);
    case OP_regex_split: return npa2_regex_split(ctx, a[0].bits, a[1].text, &r->value);
    case OP_regex_replace:
        r->kind = BUFFER;
        return npa2_regex_replace(ctx, a[0].bits, a[1].text, a[2].text, &r->buffer);
    default: return NPA_INVALID;
    }
}

static npa_status operate_log(nopen_api_ctx_t *ctx, operation op, const argument a[], result *r)
{
    r->kind = INTEGER;
    switch (op) {
    case OP_log_open: return index_fits(a[0].bits) ? npa2_log_open(ctx, (size_t)a[0].bits, &r->bits) : NPA_RANGE;
    case OP_log_level:
        r->kind = NONE;
        return a[1].bits <= NPA2_ERROR ? npa2_log_level(ctx, a[0].bits, (npa2_level)a[1].bits) : NPA_RANGE;
    case OP_log_debug: case OP_log_info: case OP_log_warn: case OP_log_error:
        r->kind = NONE;
        return npa2_log_write(ctx, a[0].bits, (npa2_level)(op - OP_log_debug), a[1].text, a[2].text);
    case OP_log_read:
        r->kind = VALUE;
        return npa2_log_read(ctx, a[0].bits, &r->value);
    case OP_watch_new: return npa2_stopwatch(ctx, &r->bits);
    case OP_watch_reset:
        r->kind = NONE;
        return npa2_stopwatch_reset(ctx, a[0].bits);
    case OP_watch_us: return npa2_stopwatch_us(ctx, a[0].bits, &r->bits);
    case OP_watch_ns: return npa2_stopwatch_ns(ctx, a[0].bits, &r->bits);
    default: return NPA_INVALID;
    }
}

static npa_status operate_store(const invocation *inv, operation op, const argument a[], result *r)
{
    nopen_api_ctx_t *ctx = inv->ctx;
    r->kind = INTEGER;
    npa_status status;
    switch (op) {
    case OP_store_open: {
        if (!nopen_native_policy(inv->vm, inv->call->explicit_args[0], "os", "save", NP_ROLE_READ))
            return NPA_DENIED;
        return npa2_store_open_authorized(ctx, a[1].text, &r->bits);
    }
    case OP_store_put: {
        npa_span bytes;
        r->kind = NONE;
        status = npa2_bytes_view(ctx, a[2].bits, &bytes);
        return status == NPA_OK ? npa2_store_put(ctx, a[0].bits, a[1].text, bytes) : status;
    }
    case OP_store_get: {
        npa_buf bytes = {0};
        status = npa2_store_get(ctx, a[0].bits, a[1].text, &bytes);
        if (status == NPA_OK)
            status = output_bytes(ctx, bytes, r);
        npa_buf_free(&bytes);
        return status;
    }
    case OP_store_has: case OP_store_remove: {
        bool found;
        status = op == OP_store_has ? npa2_store_has(ctx, a[0].bits, a[1].text, &found) :
                                     npa2_store_remove(ctx, a[0].bits, a[1].text, &found);
        if (status == NPA_OK)
            r->bits = found;
        return status;
    }
    case OP_store_keys:
        r->kind = VALUE;
        return npa2_store_keys(ctx, a[0].bits, &r->value);
    case OP_store_count: {
        size_t count;
        status = npa2_store_count(ctx, a[0].bits, &count);
        if (status == NPA_OK)
            r->bits = count;
        return status;
    }
    case OP_store_commit:
        r->kind = NONE;
        return npa2_store_commit(ctx, a[0].bits);
    case OP_store_compact:
        r->kind = NONE;
        return npa2_store_compact(ctx, a[0].bits);
    case OP_store_close:
        r->kind = NONE;
        return npa2_store_close(ctx, a[0].bits);
    default: return NPA_INVALID;
    }
}

static npa_status operate(const invocation *inv, operation op, const argument a[], size_t count, result *r)
{
    if (op <= OP_write_f64)
        return operate_bytes(inv->ctx, op, a, r);
    if (op <= OP_zip_read)
        return operate_archive(inv->ctx, op, a, r);
    if (op <= OP_unseal)
        return operate_crypto(inv, op, a, count, r);
    if (op <= OP_regex_split)
        return operate_regex(inv->ctx, op, a, r);
    if (op <= OP_watch_reset)
        return operate_log(inv->ctx, op, a, r);
    if (op <= OP_store_close)
        return operate_store(inv, op, a, r);
    if (op == OP_close)
        return npa_close(inv->ctx, a[0].bits);
    const char *version = npa2_version();
    r->kind = TEXT;
    r->text = (npa_span){version, strlen(version)};
    return NPA_OK;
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
        status = vm_status(operate(&inv, op, args, count, &out));
    if (status == NP_OK && out.kind != NONE) {
        np_token converted;
        if (out.kind == INTEGER || out.kind == REAL) {
            status = api->scalar(vm, out.kind == INTEGER ? NP_TAG_INT : NP_TAG_DEC, out.bits, &converted);
        } else if (out.kind == VALUE) {
            status = token(&inv, out.value, &converted);
        } else {
            npa_span text = out.kind == TEXT ? out.text : npa2_span(out.buffer);
            status = api->make_text(vm, (const uint8_t *)text.data, text.len, &converted);
        }
        if (status == NP_OK)
            status = api->emit(vm, converted);
    }
    npa_buf_free(&out.buffer);
    npa_drop(out.value);
    return status;
}

struct npa_module { const char *provider; const np_module_v1 *module; };

#include "api2_modules.inc"

const np_module_v1 *npa2_script_module(const char *name)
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

bool npa2_script_register(nopen_api_ctx_t *ctx, nopen_runtime_t *runtime)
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
