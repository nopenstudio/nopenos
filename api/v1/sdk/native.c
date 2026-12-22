#include "internal.h"
#include "nopen_script_api1.h"

#include "napp_native.h"
#include "nopen_native_context.h"

typedef enum {
    OP_version, OP_platform, OP_argc, OP_arg, OP_console_open, OP_print, OP_print_number,
    OP_line, OP_clear, OP_close, OP_length, OP_substring, OP_split, OP_join, OP_trim,
    OP_replace, OP_contains, OP_starts, OP_ends, OP_upper, OP_lower, OP_parse_number,
    OP_format_number, OP_map, OP_set, OP_queue, OP_stack, OP_put, OP_put_json, OP_set_add,
    OP_get, OP_has, OP_remove, OP_keys, OP_size, OP_push, OP_pop, OP_peek, OP_sort, OP_reverse,
    OP_abs, OP_sqrt, OP_pow, OP_round, OP_floor, OP_ceil, OP_min, OP_max, OP_clamp, OP_sin, OP_cos,
    OP_pi, OP_random_int, OP_random_real, OP_elapsed_ms, OP_elapsed_us, OP_utc, OP_wait,
    OP_assets_open, OP_save_open, OP_asset_read, OP_file_read, OP_file_read_bytes,
    OP_file_write, OP_file_write_bytes, OP_file_exists, OP_file_delete, OP_file_list, OP_path_join,
    OP_json_parse, OP_json_write, OP_json_scalar, OP_json_value, OP_json_member, OP_json_at, OP_json_keys,
    OP_json_type, OP_sha, OP_sha_bytes, OP_b64_encode, OP_b64_encode_bytes, OP_b64_decode,
    OP_hex_encode, OP_hex_encode_bytes, OP_hex_decode
} operation;

typedef struct {
    npa_value value;
    npa_span text;
    npa_buf bytes;
} argument;

typedef struct {
    npa_value value;
    npa_span text;
    npa_buf buffer;
    bool text_result, bytes_result, suppress_result;
} result;

typedef struct {
    nopen_api_ctx_t *ctx;
    np_context *vm;
    const np_api_v1 *api;
    const np_call_v1 *call;
} invocation;

static np_status status_to_vm(npa_status status)
{
    switch (status) {
    case NPA_OK: return NP_OK;
    case NPA_INVALID: return NP_E_TYPE;
    case NPA_RANGE: return NP_E_RANGE;
    case NPA_NOMEM:
    case NPA_LIMIT: return NP_E_RESOURCE;
    case NPA_DENIED: return NP_E_PERMISSION;
    case NPA_NOT_FOUND: return NP_E_NOT_FOUND;
    case NPA_CANCELLED: return NP_E_STOP;
    case NPA_EMPTY: return NP_E_EMPTY;
    case NPA_IO: return NP_E_NATIVE;
    }
    return NP_E_NATIVE;
}

static int64_t signed_bits(uint64_t bits)
{
    return bits <= INT64_MAX ? (int64_t)bits : -1 - (int64_t)(UINT64_MAX - bits);
}

static np_status token_value(const invocation *inv, np_token token, size_t depth, npa_value *out)
{
    if (depth > NPA_MAX_DEPTH)
        return NP_E_RESOURCE;
    uint32_t tag;
    uint64_t bits;
    np_status status = inv->api->inspect(inv->vm, token, &tag, &bits);
    if (status != NP_OK)
        return status;

    switch (tag) {
    case NP_TAG_INT:
        *out = npa_int(signed_bits(bits));
        return NP_OK;
    case NP_TAG_BYTE:
    case NP_TAG_CHAR:
        *out = npa_int((int64_t)bits);
        return NP_OK;
    case NP_TAG_DEC: {
        double number;
        memcpy(&number, &bits, sizeof(number));
        *out = npa_real(number);
        return NP_OK;
    }
    case NP_TAG_TEXT: {
        const uint8_t *data;
        uint64_t len;
        status = inv->api->text(inv->vm, token, &data, &len);
        if (status != NP_OK)
            return status;
        if (len > NPA_MAX_BYTES)
            return NP_E_RESOURCE;
        return status_to_vm(npa_string((npa_span){(const char *)data, (size_t)len}, out));
    }
    case NP_TAG_LIST: {
        uint32_t count;
        status = inv->api->length(inv->vm, token, &count);
        if (status != NP_OK || count > UINT16_MAX)
            return status == NP_OK ? NP_E_RESOURCE : status;
        npa_value *items = count ? calloc(count, sizeof(*items)) : NULL;
        if (count && !items)
            return NP_E_RESOURCE;
        size_t height = 1;
        uint32_t i = 0;
        while (i < count && status == NP_OK) {
            np_token item;
            status = inv->api->at(inv->vm, token, i + 1, &item);
            if (status == NP_OK)
                status = token_value(inv, item, depth + 1, &items[i]);
            if (status == NP_OK) {
                if (items[i].tag >= NPA_LIST && height <= items[i].as.node->depth)
                    height = items[i].as.node->depth + 1;
                ++i;
            }
        }
        if (status == NP_OK)
            status = status_to_vm(npa_adopt(NPA_LIST, items, count, height, out));
        if (status != NP_OK) {
            while (i)
                npa_drop(items[--i]);
            free(items);
        }
        return status;
    }
    default:
        return NP_E_TYPE;
    }
}

static np_status read_arg(const invocation *inv, np_token token, char type, argument *out)
{
    if (type == 'P')
        return NP_OK;
    if (type == 'T') {
        const uint8_t *data;
        uint64_t len;
        np_status status = inv->api->text(inv->vm, token, &data, &len);
        if (status == NP_OK && len <= NPA_MAX_BYTES)
            out->text = (npa_span){(const char *)data, (size_t)len};
        else if (status == NP_OK)
            status = NP_E_RESOURCE;
        return status;
    }
    if (type != 'B')
        return token_value(inv, token, 0, &out->value);

    uint32_t count;
    np_status status = inv->api->length(inv->vm, token, &count);
    if (status != NP_OK || count > UINT16_MAX)
        return status == NP_OK ? NP_E_RESOURCE : status;
    status = status_to_vm(npa_alloc_buf(count, &out->bytes));
    for (uint32_t i = 0; i < count && status == NP_OK; ++i) {
        np_token item;
        uint32_t tag;
        uint64_t bits;
        status = inv->api->at(inv->vm, token, i + 1, &item);
        if (status == NP_OK)
            status = inv->api->inspect(inv->vm, item, &tag, &bits);
        if (status == NP_OK) {
            if ((tag != NP_TAG_INT && tag != NP_TAG_BYTE) || bits > 255)
                return NP_E_RANGE;
            out->bytes.data[i] = (char)bits;
        }
    }
    if (status == NP_OK)
        out->text = (npa_span){out->bytes.data, count};
    return status;
}

static np_status make_text(const invocation *inv, npa_span text, np_token *out)
{
    return inv->api->make_text(inv->vm, (const uint8_t *)text.data, text.len, out);
}

static np_status make_value(const invocation *inv, npa_value value, np_token *out)
{
    switch (value.tag) {
    case NPA_NULL: return inv->api->make_list(inv->vm, NULL, 0, out);
    case NPA_BOOL: return inv->api->scalar(inv->vm, NP_TAG_INT, value.as.boolean, out);
    case NPA_INT: return inv->api->scalar(inv->vm, NP_TAG_INT, (uint64_t)value.as.integer, out);
    case NPA_REAL: {
        uint64_t bits;
        memcpy(&bits, &value.as.real, sizeof(bits));
        return inv->api->scalar(inv->vm, NP_TAG_DEC, bits, out);
    }
    case NPA_TEXT: return make_text(inv, npa_string_view(value), out);
    case NPA_LIST: {
        size_t count = npa_count(value);
        if (count > UINT16_MAX)
            return NP_E_RESOURCE;
        np_token *tokens = count ? malloc(count * sizeof(*tokens)) : NULL;
        if (count && !tokens)
            return NP_E_RESOURCE;
        np_status status = NP_OK;
        for (size_t i = 0; i < count && status == NP_OK; ++i)
            status = make_value(inv, value.as.node->as.items[i], &tokens[i]);
        if (status == NP_OK)
            status = inv->api->make_list(inv->vm, tokens, (uint32_t)count, out);
        free(tokens);
        return status;
    }
    case NPA_OBJECT: {
        npa_handle handle;
        npa_status status = npa_pin(inv->ctx, value, &handle);
        return status == NPA_OK ? inv->api->scalar(inv->vm, NP_TAG_INT, handle, out) : status_to_vm(status);
    }
    }
    return NP_E_TYPE;
}

static np_status make_bytes(const invocation *inv, npa_buf bytes, np_token *out)
{
    if (bytes.len > UINT16_MAX)
        return NP_E_RESOURCE;
    np_token *tokens = bytes.len ? malloc(bytes.len * sizeof(*tokens)) : NULL;
    if (bytes.len && !tokens)
        return NP_E_RESOURCE;
    np_status status = NP_OK;
    for (size_t i = 0; i < bytes.len && status == NP_OK; ++i)
        status = inv->api->scalar(inv->vm, NP_TAG_BYTE, (unsigned char)bytes.data[i], &tokens[i]);
    if (status == NP_OK)
        status = inv->api->make_list(inv->vm, tokens, (uint32_t)bytes.len, out);
    free(tokens);
    return status;
}

static npa_status open_service(const invocation *inv, npa_service service, result *out)
{
    const char *path = service == NPA_CONSOLE ? "konsol" : service == NPA_ASSETS ? "assets" : "save";
    if (!nopen_native_policy(inv->vm, inv->call->explicit_args[0], "os", path, NP_ROLE_READ))
        return NPA_DENIED;
    npa_handle handle;
    npa_status status = npa_open(inv->ctx, service, &handle);
    if (status == NPA_OK)
        out->value = npa_int((int64_t)handle);
    return status;
}

static npa_status output_size(npa_status status, uint64_t size, result *out)
{
    if (status == NPA_OK) {
        if (size > INT64_MAX)
            return NPA_RANGE;
        out->value = npa_int((int64_t)size);
    }
    return status;
}

static npa_status json_keys(npa_value json, npa_value *out)
{
    if (json.tag != NPA_OBJECT)
        return NPA_INVALID;
    size_t count = npa_count(json);
    npa_value *keys = count ? malloc(count * sizeof(*keys)) : NULL;
    if (count && !keys)
        return NPA_NOMEM;
    npa_status status = npa_adopt(NPA_LIST, keys, count, 1, out);
    if (status != NPA_OK) {
        free(keys);
        return status;
    }
    for (size_t i = 0; i < count; ++i)
        keys[i] = npa_retain(json.as.node->as.pairs[i].key);
    return NPA_OK;
}

static npa_status operate_json(nopen_api_ctx_t *ctx, operation op, const char *types,
                               const argument a[3], result *out)
{
    npa_value value;
    npa_status status;
    npa_json_limits limits = {0};
    if (op == OP_json_parse) {
        status = npa_json_parse(a[0].text, limits, &value);
        if (status == NPA_OK) {
            npa_handle handle;
            status = npa_pin(ctx, value, &handle);
            npa_drop(value);
            if (status == NPA_OK)
                out->value = npa_int((int64_t)handle);
        }
        return status;
    }
    if (op == OP_json_scalar) {
        if (types[0] == 'T')
            status = npa_string(a[0].text, &value);
        else {
            value = npa_retain(a[0].value);
            status = NPA_OK;
        }
    } else {
        npa_handle handle = (npa_handle)a[0].value.as.integer;
        status = npa_pinned(ctx, handle, &value);
        if (status == NPA_DENIED && op == OP_json_write)
            status = npa_snapshot(ctx, handle, &value);
    }
    if (status != NPA_OK)
        return status;
    switch (op) {
    case OP_json_write:
    case OP_json_scalar:
        status = npa_json_write(value, limits, &out->buffer);
        out->text_result = true;
        break;
    case OP_json_value:
        out->value = npa_retain(value);
        break;
    case OP_json_member:
    case OP_json_at: {
        npa_value member;
        if (op == OP_json_member)
            status = npa_member(value, a[1].text, &member);
        else if (a[1].value.as.integer < 0 || (uint64_t)a[1].value.as.integer > SIZE_MAX)
            status = NPA_RANGE;
        else
            status = npa_at(value, (size_t)a[1].value.as.integer, &member);
        if (status == NPA_OK)
            out->value = npa_retain(member);
        break;
    }
    case OP_json_keys:
        status = json_keys(value, &out->value);
        break;
    case OP_json_type: {
        static const char *const names[] = {"null", "mantık", "tam", "ondalık", "yazı", "liste", "sözlük"};
        const char *name = names[value.tag];
        out->text = (npa_span){name, strlen(name)};
        out->text_result = true;
        break;
    }
    default:
        status = NPA_INVALID;
        break;
    }
    npa_drop(value);
    return status;
}

static npa_status operate_collection(nopen_api_ctx_t *ctx, operation op, const char *types,
                                      const argument a[3], result *out)
{
    npa_handle handle = types[0] == 'I' ? (npa_handle)a[0].value.as.integer : 0;
    npa_value value = {0};
    npa_status status;
    bool yes = false;
    size_t size = 0;
    switch (op) {
    case OP_map: case OP_set: case OP_queue: case OP_stack:
        status = npa_collection(ctx, (npa_collection_kind)(NPA_MAP + op - OP_map), &handle);
        if (status == NPA_OK)
            out->value = npa_int((int64_t)handle);
        return status;
    case OP_put:
    case OP_push: {
        size_t index = op == OP_put ? 2 : 1;
        if (types[index] == 'T')
            status = npa_string(a[index].text, &value);
        else {
            value = npa_retain(a[index].value);
            status = NPA_OK;
        }
        if (status == NPA_OK)
            status = op == OP_put ? npa_put(ctx, handle, a[1].text, value) : npa_push(ctx, handle, value);
        npa_drop(value);
        out->suppress_result = true;
        return status;
    }
    case OP_put_json:
        status = npa_pinned(ctx, (npa_handle)a[2].value.as.integer, &value);
        if (status == NPA_OK) {
            status = npa_put(ctx, handle, a[1].text, value);
            npa_drop(value);
        }
        out->suppress_result = true;
        return status;
    case OP_set_add:
        out->suppress_result = true;
        return npa_put(ctx, handle, a[1].text, npa_bool(true));
    case OP_get: return npa_get(ctx, handle, a[1].text, &out->value);
    case OP_has: case OP_remove:
        status = op == OP_has ? npa_has(ctx, handle, a[1].text, &yes) : npa_remove(ctx, handle, a[1].text, &yes);
        out->value = npa_bool(yes);
        return status;
    case OP_keys: return npa_keys(ctx, handle, &out->value);
    case OP_size:
        status = npa_size(ctx, handle, &size);
        return output_size(status, size, out);
    case OP_pop: return npa_pop(ctx, handle, &out->value);
    case OP_peek: return npa_peek(ctx, handle, &out->value);
    case OP_sort: return npa_sort(a[0].value, &out->value);
    case OP_reverse: return npa_reverse(a[0].value, &out->value);
    default: return NPA_INVALID;
    }
}

static npa_status operate(const invocation *inv, operation op, const char *types,
                          const argument a[3], result *out)
{
    nopen_api_ctx_t *ctx = inv->ctx;
    if (op >= OP_map && op <= OP_reverse)
        return operate_collection(ctx, op, types, a, out);
    if (op >= OP_json_parse && op <= OP_json_type)
        return operate_json(ctx, op, types, a, out);
    if (op >= OP_abs && op <= OP_cos) {
        double number;
        npa_status status = npa_math((npa_math_op)(op - OP_abs), a[0].value.as.real,
                                      types[1] == 'D' ? a[1].value.as.real : 0.0,
                                      strlen(types) == 3 ? a[2].value.as.real : 0.0, &number);
        if (status == NPA_OK)
            out->value = npa_real(number);
        return status;
    }

    npa_handle handle = types[0] == 'I' ? (npa_handle)a[0].value.as.integer : 0;
    npa_span text = a[0].text;
    npa_span second = a[1].text;
    npa_status status;
    size_t size = 0;
    uint64_t ticks = 0;
    int64_t number = 0;
    bool yes = false;
    switch (op) {
    case OP_version:
    case OP_platform: {
        const char *string = op == OP_version ? npa_version() : npa_platform(ctx);
        out->text = (npa_span){string, strlen(string)};
        out->text_result = true;
        return NPA_OK;
    }
    case OP_argc:
        return output_size(NPA_OK, npa_argc(ctx), out);
    case OP_arg:
        out->text_result = true;
        return handle <= SIZE_MAX ? npa_arg(ctx, (size_t)handle, &out->text) : NPA_RANGE;
    case OP_console_open: return open_service(inv, NPA_CONSOLE, out);
    case OP_assets_open: return open_service(inv, NPA_ASSETS, out);
    case OP_save_open: return open_service(inv, NPA_SAVE, out);
    case OP_print:
        out->suppress_result = true;
        return npa_print(ctx, handle, second);
    case OP_print_number:
        out->suppress_result = true;
        return npa_print_number(ctx, handle, a[1].value);
    case OP_line:
        out->text_result = true;
        return npa_read_line(ctx, handle, &out->buffer);
    case OP_clear:
        out->suppress_result = true;
        return npa_clear(ctx, handle);
    case OP_close:
        out->suppress_result = true;
        return npa_close(ctx, handle);
    case OP_length:
        status = npa_text_length(text, &size);
        return output_size(status, size, out);
    case OP_substring: {
        uint64_t start = (uint64_t)a[1].value.as.integer, count = (uint64_t)a[2].value.as.integer;
        out->text_result = true;
        return start <= SIZE_MAX && count <= SIZE_MAX ?
               npa_substring(text, (size_t)start, (size_t)count, &out->text) : NPA_RANGE;
    }
    case OP_split: return npa_split(text, second, &out->value);
    case OP_join:
        out->text_result = true;
        return npa_join(a[0].value, second, &out->buffer);
    case OP_trim:
        out->text_result = true;
        return npa_trim(text, &out->text);
    case OP_replace:
        out->text_result = true;
        return npa_replace(text, second, a[2].text, &out->buffer);
    case OP_contains:
    case OP_starts:
    case OP_ends:
        if (op == OP_contains)
            status = npa_find(text, second, &size, &yes);
        else if (op == OP_starts)
            status = npa_starts_with(text, second, &yes);
        else
            status = npa_ends_with(text, second, &yes);
        out->value = npa_bool(yes);
        return status;
    case OP_upper: case OP_lower:
        out->text_result = true;
        return npa_case(text, op == OP_upper, &out->buffer);
    case OP_parse_number:
        return npa_parse_number(text, &out->value);
    case OP_format_number:
        out->text_result = true;
        return npa_format_number(a[0].value, &out->buffer);
    case OP_pi: case OP_random_real:
        out->value = npa_real(op == OP_pi ? npa_pi() : npa_random_real(ctx));
        return NPA_OK;
    case OP_random_int:
        status = npa_random_int(ctx, a[0].value.as.integer, a[1].value.as.integer, &number);
        out->value = npa_int(number);
        return status;
    case OP_elapsed_ms: case OP_elapsed_us:
        status = op == OP_elapsed_ms ? npa_elapsed_ms(ctx, &ticks) : npa_elapsed_us(ctx, &ticks);
        return output_size(status, ticks, out);
    case OP_utc:
        status = npa_utc_us(ctx, &number);
        out->value = npa_int(number);
        return status;
    case OP_wait:
        out->suppress_result = true;
        return a[0].value.as.integer >= 0 ? npa_wait_ms(ctx, handle) : NPA_RANGE;
    case OP_asset_read: case OP_file_read: case OP_file_read_bytes: {
        npa_slot *slot = npa_slot_for(ctx, handle);
        if (!slot || (op == OP_asset_read ? slot->kind != NPA_ASSETS : slot->kind != NPA_SAVE))
            return NPA_DENIED;
        out->text_result = op != OP_file_read_bytes;
        out->bytes_result = op == OP_file_read_bytes;
        return npa_file_read(ctx, handle, second, &out->buffer);
    }
    case OP_file_write: case OP_file_write_bytes:
        out->suppress_result = true;
        return npa_file_write(ctx, handle, second, a[2].text);
    case OP_file_exists:
        status = npa_file_exists(ctx, handle, second, &yes);
        out->value = npa_bool(yes);
        return status;
    case OP_file_delete:
        out->suppress_result = true;
        return npa_file_delete(ctx, handle, second);
    case OP_file_list:
        return npa_file_list(ctx, handle, second, &out->value);
    case OP_path_join:
        out->text_result = true;
        return npa_path_join(text, second, &out->buffer);
    case OP_sha: case OP_sha_bytes: {
        uint8_t digest[32];
        npa_sha256(text, digest);
        out->text_result = true;
        return npa_hex_encode((npa_span){(const char *)digest, sizeof(digest)}, &out->buffer);
    }
    case OP_b64_encode: case OP_b64_encode_bytes:
        out->text_result = true;
        return npa_base64_encode(text, &out->buffer);
    case OP_hex_encode: case OP_hex_encode_bytes:
        out->text_result = true;
        return npa_hex_encode(text, &out->buffer);
    case OP_b64_decode:
        out->bytes_result = true;
        return npa_base64_decode(text, &out->buffer);
    case OP_hex_decode:
        out->bytes_result = true;
        return npa_hex_decode(text, &out->buffer);
    default:
        return NPA_INVALID;
    }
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
    if (!call || count > 3 || call->explicit_count != count)
        return NP_E_ARITY;
    argument args[3] = {0};
    result out = {0};
    np_status status = NP_OK;
    for (size_t i = 0; i < count && status == NP_OK; ++i)
        status = read_arg(&inv, call->explicit_args[i], types[i], &args[i]);
    if (status == NP_OK)
        status = status_to_vm(operate(&inv, op, types, args, &out));
    if (status == NP_OK && !out.suppress_result) {
        np_token token = 0;
        if (out.bytes_result)
            status = make_bytes(&inv, out.buffer, &token);
        else if (out.text_result) {
            npa_span text = out.buffer.data ? (npa_span){out.buffer.data, out.buffer.len} : out.text;
            status = make_text(&inv, text, &token);
        } else {
            status = make_value(&inv, out.value, &token);
        }
        if (status == NP_OK)
            status = api->emit(vm, token);
    }
    for (size_t i = 0; i < count; ++i) {
        npa_drop(args[i].value);
        npa_buf_free(&args[i].bytes);
    }
    npa_drop(out.value);
    npa_buf_free(&out.buffer);
    return status;
}

struct npa_module {
    const char *provider;
    const np_module_v1 *module;
};

#include "api1_modules.inc"

const np_module_v1 *npa_script_module(const char *provider)
{
    for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
        if (strcmp(modules[i].provider, provider) == 0)
            return modules[i].module;
    }
    return NULL;
}

static bool cancelled(void *user) { return nopen_embed_cancel_pending(user); }

static void connect(nopen_api_ctx_t *ctx, nopen_runtime_t *runtime)
{
    ctx->cancel_user = runtime;
    ctx->cancel_probe = cancelled;
}

bool npa_script_register(nopen_api_ctx_t *ctx, nopen_runtime_t *runtime)
{
    if (!ctx || !runtime || (ctx->cancel_user && ctx->cancel_user != runtime))
        return false;
    for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
        if (!nopen_embed_register_native(runtime, modules[i].provider, modules[i].module, ctx))
            return false;
    }
    connect(ctx, runtime);
    return true;
}

bool npa_script_load(nopen_api_ctx_t *ctx, nopen_runtime_t *runtime,
                     const char *provider, const char *path, const char *sha256)
{
    if (!ctx || !runtime || !provider || !path || !sha256 ||
        (ctx->cancel_user && ctx->cancel_user != runtime))
        return false;
    if (!nopen_embed_load_native_with_context(runtime, provider, path, sha256, ctx))
        return false;
    connect(ctx, runtime);
    return true;
}
