#include "internal.h"

static char upper_ascii(char c)
{
    return c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
}

static bool internal_name(npa_span name)
{
    return name.len >= 5 && name.data[0] == '.' && upper_ascii(name.data[1]) == 'N' &&
           upper_ascii(name.data[2]) == 'P' && upper_ascii(name.data[3]) == 'A' && name.data[4] == '-';
}

static bool device_name(npa_span name)
{
    char ascii[7] = {0};
    size_t n = 0;
    while (n < name.len && name.data[n] != '.' && n < sizeof(ascii)) {
        ascii[n] = upper_ascii(name.data[n]);
        ++n;
    }
    if (n == sizeof(ascii) && n < name.len && name.data[n] != '.')
        return false;
    if ((n == 6 && !memcmp(ascii, "CONIN$", 6)) || (n == 7 && !memcmp(ascii, "CONOUT$", 7)))
        return true;
    if (n == 3)
        return !memcmp(ascii, "CON", 3) || !memcmp(ascii, "PRN", 3) ||
               !memcmp(ascii, "AUX", 3) || !memcmp(ascii, "NUL", 3);
    if (n == 4 && ascii[3] >= '0' && ascii[3] <= '9')
        return !memcmp(ascii, "COM", 3) || !memcmp(ascii, "LPT", 3);
    /* Win32 recognizes superscript 1, 2 and 3 as device numbers. */
    return n == 5 && (unsigned char)ascii[3] == 0xc2 &&
           ((unsigned char)ascii[4] == 0xb9 || (unsigned char)ascii[4] == 0xb2 ||
            (unsigned char)ascii[4] == 0xb3) &&
           (!memcmp(ascii, "COM", 3) || !memcmp(ascii, "LPT", 3));
}

npa_status npa_path_validate(npa_span path)
{
    size_t count;
    if (!path.len || path.len > 4096 || npa_text_length(path, &count) != NPA_OK)
        return NPA_INVALID;
    for (size_t i = 0, start = 0; i <= path.len; ++i) {
        if (i == path.len || path.data[i] == '/') {
            size_t len = i - start;
            if (!len || len > 255 || path.data[i - 1] == '.' || path.data[i - 1] == ' ' ||
                device_name((npa_span){path.data + start, len}) ||
                internal_name((npa_span){path.data + start, len}))
                return NPA_DENIED;
            start = i + 1;
        } else {
            unsigned char c = (unsigned char)path.data[i];
            if (c < 0x20 || c == 0x7f || strchr("\\:*?\"<>|", c))
                return NPA_DENIED;
        }
    }
    return NPA_OK;
}

npa_status npa_path_join(npa_span first, npa_span second, npa_buf *out)
{
    if (!out)
        return NPA_INVALID;
    npa_status status = npa_path_validate(first);
    if (status == NPA_OK)
        status = npa_path_validate(second);
    if (status != NPA_OK)
        return status;
    if (first.len + 1 + second.len > 4096)
        return NPA_LIMIT;
    status = npa_alloc_buf(first.len + 1 + second.len, out);
    if (status == NPA_OK) {
        memcpy(out->data, first.data, first.len);
        out->data[first.len] = '/';
        memcpy(out->data + first.len + 1, second.data, second.len);
    }
    return status;
}

static npa_status file_op(nopen_api_ctx_t *ctx, npa_handle fs, npa_file_op op,
                          npa_span path, npa_span data, npa_buf *buffer, npa_value *value)
{
    npa_slot *slot = npa_slot_for(ctx, fs);
    if (!slot || (slot->kind != NPA_ASSETS && slot->kind != NPA_SAVE) ||
        (slot->kind == NPA_ASSETS && (op == NPA_FILE_WRITE || op == NPA_FILE_DELETE)))
        return NPA_DENIED;
    return npa_file_service_op(ctx, (npa_service)slot->kind, op, path, data, buffer, value);
}

npa_status npa_file_service_op(nopen_api_ctx_t *ctx, npa_service service, npa_file_op op,
                               npa_span path, npa_span data, npa_buf *buffer, npa_value *value)
{
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa_status status = op == NPA_FILE_LIST && !path.len ? NPA_OK : npa_path_validate(path);
    if (status != NPA_OK)
        return status;
    return ctx->host.file ? ctx->host.file(ctx->host.user, ctx, service,
                                          op, path, data, buffer, value) : NPA_IO;
}

npa_status npa_file_read(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, npa_buf *out)
{
    return out ? file_op(ctx, fs, NPA_FILE_READ, path, (npa_span){0}, out, NULL) : NPA_INVALID;
}

npa_status npa_file_write(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, npa_span data)
{
    return npa_span_valid(data) ? file_op(ctx, fs, NPA_FILE_WRITE, path, data, NULL, NULL) : NPA_INVALID;
}

npa_status npa_file_exists(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, bool *out)
{
    if (!out)
        return NPA_INVALID;
    npa_status status = file_op(ctx, fs, NPA_FILE_EXISTS, path, (npa_span){0}, NULL, NULL);
    if (status == NPA_OK || status == NPA_NOT_FOUND) {
        *out = status == NPA_OK;
        return NPA_OK;
    }
    return status;
}

npa_status npa_file_delete(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path)
{
    return file_op(ctx, fs, NPA_FILE_DELETE, path, (npa_span){0}, NULL, NULL);
}

npa_status npa_file_list(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, npa_value *out)
{
    return out ? file_op(ctx, fs, NPA_FILE_LIST, path, (npa_span){0}, NULL, out) : NPA_INVALID;
}
