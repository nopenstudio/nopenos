#include "internal2.h"
#include <float.h>
#include <math.h>

_Static_assert(sizeof(float) == 4 && sizeof(double) == 8 && FLT_RADIX == 2 &&
               FLT_MANT_DIG == 24 && DBL_MANT_DIG == 53, "API 2 requires IEEE binary32 and binary64");

typedef struct {
    size_t refs, length;
    unsigned char data[];
} backing;

typedef struct {
    backing *block;
    size_t offset, length;
} bytes;

static void drop_bytes(nopen_api_ctx_t *ctx, void *payload)
{
    bytes *view = payload;
    backing *block = view->block;
    if (!--block->refs) {
        ctx->extension_bytes -= sizeof(*block) + block->length;
        free(block);
    }
    ctx->extension_bytes -= sizeof(*view);
    free(view);
}

static npa_status add_view(nopen_api_ctx_t *ctx, backing *block, size_t offset,
                            size_t length, npa_handle *out)
{
    if (sizeof(bytes) > NPA2_BUFFER_BUDGET - ctx->extension_bytes)
        return NPA_LIMIT;
    bytes *view = malloc(sizeof(*view));
    if (!view)
        return NPA_NOMEM;
    *view = (bytes){block, offset, length};
    npa_status status = npa_insert_owned(ctx, NPA2_BYTES_SLOT, view, drop_bytes, out);
    if (status != NPA_OK) {
        free(view);
        return status;
    }
    ++block->refs;
    ctx->extension_bytes += sizeof(*view);
    return NPA_OK;
}

static npa_status allocate(nopen_api_ctx_t *ctx, size_t len, npa_handle *handle, unsigned char **data)
{
    if (!handle)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    if (len > NPA_MAX_BYTES || len + sizeof(backing) > NPA2_BUFFER_BUDGET - ctx->extension_bytes)
        return NPA_LIMIT;
    backing *block = malloc(sizeof(*block) + len);
    if (!block)
        return NPA_NOMEM;
    *block = (backing){0, len};
    ctx->extension_bytes += sizeof(*block) + len;
    status = add_view(ctx, block, 0, len, handle);
    if (status == NPA_OK) {
        *data = block->data;
    } else {
        ctx->extension_bytes -= sizeof(*block) + len;
        free(block);
    }
    return status;
}

static npa_status fill(nopen_api_ctx_t *ctx, unsigned char *data, npa_span src, size_t len)
{
    for (size_t at = 0; at < len;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t take = len - at > 65536 ? 65536 : len - at;
        if (src.data)
            memcpy(data + at, src.data + at, take);
        else
            memset(data + at, 0, take);
        at += take;
    }
    return NPA_OK;
}

static npa_status create(nopen_api_ctx_t *ctx, npa_span src, size_t len, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    unsigned char *data;
    npa_handle handle;
    npa_status status = allocate(ctx, len, &handle, &data);
    if (status != NPA_OK)
        return status;
    status = fill(ctx, data, src, len);
    if (status == NPA_OK)
        *out = handle;
    else
        npa_close(ctx, handle);
    return status;
}

npa_status npa2_bytes_new(nopen_api_ctx_t *ctx, size_t len, npa_handle *out)
{
    return create(ctx, (npa_span){0}, len, out);
}

npa_status npa2_bytes_from(nopen_api_ctx_t *ctx, npa_span src, npa_handle *out)
{
    return npa_span_valid(src) ? create(ctx, src, src.len, out) : NPA_INVALID;
}

npa_status npa2_bytes_view(nopen_api_ctx_t *ctx, npa_handle h, npa_span *out)
{
    const bytes *view = npa2_payload(ctx, h, NPA2_BYTES_SLOT);
    if (!view || !out)
        return view ? NPA_INVALID : NPA_DENIED;
    *out = (npa_span){(const char *)view->block->data + view->offset, view->length};
    return NPA_OK;
}

npa_status npa2_bytes_slice(nopen_api_ctx_t *ctx, npa_handle h, size_t at, size_t len, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    const bytes *view = npa2_payload(ctx, h, NPA2_BYTES_SLOT);
    if (!view)
        return NPA_DENIED;
    if (at > view->length || len > view->length - at)
        return NPA_RANGE;
    return add_view(ctx, view->block, view->offset + at, len, out);
}

npa_status npa2_bytes_concat(nopen_api_ctx_t *ctx, npa_handle a, npa_handle b, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    npa_span left, right;
    npa_status status = npa2_bytes_view(ctx, a, &left);
    if (status != NPA_OK)
        return status;
    status = npa2_bytes_view(ctx, b, &right);
    if (status != NPA_OK)
        return status;
    unsigned char *data;
    npa_handle handle;
    status = allocate(ctx, left.len + right.len, &handle, &data);
    if (status != NPA_OK)
        return status;
    status = fill(ctx, data, left, left.len);
    if (status == NPA_OK)
        status = fill(ctx, data + left.len, right, right.len);
    if (status == NPA_OK)
        *out = handle;
    else
        npa_close(ctx, handle);
    return status;
}

npa_status npa2_bytes_copy(nopen_api_ctx_t *ctx, npa_handle h, npa_handle *out)
{
    npa_span src;
    npa_status status = npa2_bytes_view(ctx, h, &src);
    return status == NPA_OK ? npa2_bytes_from(ctx, src, out) : status;
}

static npa_status field(nopen_api_ctx_t *ctx, npa_handle h, size_t at, npa2_number number,
                         npa2_order order, unsigned char **p, unsigned *width)
{
    static const unsigned sizes[] = {1, 2, 4, 8, 4, 8, 4, 8};
    if ((unsigned)number >= sizeof(sizes) / sizeof(sizes[0]) || (order != NPA2_LE && order != NPA2_BE))
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    const bytes *view = npa2_payload(ctx, h, NPA2_BYTES_SLOT);
    if (!view)
        return NPA_DENIED;
    *width = sizes[number];
    if (at > view->length || *width > view->length - at)
        return NPA_RANGE;
    *p = view->block->data + view->offset + at;
    return NPA_OK;
}

npa_status npa2_bytes_read(nopen_api_ctx_t *ctx, npa_handle h, size_t at, npa2_number number,
                             npa2_order order, uint64_t *out)
{
    if (!out)
        return NPA_INVALID;
    unsigned char *p;
    unsigned width;
    npa_status status = field(ctx, h, at, number, order, &p, &width);
    if (status != NPA_OK)
        return status;
    uint64_t word = 0;
    for (unsigned i = 0; i < width; ++i)
        word |= (uint64_t)p[order == NPA2_LE ? i : width - 1u - i] << (i * 8u);
    if (number == NPA2_I32 && (word & UINT64_C(0x80000000)))
        word |= UINT64_C(0xffffffff00000000);
    if (number == NPA2_F32) {
        float fp;
        uint32_t raw = (uint32_t)word;
        memcpy(&fp, &raw, sizeof(fp));
        double wide = fp;
        memcpy(&word, &wide, sizeof(word));
    }
    *out = word;
    return NPA_OK;
}

npa_status npa2_bytes_write(nopen_api_ctx_t *ctx, npa_handle h, size_t at, npa2_number number,
                              npa2_order order, uint64_t word)
{
    unsigned char *p;
    unsigned width;
    npa_status status = field(ctx, h, at, number, order, &p, &width);
    if (status != NPA_OK)
        return status;
    if (number < NPA2_U64 && word >> (width * 8u))
        return NPA_RANGE;
    if (number == NPA2_I32 &&
        word > INT32_MAX && word < UINT64_C(0xffffffff80000000))
        return NPA_RANGE;
    if (number == NPA2_F32) {
        double wide;
        memcpy(&wide, &word, sizeof(wide));
        if (isfinite(wide) && fabs(wide) > FLT_MAX)
            return NPA_RANGE;
        float fp = (float)wide;
        uint32_t raw;
        memcpy(&raw, &fp, sizeof(raw));
        word = raw;
    }
    for (unsigned i = 0; i < width; ++i)
        p[order == NPA2_LE ? i : width - 1u - i] = (unsigned char)(word >> (i * 8u));
    return NPA_OK;
}

static npa_status convert(nopen_api_ctx_t *ctx, npa_span src, npa2_encoding encoding,
                           bool decode, npa_buf *out)
{
    if (!out || !npa_span_valid(src) || (unsigned)encoding > NPA2_BASE64)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    npa_builder b = {0};
    if (encoding == NPA2_UTF8) {
        for (size_t i = 0, count = 0; i < src.len; ++count) {
            uint32_t cp;
            if (!(count & 1023u) && npa_cancelled(ctx))
                return NPA_CANCELLED;
            if (!npa_utf8_next(src, &i, &cp))
                return NPA_INVALID;
        }
        status = npa2_append(ctx, &b, src, NPA_MAX_BYTES);
    } else {
        size_t chunk = encoding == NPA2_BASE64 && !decode ? 12288u : 16384u;
        for (size_t at = 0; at < src.len && status == NPA_OK;) {
            size_t take = src.len - at > chunk ? chunk : src.len - at;
            if (npa_cancelled(ctx)) {
                status = NPA_CANCELLED;
                break;
            }
            npa_span part = {src.data + at, take};
            if (decode && encoding == NPA2_BASE64 && at + take < src.len &&
                memchr(part.data, '=', part.len)) {
                status = NPA_INVALID;
                break;
            }
            npa_buf converted = {0};
            if (encoding == NPA2_HEX)
                status = decode ? npa_hex_decode(part, &converted) : npa_hex_encode(part, &converted);
            else
                status = decode ? npa_base64_decode(part, &converted) : npa_base64_encode(part, &converted);
            if (status == NPA_OK)
                status = npa_add(&b, converted.data, converted.len, NPA_MAX_BYTES);
            npa_buf_free(&converted);
            at += take;
        }
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}

npa_status npa2_bytes_encode(nopen_api_ctx_t *ctx, npa_handle h, npa2_encoding enc, npa_buf *out)
{
    npa_span src;
    npa_status status = npa2_bytes_view(ctx, h, &src);
    return status == NPA_OK ? convert(ctx, src, enc, false, out) : status;
}

npa_status npa2_bytes_decode(nopen_api_ctx_t *ctx, npa_span src, npa2_encoding enc, npa_handle *out)
{
    npa_buf decoded = {0};
    npa_status status = convert(ctx, src, enc, true, &decoded);
    if (status == NPA_OK)
        status = npa2_bytes_from(ctx, npa2_span(decoded), out);
    npa_buf_free(&decoded);
    return status;
}
