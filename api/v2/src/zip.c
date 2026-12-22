#include "internal2.h"

#define ZIP_LOCAL UINT32_C(0x04034b50)
#define ZIP_CENTRAL UINT32_C(0x02014b50)
#define ZIP_END UINT32_C(0x06054b50)
#define ZIP_DESCRIPTOR UINT32_C(0x08074b50)
#define ZIP_MAX_ENTRIES 4096u

typedef struct {
    npa_value name;
    npa_buf compressed; /* owned only when building */
    size_t compressed_len, length, start, data, end;
    uint32_t crc;
    uint16_t method;
    bool directory;
} entry;

typedef struct {
    entry *items;
    size_t count, capacity, inflated, payload;
    npa_buf file;
} zip;

static void drop_zip(nopen_api_ctx_t *ctx, void *payload)
{
    (void)ctx;
    zip *z = payload;
    for (size_t i = 0; i < z->count; ++i) {
        npa_drop(z->items[i].name);
        npa_buf_free(&z->items[i].compressed);
    }
    npa_buf_free(&z->file);
    free(z->items);
    free(z);
}

static npa_status reserve_entry(zip *z)
{
    if (z->count == ZIP_MAX_ENTRIES)
        return NPA_LIMIT;
    if (z->count == z->capacity) {
        size_t next = z->capacity ? z->capacity * 2u : 16u;
        entry *entries = realloc(z->items, next * sizeof(*entries));
        if (!entries)
            return NPA_NOMEM;
        z->items = entries;
        z->capacity = next;
    }
    return NPA_OK;
}

static entry *find_entry(zip *z, npa_span name)
{
    for (size_t i = 0; i < z->count; ++i) {
        if (!npa_compare(name, npa_string_view(z->items[i].name)))
            return &z->items[i];
    }
    return NULL;
}

static npa_status entry_path(npa_span name, bool *directory)
{
    if (!npa_span_valid(name) || !name.len || name.len > 4096)
        return NPA_INVALID;
    *directory = name.data[name.len - 1u] == '/';
    if (*directory)
        --name.len;
    return npa_path_validate(name);
}

npa_status npa2_zip_new(nopen_api_ctx_t *ctx, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    zip *z = calloc(1, sizeof(*z));
    if (!z)
        return NPA_NOMEM;
    status = npa_insert_owned(ctx, NPA2_ZIP_SLOT, z, drop_zip, out);
    if (status != NPA_OK)
        drop_zip(ctx, z);
    return status;
}

npa_status npa2_zip_add(nopen_api_ctx_t *ctx, npa_handle h, npa_span name, npa_span src)
{
    zip *z = npa2_payload(ctx, h, NPA2_ZIP_SLOT);
    if (!z || z->file.data)
        return NPA_DENIED;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    bool directory;
    status = entry_path(name, &directory);
    if (status != NPA_OK)
        return status;
    if (!npa_span_valid(src) || (directory && src.len))
        return NPA_INVALID;
    if (src.len > NPA_MAX_BYTES - z->inflated)
        return NPA_LIMIT;
    if (find_entry(z, name))
        return NPA_INVALID;
    status = reserve_entry(z);
    if (status != NPA_OK)
        return status;

    entry item = {.directory = directory, .length = src.len};
    if (src.len) {
        status = npa2_deflate(ctx, src, &item.compressed);
        if (status == NPA_OK && item.compressed.len < src.len)
            item.method = 8;
        if (status == NPA_LIMIT || (status == NPA_OK && !item.method)) {
            npa_buf_free(&item.compressed);
            npa_builder copy = {0};
            status = npa2_append(ctx, &copy, src, NPA_MAX_BYTES);
            if (status == NPA_OK)
                status = npa_finish(&copy, &item.compressed);
            free(copy.data);
        }
    }
    item.compressed_len = item.compressed.len;
    size_t cost = 76u + 2u * name.len + item.compressed_len;
    if (status == NPA_OK && cost > NPA_MAX_BYTES - 22u - z->payload)
        status = NPA_LIMIT;
    if (status == NPA_OK)
        status = npa2_crc32(ctx, src, &item.crc);
    if (status == NPA_OK)
        status = npa_string(name, &item.name);
    if (status == NPA_OK) {
        z->items[z->count++] = item;
        z->inflated += src.len;
        z->payload += cost;
    } else {
        npa_buf_free(&item.compressed);
    }
    return status;
}

static void header_fields(char *p, const entry *item, npa_span name)
{
    npa2_put_le(p, 20, 2);
    npa2_put_le(p + 2, 1u << 11, 2); /* UTF-8, no descriptor */
    npa2_put_le(p + 4, item->method, 2);
    npa2_put_le(p + 8, 0x21, 2); /* DOS date 1980-01-01 */
    npa2_put_le(p + 10, item->crc, 4);
    npa2_put_le(p + 14, item->compressed_len, 4);
    npa2_put_le(p + 18, item->length, 4);
    npa2_put_le(p + 22, name.len, 2);
}

npa_status npa2_zip_write(nopen_api_ctx_t *ctx, npa_handle h, npa_buf *out)
{
    zip *z = npa2_payload(ctx, h, NPA2_ZIP_SLOT);
    if (!z)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    if (z->file.data) {
        npa_builder copy = {0};
        status = npa2_append(ctx, &copy, npa2_span(z->file), NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa_finish(&copy, out);
        free(copy.data);
        return status;
    }
    npa_builder b = {0};
    for (size_t i = 0; i < z->count && status == NPA_OK; ++i) {
        entry *item = &z->items[i];
        npa_span name = npa_string_view(item->name);
        item->start = b.len;
        char header[30] = {0};
        npa2_put_le(header, ZIP_LOCAL, 4);
        header_fields(header + 4, item, name);
        status = npa_add(&b, header, sizeof(header), NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa2_append(ctx, &b, name, NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa2_append(ctx, &b, npa2_span(item->compressed), NPA_MAX_BYTES);
    }
    size_t central = b.len;
    for (size_t i = 0; i < z->count && status == NPA_OK; ++i) {
        const entry *item = &z->items[i];
        npa_span name = npa_string_view(item->name);
        char header[46] = {0};
        npa2_put_le(header, ZIP_CENTRAL, 4);
        npa2_put_le(header + 4, 0x314, 2); /* UNIX, ZIP 2.0 */
        header_fields(header + 6, item, name);
        npa2_put_le(header + 38, item->directory ? UINT32_C(0x41ed0010) : UINT32_C(0x81a40000), 4);
        npa2_put_le(header + 42, item->start, 4);
        status = npa_add(&b, header, sizeof(header), NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa2_append(ctx, &b, name, NPA_MAX_BYTES);
    }
    if (status == NPA_OK) {
        char footer[22] = {0};
        npa2_put_le(footer, ZIP_END, 4);
        npa2_put_le(footer + 8, z->count, 2);
        npa2_put_le(footer + 10, z->count, 2);
        npa2_put_le(footer + 12, b.len - central, 4);
        npa2_put_le(footer + 16, central, 4);
        status = npa_add(&b, footer, sizeof(footer), NPA_MAX_BYTES);
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}

static bool fits(size_t base, size_t count, size_t boundary)
{
    return base <= boundary && count <= boundary - base;
}

static bool record_meta(const char *record, const entry *item)
{
    return npa2_load_le(record, 4) == item->crc &&
           npa2_load_le(record + 4, 4) == item->compressed_len &&
           npa2_load_le(record + 8, 4) == item->length;
}

static npa_status check_extra(nopen_api_ctx_t *ctx, npa_span extra, npa_span name)
{
    for (size_t at = 0; at < extra.len;) {
        if (!fits(at, 4, extra.len))
            return NPA_INVALID;
        uint32_t kind = npa2_load_le(extra.data + at, 2);
        size_t len = npa2_load_le(extra.data + at + 2, 2);
        at += 4;
        if (!fits(at, len, extra.len))
            return NPA_INVALID;
        if (kind == 0x756eu || kind == 0x000du) /* UNIX fields can encode a link as extra data. */
            return NPA_DENIED;
        if (kind == 1u || kind == 0x9901u)
            return NPA_INVALID; /* ZIP64 and encryption are outside the classic ZIP profile. */
        if (kind == 0x7075u) { /* Info-ZIP Unicode path must agree with the checked name. */
            if (len < 5 || extra.data[at] != 1)
                return NPA_INVALID;
            npa_span unicode = {extra.data + at + 5, len - 5};
            bool directory;
            npa_status status = entry_path(unicode, &directory);
            if (status != NPA_OK)
                return status;
            uint32_t crc;
            status = npa2_crc32(ctx, name, &crc);
            if (status != NPA_OK)
                return status;
            if (crc != npa2_load_le(extra.data + at + 1, 4) || npa_compare(unicode, name))
                return NPA_DENIED;
        }
        at += len;
    }
    return NPA_OK;
}

static bool check_local(npa_span src, size_t limit, entry *item, npa_span name, uint32_t flags)
{
    size_t at = item->start;
    if (!fits(at, 30, limit))
        return false;
    const char *local = src.data + at;
    if (npa2_load_le(local, 4) != ZIP_LOCAL || npa2_load_le(local + 6, 2) != flags ||
        npa2_load_le(local + 8, 2) != item->method || npa2_load_le(local + 26, 2) != name.len)
        return false;
    size_t extra = npa2_load_le(local + 28, 2);
    at += 30;
    if (!fits(at, name.len + extra, limit) || memcmp(src.data + at, name.data, name.len))
        return false;
    at += name.len + extra;
    if (!fits(at, item->compressed_len, limit))
        return false;
    item->data = at;
    at += item->compressed_len;
    if (flags & 8u) {
        if (!fits(at, 12, limit))
            return false;
        /* A descriptor is allowed with or without the optional signature. */
        if (record_meta(src.data + at, item)) {
            at += 12;
        } else {
            if (!fits(at, 16, limit) || npa2_load_le(src.data + at, 4) != ZIP_DESCRIPTOR ||
                !record_meta(src.data + at + 4, item))
                return false;
            at += 16;
        }
    } else if (!record_meta(local + 14, item)) {
        return false;
    }
    item->end = at;
    return true;
}

static int by_start(const void *a, const void *b)
{
    const entry *left = a, *right = b;
    return (left->start > right->start) - (left->start < right->start);
}

static int by_name(const void *a, const void *b)
{
    const entry *left = a, *right = b;
    return npa_compare(npa_string_view(left->name), npa_string_view(right->name));
}

static npa_status parse_zip(nopen_api_ctx_t *ctx, zip *z, npa_span src)
{
    if (src.len < 22)
        return NPA_INVALID;
    size_t end = src.len - 22;
    size_t min = end > 65535 ? end - 65535 : 0;
    while (npa2_load_le(src.data + end, 4) != ZIP_END ||
           npa2_load_le(src.data + end + 20, 2) != src.len - end - 22u) {
        if (end == min)
            return NPA_INVALID;
        if (!(end & 4095u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        --end;
    }
    const char *footer = src.data + end;
    unsigned count = npa2_load_le(footer + 10, 2);
    size_t central = npa2_load_le(footer + 16, 4);
    if (npa2_load_le(footer + 4, 4) || npa2_load_le(footer + 8, 2) != count ||
        central > end || end - central != npa2_load_le(footer + 12, 4) ||
        count > (end - central) / 46)
        return NPA_INVALID;
    if (count > ZIP_MAX_ENTRIES)
        return NPA_LIMIT;
    size_t at = central;
    for (unsigned i = 0; i < count; ++i) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        if (!fits(at, 46, end) || npa2_load_le(src.data + at, 4) != ZIP_CENTRAL)
            return NPA_INVALID;
        const char *record = src.data + at;
        size_t name_len = npa2_load_le(record + 28, 2);
        size_t extra = npa2_load_le(record + 30, 2), comment = npa2_load_le(record + 32, 2);
        uint32_t attrs = npa2_load_le(record + 38, 4), mode = attrs >> 16;
        uint32_t flags = npa2_load_le(record + 8, 2);
        entry item = {.method = (uint16_t)npa2_load_le(record + 10, 2),
                      .crc = npa2_load_le(record + 16, 4),
                      .compressed_len = npa2_load_le(record + 20, 4),
                      .length = npa2_load_le(record + 24, 4),
                      .start = npa2_load_le(record + 42, 4)};
        if (!fits(at + 46u, name_len + extra + comment, end) ||
            (flags & ~UINT32_C(0x080e)) || npa2_load_le(record + 34, 2) ||
            (item.method != 0 && item.method != 8) || (item.method == 0 && item.length != item.compressed_len))
            return NPA_INVALID;
        npa_span name = {record + 46, name_len};
        npa_status status = entry_path(name, &item.directory);
        if (status != NPA_OK)
            return status;
        uint32_t kind = mode & 0170000u;
        if ((kind && kind != (item.directory ? 0040000u : 0100000u)) ||
            ((attrs & 16u) && !item.directory) || (attrs & 0x400u) ||
            (item.directory && item.length))
            return NPA_DENIED;
        if (!check_local(src, central, &item, name, flags))
            return NPA_INVALID;
        status = check_extra(ctx, (npa_span){name.data + name.len, extra}, name);
        if (status != NPA_OK)
            return status;
        size_t local_extra = item.start + 30u + name.len;
        status = check_extra(ctx, (npa_span){src.data + local_extra, item.data - local_extra}, name);
        if (status != NPA_OK)
            return status;
        if (item.length > NPA_MAX_BYTES - z->inflated ||
            (item.compressed_len < NPA_MAX_BYTES / NPA2_INFLATE_RATIO &&
             item.length > item.compressed_len * NPA2_INFLATE_RATIO + NPA2_INFLATE_GRACE))
            return NPA_LIMIT;
        status = reserve_entry(z);
        if (status == NPA_OK)
            status = npa_string(name, &item.name);
        if (status != NPA_OK)
            return status;
        z->items[z->count++] = item;
        z->inflated += item.length;
        at += 46u + name_len + extra + comment;
    }
    if (at != end)
        return NPA_INVALID;
    if (z->count > 1)
        qsort(z->items, z->count, sizeof(*z->items), by_start);
    size_t local_end = 0;
    for (size_t i = 0; i < z->count; ++i) {
        if (z->items[i].start != local_end)
            return NPA_INVALID;
        local_end = z->items[i].end;
    }
    if (local_end != central)
        return NPA_INVALID;
    if (z->count > 1)
        qsort(z->items, z->count, sizeof(*z->items), by_name);
    for (size_t i = 1; i < z->count; ++i) {
        if (!by_name(&z->items[i - 1], &z->items[i]))
            return NPA_INVALID;
    }
    return NPA_OK;
}

npa_status npa2_zip_open(nopen_api_ctx_t *ctx, npa_span src, npa_handle *out)
{
    if (!out || !npa_span_valid(src))
        return NPA_INVALID;
    npa_handle handle;
    npa_status status = npa2_zip_new(ctx, &handle);
    if (status != NPA_OK)
        return status;
    zip *z = npa2_payload(ctx, handle, NPA2_ZIP_SLOT);
    status = parse_zip(ctx, z, src);
    npa_builder copy = {0};
    if (status == NPA_OK)
        status = npa2_append(ctx, &copy, src, NPA_MAX_BYTES);
    if (status == NPA_OK)
        status = npa_finish(&copy, &z->file);
    free(copy.data);
    if (status == NPA_OK)
        *out = handle;
    else
        npa_close(ctx, handle);
    return status;
}

npa_status npa2_zip_list(nopen_api_ctx_t *ctx, npa_handle h, npa_value *out)
{
    const zip *z = npa2_payload(ctx, h, NPA2_ZIP_SLOT);
    if (!z)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    npa_value *names = z->count ? malloc(z->count * sizeof(*names)) : NULL;
    if (z->count && !names)
        return NPA_NOMEM;
    status = npa_adopt(NPA_LIST, names, z->count, 1, out);
    if (status == NPA_OK) {
        for (size_t i = 0; i < z->count; ++i)
            names[i] = npa_retain(z->items[i].name);
    } else {
        free(names);
    }
    return status;
}

npa_status npa2_zip_read(nopen_api_ctx_t *ctx, npa_handle h, npa_span name, size_t limit, npa_buf *out)
{
    zip *z = npa2_payload(ctx, h, NPA2_ZIP_SLOT);
    if (!z)
        return NPA_DENIED;
    if (!out || limit > NPA_MAX_BYTES)
        return NPA_INVALID;
    bool directory;
    npa_status status = entry_path(name, &directory);
    if (status != NPA_OK || directory)
        return status == NPA_OK ? NPA_INVALID : status;
    const entry *item = find_entry(z, name);
    if (!item)
        return NPA_NOT_FOUND;
    if (item->length > limit)
        return NPA_LIMIT;
    npa_span raw = {z->file.data ? z->file.data + item->data : item->compressed.data,
                    item->compressed_len};
    npa_buf result = {0};
    if (item->method == 8) {
        status = npa2_inflate(ctx, raw, item->length, &result);
    } else {
        npa_builder copy = {0};
        status = npa2_append(ctx, &copy, raw, limit);
        if (status == NPA_OK)
            status = npa_finish(&copy, &result);
        free(copy.data);
    }
    uint32_t crc;
    if (status == NPA_OK)
        status = npa2_crc32(ctx, npa2_span(result), &crc);
    if (status == NPA_OK && (result.len != item->length || crc != item->crc))
        status = NPA_INVALID;
    if (status == NPA_OK)
        *out = result;
    else
        npa_buf_free(&result);
    return status;
}
