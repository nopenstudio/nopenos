#include "internal2.h"

#define STORE_HEADER 16u
#define STORE_KEY_MAX 4096u

typedef struct {
    npa_handle save;
    npa_collection_data *map;
    npa_value path;
    size_t serialized;
    bool dirty, direct_save;
} store;

static void drop_store(nopen_api_ctx_t *ctx, void *payload)
{
    store *db = payload;
    (void)ctx;
    npa_collection_drop(NPA_MAP, db->map);
    npa_drop(db->path);
    free(db);
}

static npa_status blob(nopen_api_ctx_t *ctx, npa_span src, npa_value *out)
{
    npa_builder b = {0};
    npa_status status = npa2_append(ctx, &b, src, NPA_MAX_BYTES);
    if (status == NPA_OK)
        status = npa_adopt(NPA_TEXT, b.data, b.len, 0, out);
    if (status != NPA_OK)
        free(b.data);
    return status;
}

static npa_status put(nopen_api_ctx_t *ctx, store *db, npa_span key, npa_span bytes)
{
    if (!npa_span_valid(key) || !npa_span_valid(bytes) || key.len > STORE_KEY_MAX)
        return NPA_INVALID;
    npa_value previous;
    npa_status status = npa_map_get(ctx, db->map, key, &previous);
    size_t former = 0;
    if (status == NPA_OK) {
        former = 8u + key.len + npa_string_view(previous).len;
        npa_drop(previous);
    } else if (status != NPA_NOT_FOUND) {
        return status;
    }
    size_t changed = db->serialized - former + 8u + key.len + bytes.len;
    if (changed > NPA_MAX_BYTES)
        return NPA_LIMIT;
    npa_value value;
    status = blob(ctx, bytes, &value);
    if (status == NPA_OK) {
        status = npa_map_put(ctx, db->map, false, key, value);
        npa_drop(value);
    }
    if (status == NPA_OK) {
        db->serialized = changed;
        db->dirty = true;
    }
    return status;
}

static npa_status restore(nopen_api_ctx_t *ctx, store *db, npa_span file)
{
    if (file.len < STORE_HEADER || memcmp(file.data, "NKV1", 4) ||
        npa2_load_le(file.data + 8, 4) != file.len)
        return NPA_INVALID;
    uint32_t count = npa2_load_le(file.data + 4, 4), crc;
    if (count > (file.len - STORE_HEADER) / 8u || count > NPA_MAX_ITEMS)
        return NPA_INVALID;
    npa_span body = {file.data + STORE_HEADER, file.len - STORE_HEADER};
    npa_status status = npa2_crc32(ctx, body, &crc);
    if (status != NPA_OK)
        return status;
    if (crc != npa2_load_le(file.data + 12, 4))
        return NPA_INVALID;
    size_t at = 0;
    npa_span previous = {0};
    for (uint32_t i = 0; i < count; ++i) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        if (body.len - at < 8u)
            return NPA_INVALID;
        size_t key_len = npa2_load_le(body.data + at, 4);
        size_t value_len = npa2_load_le(body.data + at + 4, 4);
        at += 8u;
        if (key_len > STORE_KEY_MAX || key_len > body.len - at || value_len > body.len - at - key_len)
            return NPA_INVALID;
        npa_span key = {body.data + at, key_len};
        if (i && npa_compare(previous, key) >= 0)
            return NPA_INVALID;
        at += key_len;
        status = put(ctx, db, key, (npa_span){body.data + at, value_len});
        if (status != NPA_OK)
            return status;
        previous = key;
        at += value_len;
    }
    if (at != body.len)
        return NPA_INVALID;
    db->dirty = false;
    return NPA_OK;
}

static npa_status open_store(nopen_api_ctx_t *ctx, npa_handle save, bool direct, npa_span path, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    if (direct) {
        if (!ctx->host.authorize)
            return NPA_DENIED;
        status = ctx->host.authorize(ctx->host.user, NPA_SAVE);
        if (status != NPA_OK)
            return status;
    } else {
        const npa_slot *grant = npa_slot_for(ctx, save);
        if (!grant || grant->kind != NPA_SAVE)
            return NPA_DENIED;
    }
    status = npa_path_validate(path);
    if (status != NPA_OK)
        return status;
    for (uint32_t i = 0; i < ctx->slot_count; ++i) {
        const npa_slot *slot = &ctx->slots[i];
        if (slot->kind == NPA2_STORE_SLOT) {
            const store *open_db = slot->data;
            if (npa_compare(npa_string_view(open_db->path), path) == 0)
                return NPA_DENIED;
        }
    }
    store *db = calloc(1, sizeof(*db));
    if (!db)
        return NPA_NOMEM;
    db->save = save;
    db->direct_save = direct;
    db->serialized = STORE_HEADER;
    status = npa_string(path, &db->path);
    if (status == NPA_OK) {
        db->map = npa_map_create();
        if (!db->map)
            status = NPA_NOMEM;
    }
    if (status == NPA_OK) {
        npa_buf bytes = {0};
        status = npa_file_service_op(ctx, NPA_SAVE, NPA_FILE_READ, path, (npa_span){0}, &bytes, NULL);
        if (status == NPA_OK)
            status = restore(ctx, db, npa2_span(bytes));
        else if (status == NPA_NOT_FOUND) {
            status = NPA_OK;
            db->dirty = true;
        }
        npa_buf_free(&bytes);
    }
    if (status == NPA_OK)
        status = npa_insert_owned(ctx, NPA2_STORE_SLOT, db, drop_store, out);
    if (status != NPA_OK)
        drop_store(ctx, db);
    return status;
}

npa_status npa2_store_open(nopen_api_ctx_t *ctx, npa_handle save, npa_span path, npa_handle *out)
{
    return open_store(ctx, save, false, path, out);
}

npa_status npa2_store_open_authorized(nopen_api_ctx_t *ctx, npa_span path, npa_handle *out)
{
    return open_store(ctx, 0, true, path, out);
}

static npa_status get_db(nopen_api_ctx_t *ctx, npa_handle h, store **out)
{
    store *db = npa2_payload(ctx, h, NPA2_STORE_SLOT);
    if (!db)
        return NPA_DENIED;
    npa_status status = npa2_ready(ctx);
    const npa_slot *save = npa_slot_for(ctx, db->save);
    if (status == NPA_OK && !db->direct_save && (!save || save->kind != NPA_SAVE))
        status = NPA_DENIED;
    if (status == NPA_OK)
        *out = db;
    return status;
}

npa_status npa2_store_put(nopen_api_ctx_t *ctx, npa_handle h, npa_span key, npa_span src)
{
    store *db;
    npa_status status = get_db(ctx, h, &db);
    return status == NPA_OK ? put(ctx, db, key, src) : status;
}

npa_status npa2_store_get(nopen_api_ctx_t *ctx, npa_handle h, npa_span key, npa_buf *out)
{
    if (!out)
        return NPA_INVALID;
    store *db;
    npa_status status = get_db(ctx, h, &db);
    npa_value value;
    if (status == NPA_OK)
        status = npa_map_get(ctx, db->map, key, &value);
    if (status == NPA_OK) {
        npa_builder b = {0};
        status = npa2_append(ctx, &b, npa_string_view(value), NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa_finish(&b, out);
        free(b.data);
        npa_drop(value);
    }
    return status;
}

npa_status npa2_store_has(nopen_api_ctx_t *ctx, npa_handle h, npa_span key, bool *out)
{
    store *db;
    npa_status status = get_db(ctx, h, &db);
    return status == NPA_OK ? npa_map_has(ctx, db->map, key, out) : status;
}

npa_status npa2_store_remove(nopen_api_ctx_t *ctx, npa_handle h, npa_span key, bool *out)
{
    if (!out)
        return NPA_INVALID;
    store *db;
    npa_status status = get_db(ctx, h, &db);
    if (status != NPA_OK)
        return status;
    npa_value old;
    status = npa_map_get(ctx, db->map, key, &old);
    if (status == NPA_NOT_FOUND) {
        *out = false;
        return NPA_OK;
    }
    if (status != NPA_OK)
        return status;
    status = npa_map_remove(ctx, db->map, key, out);
    if (status == NPA_OK && *out) {
        db->serialized -= 8u + key.len + npa_string_view(old).len;
        db->dirty = true;
    }
    npa_drop(old);
    return status;
}

static void swap_value(npa_value *a, npa_value *b)
{
    npa_value temp = *a;
    *a = *b;
    *b = temp;
}

static void sift(npa_value *keys, size_t at, size_t end)
{
    while (at < end / 2) {
        size_t child = 2u * at + 1u;
        if (child + 1u < end &&
            npa_compare(npa_string_view(keys[child]), npa_string_view(keys[child + 1])) < 0)
            ++child;
        if (npa_compare(npa_string_view(keys[at]), npa_string_view(keys[child])) >= 0)
            break;
        swap_value(&keys[at], &keys[child]);
        at = child;
    }
}

static npa_status sort_keys(nopen_api_ctx_t *ctx, npa_value list)
{
    npa_value *keys = list.as.node->as.items;
    size_t count = npa_count(list);
    for (size_t i = count / 2; i; --i) {
        if (!(i & 63u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        sift(keys, i - 1u, count);
    }
    for (size_t end = count; end > 1;) {
        if (!(end & 63u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        swap_value(&keys[0], &keys[--end]);
        sift(keys, 0, end);
    }
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

npa_status npa2_store_keys(nopen_api_ctx_t *ctx, npa_handle h, npa_value *out)
{
    if (!out)
        return NPA_INVALID;
    store *db;
    npa_status status = get_db(ctx, h, &db);
    npa_value keys;
    if (status == NPA_OK)
        status = npa_map_keys(ctx, db->map, &keys);
    if (status == NPA_OK) {
        status = sort_keys(ctx, keys);
        if (status == NPA_OK)
            *out = keys;
        else
            npa_drop(keys);
    }
    return status;
}

npa_status npa2_store_count(nopen_api_ctx_t *ctx, npa_handle h, size_t *out)
{
    if (!out)
        return NPA_INVALID;
    store *db;
    npa_status status = get_db(ctx, h, &db);
    if (status == NPA_OK)
        *out = npa_map_count(db->map);
    return status;
}

npa_status npa2_store_commit(nopen_api_ctx_t *ctx, npa_handle h)
{
    store *db;
    npa_status status = get_db(ctx, h, &db);
    if (status != NPA_OK || !db->dirty)
        return status;
    npa_value keys;
    status = npa2_store_keys(ctx, h, &keys);
    if (status != NPA_OK)
        return status;

    npa_builder b = {0};
    char header[STORE_HEADER] = "NKV1";
    npa2_put_le(header + 4, npa_count(keys), 4);
    npa2_put_le(header + 8, db->serialized, 4);
    status = npa_add(&b, header, sizeof(header), db->serialized);
    for (size_t i = 0; i < npa_count(keys) && status == NPA_OK; ++i) {
        npa_value key, value;
        status = npa_at(keys, i, &key);
        if (status != NPA_OK)
            break;
        npa_span name = npa_string_view(key);
        status = npa_map_get(ctx, db->map, name, &value);
        if (status != NPA_OK)
            break;
        npa_span data = npa_string_view(value);
        char lengths[8];
        npa2_put_le(lengths, name.len, 4);
        npa2_put_le(lengths + 4, data.len, 4);
        status = npa_add(&b, lengths, 8, db->serialized);
        if (status == NPA_OK)
            status = npa2_append(ctx, &b, name, db->serialized);
        if (status == NPA_OK)
            status = npa2_append(ctx, &b, data, db->serialized);
        npa_drop(value);
    }
    if (status == NPA_OK && b.len != db->serialized)
        status = NPA_INVALID;
    uint32_t crc;
    if (status == NPA_OK)
        status = npa2_crc32(ctx, (npa_span){b.data + STORE_HEADER, b.len - STORE_HEADER}, &crc);
    if (status == NPA_OK) {
        npa2_put_le(b.data + 12, crc, 4);
        status = npa_file_service_op(ctx, NPA_SAVE, NPA_FILE_WRITE, npa_string_view(db->path),
                                     (npa_span){b.data, b.len}, NULL, NULL);
    }
    if (status == NPA_OK)
        db->dirty = false;
    npa_drop(keys);
    free(b.data);
    return status;
}

npa_status npa2_store_compact(nopen_api_ctx_t *ctx, npa_handle h)
{
    store *db;
    npa_status status = get_db(ctx, h, &db);
    if (status != NPA_OK)
        return status;
    npa_collection_data *compact = npa_map_create();
    if (!compact)
        return NPA_NOMEM;
    npa_value keys = {0};
    status = npa_map_keys(ctx, db->map, &keys);
    for (size_t i = 0; status == NPA_OK && i < npa_count(keys); ++i) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        npa_value key, value;
        status = npa_at(keys, i, &key);
        if (status != NPA_OK)
            break;
        npa_span name = npa_string_view(key);
        status = npa_map_get(ctx, db->map, name, &value);
        if (status == NPA_OK) {
            status = npa_map_put(ctx, compact, false, name, value);
            npa_drop(value);
        }
    }
    if (status == NPA_OK)
        status = npa2_store_commit(ctx, h);
    if (status == NPA_OK) {
        npa_collection_drop(NPA_MAP, db->map);
        db->map = compact;
    } else {
        npa_collection_drop(NPA_MAP, compact);
    }
    npa_drop(keys);
    return status;
}

npa_status npa2_store_close(nopen_api_ctx_t *ctx, npa_handle h)
{
    npa_status status = npa2_store_commit(ctx, h);
    return status == NPA_OK ? npa_close(ctx, h) : status;
}
