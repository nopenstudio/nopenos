#include "internal.h"

#include <math.h>

typedef struct { uint64_t hash; npa_value key, value; } entry;
struct npa_collection_data {
    size_t count, capacity, occupied, head;
    union { entry *map; npa_value *seq; } as;
};
typedef npa_collection_data collection;

static uint64_t hash_key(npa_span key, uint64_t seed)
{
    uint64_t hash = UINT64_C(14695981039346656037) ^ seed;
    for (size_t i = 0; i < key.len; ++i)
        hash = (hash ^ (unsigned char)key.data[i]) * UINT64_C(1099511628211);
    return npa_mix(hash) | 2;
}

static bool live(const entry *item) { return item->hash > 1; }

static entry *search_slot(entry *table, size_t cap, uint64_t hash, npa_span key)
{
    entry *deleted = NULL;
    for (size_t i = (size_t)hash & (cap - 1);; i = (i + 1) & (cap - 1)) {
        entry *item = &table[i];
        if (!item->hash)
            return deleted ? deleted : item;
        if (item->hash == 1 && !deleted)
            deleted = item;
        if (item->hash == hash && npa_compare(key, npa_string_view(item->key)) == 0)
            return item;
    }
}

static npa_status resize_map(collection *c, size_t cap)
{
    entry *table = calloc(cap, sizeof(*table));
    if (!table)
        return NPA_NOMEM;
    for (size_t i = 0; i < c->capacity; ++i) {
        entry *item = &c->as.map[i];
        if (live(item))
            *search_slot(table, cap, item->hash, npa_string_view(item->key)) = *item;
    }
    free(c->as.map);
    c->as.map = table;
    c->capacity = cap;
    c->occupied = c->count;
    return NPA_OK;
}

void npa_collection_drop(uint32_t kind, void *data)
{
    if (!data)
        return;
    if (kind == NPA_VALUE_HANDLE) {
        npa_drop(*(npa_value *)data);
    } else {
        collection *c = data;
        if (kind == NPA_MAP || kind == NPA_SET) {
            for (size_t i = 0; i < c->capacity; ++i) {
                if (live(&c->as.map[i])) {
                    npa_drop(c->as.map[i].key);
                    npa_drop(c->as.map[i].value);
                }
            }
            free(c->as.map);
        } else {
            for (size_t i = 0; i < c->count; ++i)
                npa_drop(c->as.seq[(c->head + i) & (c->capacity - 1)]);
            free(c->as.seq);
        }
    }
    free(data);
}

npa_collection_data *npa_map_create(void)
{
    return calloc(1, sizeof(collection));
}

size_t npa_map_count(const npa_collection_data *map)
{
    return map->count;
}

npa_status npa_collection(nopen_api_ctx_t *ctx, npa_collection_kind kind, npa_handle *out)
{
    if (!ctx || !out || kind < NPA_MAP || kind > NPA_STACK)
        return NPA_INVALID;
    collection *c = npa_map_create();
    if (!c)
        return NPA_NOMEM;
    npa_status status = npa_insert_handle(ctx, kind, c, out);
    if (status != NPA_OK)
        free(c);
    return status;
}

static collection *map_for(nopen_api_ctx_t *ctx, npa_handle handle)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    return slot && (slot->kind == NPA_MAP || slot->kind == NPA_SET) ? slot->data : NULL;
}

npa_status npa_put(nopen_api_ctx_t *ctx, npa_handle handle, npa_span key, npa_value value)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || (slot->kind != NPA_MAP && slot->kind != NPA_SET))
        return NPA_DENIED;
    return npa_map_put(ctx, slot->data, slot->kind == NPA_SET, key, value);
}

npa_status npa_map_put(nopen_api_ctx_t *ctx, npa_collection_data *c, bool set,
                       npa_span key, npa_value value)
{
    if (!npa_span_valid(key))
        return NPA_INVALID;
    uint64_t hash = hash_key(key, ctx->hash_seed);
    entry *item = c->capacity ? search_slot(c->as.map, c->capacity, hash, key) : NULL;
    if (item && live(item)) {
        if (!set) {
            npa_value copy = npa_retain(value);
            npa_drop(item->value);
            item->value = copy;
        }
        return NPA_OK;
    }
    if (c->count == NPA_MAX_ITEMS)
        return NPA_LIMIT;

    if (!c->capacity || c->occupied >= c->capacity - c->capacity / 4) {
        size_t cap = !c->capacity ? 8 :
                     c->count >= c->capacity / 2 ? c->capacity * 2 : c->capacity;
        npa_status status = resize_map(c, cap);
        if (status != NPA_OK)
            return status;
        item = search_slot(c->as.map, c->capacity, hash, key);
    }
    npa_value owned_key;
    npa_status status = npa_string(key, &owned_key);
    if (status != NPA_OK)
        return status;
    if (!item->hash)
        ++c->occupied;
    ++c->count;
    *item = (entry){hash, owned_key, set ? npa_bool(true) : npa_retain(value)};
    return NPA_OK;
}

static entry *get_entry(nopen_api_ctx_t *ctx, collection *c, npa_span key)
{
    if (!c->capacity)
        return NULL;
    entry *item = search_slot(c->as.map, c->capacity, hash_key(key, ctx->hash_seed), key);
    return live(item) ? item : NULL;
}

npa_status npa_get(nopen_api_ctx_t *ctx, npa_handle handle, npa_span key, npa_value *out)
{
    collection *c = map_for(ctx, handle);
    return c ? npa_map_get(ctx, c, key, out) : NPA_DENIED;
}

npa_status npa_map_get(nopen_api_ctx_t *ctx, npa_collection_data *c, npa_span key, npa_value *out)
{
    if (!out || !npa_span_valid(key))
        return NPA_INVALID;
    entry *item = get_entry(ctx, c, key);
    if (!item)
        return NPA_NOT_FOUND;
    *out = npa_retain(item->value);
    return NPA_OK;
}

npa_status npa_has(nopen_api_ctx_t *ctx, npa_handle handle, npa_span key, bool *out)
{
    collection *c = map_for(ctx, handle);
    return c ? npa_map_has(ctx, c, key, out) : NPA_DENIED;
}

npa_status npa_map_has(nopen_api_ctx_t *ctx, npa_collection_data *c, npa_span key, bool *out)
{
    if (!out || !npa_span_valid(key))
        return NPA_INVALID;
    *out = get_entry(ctx, c, key) != NULL;
    return NPA_OK;
}

npa_status npa_remove(nopen_api_ctx_t *ctx, npa_handle handle, npa_span key, bool *out)
{
    collection *c = map_for(ctx, handle);
    return c ? npa_map_remove(ctx, c, key, out) : NPA_DENIED;
}

npa_status npa_map_remove(nopen_api_ctx_t *ctx, npa_collection_data *c, npa_span key, bool *out)
{
    if (!out || !npa_span_valid(key))
        return NPA_INVALID;
    entry *item = get_entry(ctx, c, key);
    *out = item != NULL;
    if (item) {
        npa_drop(item->key);
        npa_drop(item->value);
        *item = (entry){.hash = 1};
        --c->count;
    }
    return NPA_OK;
}

npa_status npa_keys(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out)
{
    collection *c = map_for(ctx, handle);
    return c ? npa_map_keys(NULL, c, out) : NPA_DENIED;
}

npa_status npa_map_keys(nopen_api_ctx_t *cancel, npa_collection_data *c, npa_value *out)
{
    if (!out)
        return NPA_INVALID;
    npa_value *list = c->count ? malloc(c->count * sizeof(*list)) : NULL;
    if (c->count && !list)
        return NPA_NOMEM;
    npa_status status = NPA_OK;
    size_t index = 0;
    for (size_t i = 0; i < c->capacity; ++i) {
        if (!(i & 255u) && npa_cancelled(cancel)) {
            status = NPA_CANCELLED;
            break;
        }
        if (live(&c->as.map[i]))
            list[index++] = npa_retain(c->as.map[i].key);
    }
    if (status == NPA_OK)
        status = npa_adopt(NPA_LIST, list, c->count, 1, out);
    if (status != NPA_OK) {
        while (index)
            npa_drop(list[--index]);
        free(list);
    }
    return status;
}

npa_status npa_size(nopen_api_ctx_t *ctx, npa_handle handle, size_t *out)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || slot->kind < NPA_MAP || slot->kind > NPA_STACK)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    *out = ((collection *)slot->data)->count;
    return NPA_OK;
}

npa_status npa_push(nopen_api_ctx_t *ctx, npa_handle handle, npa_value value)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || (slot->kind != NPA_QUEUE && slot->kind != NPA_STACK))
        return NPA_DENIED;
    collection *c = slot->data;
    if (c->count == NPA_MAX_ITEMS)
        return NPA_LIMIT;
    if (c->count == c->capacity) {
        size_t cap = c->capacity ? c->capacity * 2 : 8;
        npa_value *next = malloc(cap * sizeof(*next));
        if (!next)
            return NPA_NOMEM;
        for (size_t i = 0; i < c->count; ++i)
            next[i] = c->as.seq[(c->head + i) & (c->capacity - 1)];
        free(c->as.seq);
        c->as.seq = next;
        c->capacity = cap;
        c->head = 0;
    }
    c->as.seq[(c->head + c->count++) & (c->capacity - 1)] = npa_retain(value);
    return NPA_OK;
}

static npa_status seq_top(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out, bool pop)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || (slot->kind != NPA_QUEUE && slot->kind != NPA_STACK))
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    collection *c = slot->data;
    if (!c->count)
        return NPA_EMPTY;
    size_t index = slot->kind == NPA_QUEUE ? c->head : (c->head + c->count - 1) & (c->capacity - 1);
    *out = c->as.seq[index];
    if (pop) {
        --c->count;
        if (slot->kind == NPA_QUEUE)
            c->head = (c->head + 1) & (c->capacity - 1);
    } else {
        npa_retain(*out);
    }
    return NPA_OK;
}

npa_status npa_pop(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out)
{
    return seq_top(ctx, handle, out, true);
}

npa_status npa_peek(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out)
{
    return seq_top(ctx, handle, out, false);
}

static int compare_integer_real(int64_t a, double b)
{
    if (b >= 0x1p63)
        return -1;
    if (b < -0x1p63)
        return 1;
    int64_t truncated = (int64_t)b;
    if (a != truncated)
        return a < truncated ? -1 : 1;
    return ((double)truncated > b) - ((double)truncated < b);
}

static int compare_values(const void *aa, const void *bb)
{
    const npa_value *a = aa, *b = bb;
    if (a->tag == NPA_INT && b->tag == NPA_REAL)
        return compare_integer_real(a->as.integer, b->as.real);
    if (a->tag == NPA_REAL && b->tag == NPA_INT)
        return -compare_integer_real(b->as.integer, a->as.real);
    if (a->tag != b->tag)
        return a->tag < b->tag ? -1 : 1;
    switch (a->tag) {
    case NPA_BOOL: return a->as.boolean - b->as.boolean;
    case NPA_INT: return (a->as.integer > b->as.integer) - (a->as.integer < b->as.integer);
    case NPA_REAL: return (a->as.real > b->as.real) - (a->as.real < b->as.real);
    case NPA_TEXT: return npa_compare(npa_string_view(*a), npa_string_view(*b));
    default: return 0;
    }
}

npa_status npa_sort(npa_value list, npa_value *out)
{
    if (list.tag != NPA_LIST || !out)
        return NPA_INVALID;
    const npa_value *items = list.as.node->as.items;
    size_t count = npa_count(list);
    for (size_t i = 0; i < count; ++i) {
        if (items[i].tag >= NPA_LIST || (items[i].tag == NPA_REAL && !isfinite(items[i].as.real)))
            return NPA_INVALID;
    }
    npa_status status = npa_list(items, count, out);
    if (status == NPA_OK && count > 1)
        qsort(out->as.node->as.items, count, sizeof(*items), compare_values);
    return status;
}

npa_status npa_reverse(npa_value list, npa_value *out)
{
    if (list.tag != NPA_LIST || !out)
        return NPA_INVALID;
    size_t count = npa_count(list);
    npa_status status = npa_list(list.as.node->as.items, count, out);
    if (status == NPA_OK) {
        npa_value *items = out->as.node->as.items;
        for (size_t i = 0; i < count / 2; ++i) {
            npa_value item = items[i];
            items[i] = items[count - 1 - i];
            items[count - 1 - i] = item;
        }
    }
    return status;
}

npa_status npa_pin(nopen_api_ctx_t *ctx, npa_value value, npa_handle *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    npa_value *pin = malloc(sizeof(*pin));
    if (!pin)
        return NPA_NOMEM;
    npa_status status = npa_insert_handle(ctx, NPA_VALUE_HANDLE, pin, out);
    if (status != NPA_OK)
        free(pin);
    else
        *pin = npa_retain(value);
    return status;
}

npa_status npa_pinned(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || slot->kind != NPA_VALUE_HANDLE)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    *out = npa_retain(*(npa_value *)slot->data);
    return NPA_OK;
}

npa_status npa_snapshot(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || slot->kind < NPA_MAP || slot->kind > NPA_STACK)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    const collection *c = slot->data;
    if (slot->kind == NPA_SET)
        return npa_keys(ctx, handle, out);
    if (slot->kind == NPA_MAP) {
        npa_pair *items = c->count ? malloc(c->count * sizeof(*items)) : NULL;
        if (c->count && !items)
            return NPA_NOMEM;
        for (size_t i = 0, index = 0; i < c->capacity; ++i) {
            const entry *item = &c->as.map[i];
            if (live(item))
                items[index++] = (npa_pair){item->key, item->value};
        }
        npa_status status = npa_object(items, c->count, out);
        if (status == NPA_OK) {
            for (size_t i = 0; i < c->count; ++i) {
                npa_retain(items[i].key);
                npa_retain(items[i].value);
            }
        } else {
            free(items);
        }
        return status;
    }

    npa_value *items = c->count ? malloc(c->count * sizeof(*items)) : NULL;
    if (c->count && !items)
        return NPA_NOMEM;
    size_t depth = 1;
    for (size_t i = 0; i < c->count; ++i) {
        npa_value item = c->as.seq[(c->head + i) & (c->capacity - 1)];
        items[i] = item;
        if (item.tag >= NPA_LIST && depth <= item.as.node->depth)
            depth = item.as.node->depth + 1;
    }
    npa_status status = depth > NPA_MAX_DEPTH ? NPA_LIMIT :
                        npa_adopt(NPA_LIST, items, c->count, depth, out);
    if (status == NPA_OK) {
        for (size_t i = 0; i < c->count; ++i)
            npa_retain(items[i]);
    } else {
        free(items);
    }
    return status;
}
