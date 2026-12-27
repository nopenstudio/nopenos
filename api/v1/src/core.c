#include "internal.h"

bool npa_span_valid(npa_span s) { return s.len <= NPA_MAX_BYTES && (s.data || !s.len); }

int npa_compare(npa_span a, npa_span b)
{
    size_t n = a.len < b.len ? a.len : b.len;
    int cmp = n ? memcmp(a.data, b.data, n) : 0;
    return cmp ? cmp : (a.len > b.len) - (a.len < b.len);
}

npa_status npa_add(npa_builder *b, const char *p, size_t n, size_t max)
{
    if (n > max - b->len)
        return NPA_LIMIT;
    if (!n)
        return NPA_OK;
    size_t need = b->len + n + 1;
    if (need > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 64;
        if (cap < need)
            cap = need;
        if (cap > max + 1)
            cap = max + 1;
        char *next = realloc(b->data, cap);
        if (!next)
            return NPA_NOMEM;
        b->data = next;
        b->cap = cap;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = '\0';
    return NPA_OK;
}

npa_status npa_alloc_buf(size_t len, npa_buf *out)
{
    if (!out)
        return NPA_INVALID;
    if (len > NPA_MAX_BYTES)
        return NPA_LIMIT;
    char *data = malloc(len + 1);
    if (!data)
        return NPA_NOMEM;
    data[len] = '\0';
    *out = (npa_buf){data, len};
    return NPA_OK;
}

npa_status npa_finish(npa_builder *b, npa_buf *out)
{
    if (!b->data)
        return npa_alloc_buf(0, out);
    *out = (npa_buf){b->data, b->len};
    *b = (npa_builder){0};
    return NPA_OK;
}

void npa_buf_free(npa_buf *buf)
{
    if (buf) {
        free(buf->data);
        *buf = (npa_buf){0};
    }
}

npa_value npa_bool(bool x) { return (npa_value){NPA_BOOL, {.boolean = x}}; }
npa_value npa_int(int64_t x) { return (npa_value){NPA_INT, {.integer = x}}; }
npa_value npa_real(double x) { return (npa_value){NPA_REAL, {.real = x}}; }

npa_value npa_retain(npa_value x)
{
    if (x.tag >= NPA_TEXT)
        ++x.as.node->refs;
    return x;
}

void npa_drop(npa_value x)
{
    if (x.tag < NPA_TEXT || --x.as.node->refs)
        return;
    npa_node *node = x.as.node;
    switch (x.tag) {
    case NPA_TEXT:
        free(node->as.text);
        break;
    case NPA_LIST:
        for (size_t i = 0; i < node->count; ++i)
            npa_drop(node->as.items[i]);
        free(node->as.items);
        break;
    case NPA_OBJECT:
        for (size_t i = 0; i < node->count; ++i) {
            npa_drop(node->as.pairs[i].key);
            npa_drop(node->as.pairs[i].value);
        }
        free(node->as.pairs);
        break;
    default:
        break;
    }
    free(node);
}

npa_status npa_adopt(npa_tag tag, void *items, size_t count, size_t depth, npa_value *out)
{
    npa_node *node = malloc(sizeof(*node));
    if (!node)
        return NPA_NOMEM;
    *node = (npa_node){.refs = 1, .count = count, .depth = depth};
    if (tag == NPA_TEXT)
        node->as.text = items;
    else if (tag == NPA_LIST)
        node->as.items = items;
    else
        node->as.pairs = items;
    *out = (npa_value){tag, {.node = node}};
    return NPA_OK;
}

npa_status npa_string(npa_span text, npa_value *out)
{
    size_t count;
    if (!out)
        return NPA_INVALID;
    npa_status status = npa_text_length(text, &count);
    if (status != NPA_OK)
        return status;
    npa_buf owned;
    status = npa_alloc_buf(text.len, &owned);
    if (status == NPA_OK) {
        if (text.len)
            memcpy(owned.data, text.data, text.len);
        status = npa_adopt(NPA_TEXT, owned.data, owned.len, 0, out);
        if (status != NPA_OK)
            npa_buf_free(&owned);
    }
    return status;
}

npa_span npa_string_view(npa_value x)
{
    if (x.tag != NPA_TEXT)
        return (npa_span){0};
    return (npa_span){x.as.node->as.text, x.as.node->count};
}

npa_status npa_list(const npa_value *items, size_t count, npa_value *out)
{
    if ((!items && count) || !out)
        return NPA_INVALID;
    if (count > NPA_MAX_ITEMS)
        return NPA_LIMIT;
    size_t depth = 1;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].tag >= NPA_LIST && depth <= items[i].as.node->depth)
            depth = items[i].as.node->depth + 1;
    }
    if (depth > NPA_MAX_DEPTH)
        return NPA_LIMIT;

    npa_value *copy = count ? malloc(count * sizeof(*copy)) : NULL;
    if (count && !copy)
        return NPA_NOMEM;
    npa_status status = npa_adopt(NPA_LIST, copy, count, depth, out);
    if (status != NPA_OK) {
        free(copy);
        return status;
    }
    for (size_t i = 0; i < count; ++i)
        copy[i] = npa_retain(items[i]);
    return NPA_OK;
}

size_t npa_count(npa_value x) { return x.tag >= NPA_LIST ? x.as.node->count : 0; }

npa_status npa_at(npa_value x, size_t index, npa_value *out)
{
    if (x.tag != NPA_LIST || !out)
        return NPA_INVALID;
    if (index >= npa_count(x))
        return NPA_NOT_FOUND;
    *out = x.as.node->as.items[index];
    return NPA_OK;
}

npa_status npa_member_at(npa_value x, size_t index, npa_span *key, npa_value *out)
{
    if (x.tag != NPA_OBJECT || !key || !out)
        return NPA_INVALID;
    if (index >= npa_count(x))
        return NPA_NOT_FOUND;
    const npa_pair *entry = &x.as.node->as.pairs[index];
    *key = npa_string_view(entry->key);
    *out = entry->value;
    return NPA_OK;
}

npa_status npa_member(npa_value x, npa_span key, npa_value *out)
{
    if (x.tag != NPA_OBJECT || !npa_span_valid(key) || !out)
        return NPA_INVALID;
    size_t lo = 0, hi = npa_count(x);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const npa_pair *entry = &x.as.node->as.pairs[mid];
        int cmp = npa_compare(key, npa_string_view(entry->key));
        if (cmp == 0) {
            *out = entry->value;
            return NPA_OK;
        }
        if (cmp < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return NPA_NOT_FOUND;
}

uint64_t npa_mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

nopen_api_ctx_t *npa_create(const npa_host *host, size_t argc, const char *const *argv, uint64_t seed)
{
    if (argc && !argv)
        return NULL;
    nopen_api_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return NULL;
    if (host)
        ctx->host = *host;
    ctx->argc = argc;
    ctx->argv = argv;
    atomic_init(&ctx->cancel, false);
    atomic_init(&ctx->shell_wake, NULL);
    for (size_t i = 0; i < 4; ++i) {
        seed += UINT64_C(0x9e3779b97f4a7c15);
        ctx->rng[i] = npa_mix(seed);
    }
    ctx->hash_seed = npa_mix(seed + UINT64_C(0x9e3779b97f4a7c15));
    if (ctx->host.monotonic_us)
        ctx->origin_set = ctx->host.monotonic_us(ctx->host.user, &ctx->origin) == NPA_OK;
    return ctx;
}

void npa_destroy(nopen_api_ctx_t *ctx)
{
    if (!ctx)
        return;
    for (uint32_t i = 0; i < ctx->slot_count; ++i) {
        npa_slot *slot = &ctx->slots[i];
        if (slot->kind)
            npa_close(ctx, ((uint64_t)slot->generation << 32) | (i + 1u));
    }
    if (ctx->net_destroy) {
        void (*destroy)(nopen_api_ctx_t *, void *) = ctx->net_destroy;
        void *state = ctx->net_state;
        ctx->net_destroy = NULL;
        ctx->net_state = NULL;
        destroy(ctx, state);
    }
    if (ctx->shell_drop)
        ctx->shell_drop(ctx, ctx->shell_state);
    free(ctx->slots);
    free(ctx->output.data);
    free(ctx);
}

void npa_cancel(nopen_api_ctx_t *ctx)
{
    if (ctx) {
        atomic_store_explicit(&ctx->cancel, true, memory_order_release);
        void (*wake)(nopen_api_ctx_t *) = atomic_load_explicit(&ctx->shell_wake, memory_order_acquire);
        if (wake)
            wake(ctx);
    }
}

bool npa_cancelled(const nopen_api_ctx_t *ctx)
{
    return ctx && (atomic_load_explicit(&ctx->cancel, memory_order_acquire) ||
                   (ctx->cancel_probe && ctx->cancel_probe(ctx->cancel_user)));
}

npa_status npa_insert_handle(nopen_api_ctx_t *ctx, uint32_t kind, void *data, npa_handle *out)
{
    return npa_insert_owned(ctx, kind, data, NULL, out);
}

npa_status npa_insert_owned(nopen_api_ctx_t *ctx, uint32_t kind, void *data,
                            npa_slot_drop drop, npa_handle *out)
{
    uint32_t index;
    if (ctx->free_slot) {
        index = ctx->free_slot - 1;
        ctx->free_slot = ctx->slots[index].next;
    } else {
        if (ctx->slot_count == NPA_MAX_ITEMS)
            return NPA_LIMIT;
        if (ctx->slot_count == ctx->slot_cap) {
            uint32_t cap = ctx->slot_cap ? ctx->slot_cap * 2 : 16;
            npa_slot *slots = realloc(ctx->slots, (size_t)cap * sizeof(*slots));
            if (!slots)
                return NPA_NOMEM;
            ctx->slots = slots;
            ctx->slot_cap = cap;
        }
        index = ctx->slot_count++;
        ctx->slots[index] = (npa_slot){.generation = 1};
    }
    npa_slot *slot = &ctx->slots[index];
    slot->kind = kind;
    slot->data = data;
    slot->drop = drop;
    *out = ((uint64_t)slot->generation << 32) | (index + 1);
    return NPA_OK;
}

npa_slot *npa_slot_for(nopen_api_ctx_t *ctx, npa_handle handle)
{
    uint32_t index = (uint32_t)handle;
    if (!ctx || !index || index > ctx->slot_count)
        return NULL;
    npa_slot *slot = &ctx->slots[index - 1];
    return slot->kind && slot->generation == handle >> 32 ? slot : NULL;
}

npa_status npa_open(nopen_api_ctx_t *ctx, npa_service service, npa_handle *out)
{
    if (!ctx || !out || service < NPA_CONSOLE || service > NPA_NETWORK)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    npa_status status = ctx->host.authorize ? ctx->host.authorize(ctx->host.user, service) : NPA_DENIED;
    return status == NPA_OK ? npa_insert_handle(ctx, (uint32_t)service, NULL, out) : status;
}

npa_status npa_close(nopen_api_ctx_t *ctx, npa_handle handle)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot)
        return NPA_DENIED;
    npa_slot old = *slot;
    slot->kind = 0;
    slot->data = NULL;
    slot->drop = NULL;
    if (slot->generation < INT32_MAX) {
        ++slot->generation;
        slot->next = ctx->free_slot;
        ctx->free_slot = (uint32_t)handle;
    }
    if (old.drop)
        old.drop(ctx, old.data);
    else
        npa_collection_drop(old.kind, old.data);
    return NPA_OK;
}
