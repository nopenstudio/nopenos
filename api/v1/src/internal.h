#ifndef NPA_INTERNAL_H
#define NPA_INTERNAL_H
#include "nopen_os_api1.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

typedef struct { npa_value key, value; } npa_pair;
struct npa_node {
    size_t refs, count, depth;
    union { char *text; npa_value *items; npa_pair *pairs; } as;
};

typedef struct { size_t len, cap; char *data; } npa_builder;
typedef void (*npa_slot_drop)(nopen_api_ctx_t *, void *);
typedef struct {
    uint32_t generation, kind, next;
    void *data;
    npa_slot_drop drop;
} npa_slot;
struct nopen_api_ctx {
    npa_host host;
    size_t argc;
    const char *const *argv;
    atomic_bool cancel;
    bool (*cancel_probe)(void *);
    void *cancel_user;
    uint64_t rng[4], hash_seed, origin;
    bool origin_set;
    npa_builder output;
    npa_slot *slots;
    uint32_t slot_count, slot_cap, free_slot;
    struct {
        void *user;
        bool (*allow_random)(void *);
        npa_status (*random)(void *, nopen_api_ctx_t *, unsigned char *, size_t);
        npa_status (*monotonic_ns)(void *, uint64_t *);
        bool configured;
    } extension;
    size_t extension_bytes;
    void *net_state;
    void (*net_destroy)(nopen_api_ctx_t *, void *);
    void *shell_state;
    void (*shell_drop)(nopen_api_ctx_t *, void *);
    _Atomic(void (*)(nopen_api_ctx_t *)) shell_wake;
};

bool npa_span_valid(npa_span s);
int npa_compare(npa_span a, npa_span b);
npa_status npa_add(npa_builder *b, const char *p, size_t n, size_t max);
npa_status npa_finish(npa_builder *b, npa_buf *out);
npa_status npa_alloc_buf(size_t len, npa_buf *out);
npa_status npa_number_chars(npa_value x, char text[128], size_t *length);
bool npa_utf8_next(npa_span s, size_t *at, uint32_t *code);
size_t npa_utf8_put(uint32_t cp, char out[4]);
npa_status npa_adopt(npa_tag tag, void *items, size_t count, size_t depth, npa_value *out);
npa_status npa_object(npa_pair *items, size_t count, npa_value *out);
uint64_t npa_mix(uint64_t x);
npa_status npa_insert_handle(nopen_api_ctx_t *, uint32_t, void *, npa_handle *);
npa_status npa_insert_owned(nopen_api_ctx_t *, uint32_t, void *, npa_slot_drop, npa_handle *);
npa_slot *npa_slot_for(nopen_api_ctx_t *, npa_handle);
void npa_collection_drop(uint32_t kind, void *data);
typedef struct npa_collection_data npa_collection_data;
npa_collection_data *npa_map_create(void);
npa_status npa_map_put(nopen_api_ctx_t *, npa_collection_data *, bool set, npa_span, npa_value);
npa_status npa_map_get(nopen_api_ctx_t *, npa_collection_data *, npa_span, npa_value *);
npa_status npa_map_has(nopen_api_ctx_t *, npa_collection_data *, npa_span, bool *);
npa_status npa_map_remove(nopen_api_ctx_t *, npa_collection_data *, npa_span, bool *);
npa_status npa_map_keys(nopen_api_ctx_t *cancel, npa_collection_data *, npa_value *);
size_t npa_map_count(const npa_collection_data *);
npa_status npa_file_service_op(nopen_api_ctx_t *, npa_service, npa_file_op,
                               npa_span, npa_span, npa_buf *, npa_value *);

#endif
