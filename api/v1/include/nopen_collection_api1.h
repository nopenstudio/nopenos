#ifndef NOPEN_COLLECTION_API1_H
#define NOPEN_COLLECTION_API1_H
#include "nopen_os_api1.h"

typedef enum { NPA_MAP = 8, NPA_SET, NPA_QUEUE, NPA_STACK, NPA_VALUE_HANDLE } npa_collection_kind;
npa_status npa_collection(nopen_api_ctx_t *ctx, npa_collection_kind kind, npa_handle *out);
npa_status npa_put(nopen_api_ctx_t *ctx, npa_handle collection, npa_span key, npa_value value);
npa_status npa_get(nopen_api_ctx_t *ctx, npa_handle collection, npa_span key, npa_value *out);
npa_status npa_has(nopen_api_ctx_t *ctx, npa_handle collection, npa_span key, bool *out);
npa_status npa_remove(nopen_api_ctx_t *ctx, npa_handle collection, npa_span key, bool *out);
npa_status npa_keys(nopen_api_ctx_t *ctx, npa_handle collection, npa_value *out);
npa_status npa_size(nopen_api_ctx_t *ctx, npa_handle collection, size_t *out);
npa_status npa_push(nopen_api_ctx_t *ctx, npa_handle collection, npa_value value);
npa_status npa_pop(nopen_api_ctx_t *ctx, npa_handle collection, npa_value *out);
npa_status npa_peek(nopen_api_ctx_t *ctx, npa_handle collection, npa_value *out);
npa_status npa_sort(npa_value list, npa_value *out);
npa_status npa_reverse(npa_value list, npa_value *out);
/* Create an immutable object (map) or list (set, queue or stack). */
npa_status npa_snapshot(nopen_api_ctx_t *ctx, npa_handle collection, npa_value *out);
/* Pin an immutable value behind a handle for a scalar-only foreign VM. */
npa_status npa_pin(nopen_api_ctx_t *ctx, npa_value value, npa_handle *out);
npa_status npa_pinned(nopen_api_ctx_t *ctx, npa_handle handle, npa_value *out);

#endif
