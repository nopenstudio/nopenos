#ifndef NOPEN_STORE_API2_H
#define NOPEN_STORE_API2_H
#include "nopen_os_api2.h"

/* Requires an open API 1 SAVE capability. One writer owns a file at a time.
 * Mutations are published by commit, compact or successful close. A failed
 * commit leaves the handle open and its pending changes available to retry. */
npa_status npa2_store_open(nopen_api_ctx_t *, npa_handle save, npa_span path, npa_handle *);
npa_status npa2_store_put(nopen_api_ctx_t *, npa_handle, npa_span key, npa_span bytes);
npa_status npa2_store_get(nopen_api_ctx_t *, npa_handle, npa_span key, npa_buf *);
npa_status npa2_store_has(nopen_api_ctx_t *, npa_handle, npa_span key, bool *);
npa_status npa2_store_remove(nopen_api_ctx_t *, npa_handle, npa_span key, bool *);
npa_status npa2_store_keys(nopen_api_ctx_t *, npa_handle, npa_value *);
npa_status npa2_store_count(nopen_api_ctx_t *, npa_handle, size_t *);
npa_status npa2_store_commit(nopen_api_ctx_t *, npa_handle);
npa_status npa2_store_compact(nopen_api_ctx_t *, npa_handle);
npa_status npa2_store_close(nopen_api_ctx_t *, npa_handle);

#endif
