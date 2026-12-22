#ifndef NOPEN_FILE_API1_H
#define NOPEN_FILE_API1_H
#include "nopen_os_api1.h"

npa_status npa_path_validate(npa_span path);
npa_status npa_path_join(npa_span first, npa_span second, npa_buf *out);
npa_status npa_file_read(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, npa_buf *out);
npa_status npa_file_write(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, npa_span data);
npa_status npa_file_exists(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, bool *out);
npa_status npa_file_delete(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path);
npa_status npa_file_list(nopen_api_ctx_t *ctx, npa_handle fs, npa_span path, npa_value *out);

#endif
