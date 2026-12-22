#ifndef NOPEN_COMPRESSION_API2_H
#define NOPEN_COMPRESSION_API2_H
#include "nopen_os_api2.h"

npa_status npa2_deflate(nopen_api_ctx_t *, npa_span, npa_buf *);
npa_status npa2_inflate(nopen_api_ctx_t *, npa_span, size_t limit, npa_buf *);
npa_status npa2_gzip(nopen_api_ctx_t *, npa_span, npa_buf *);
npa_status npa2_gunzip(nopen_api_ctx_t *, npa_span, size_t limit, npa_buf *);
npa_status npa2_zip_new(nopen_api_ctx_t *, npa_handle *);
npa_status npa2_zip_add(nopen_api_ctx_t *, npa_handle, npa_span name, npa_span contents);
npa_status npa2_zip_write(nopen_api_ctx_t *, npa_handle, npa_buf *);
npa_status npa2_zip_open(nopen_api_ctx_t *, npa_span, npa_handle *);
npa_status npa2_zip_list(nopen_api_ctx_t *, npa_handle, npa_value *);
npa_status npa2_zip_read(nopen_api_ctx_t *, npa_handle, npa_span name, size_t limit, npa_buf *);

#endif
