#ifndef NOPEN_SYSTEM_API1_H
#define NOPEN_SYSTEM_API1_H
#include "nopen_os_api1.h"

const char *npa_version(void);
const char *npa_platform(const nopen_api_ctx_t *ctx);
size_t npa_argc(const nopen_api_ctx_t *ctx);
npa_status npa_arg(const nopen_api_ctx_t *ctx, size_t index, npa_span *out);
npa_status npa_print(nopen_api_ctx_t *ctx, npa_handle console, npa_span text);
npa_status npa_print_number(nopen_api_ctx_t *ctx, npa_handle console, npa_value number);
npa_status npa_read_line(nopen_api_ctx_t *ctx, npa_handle console, npa_buf *out);
npa_status npa_clear(nopen_api_ctx_t *ctx, npa_handle console);

#endif
