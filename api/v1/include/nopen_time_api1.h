#ifndef NOPEN_TIME_API1_H
#define NOPEN_TIME_API1_H
#include "nopen_os_api1.h"

npa_status npa_elapsed_us(nopen_api_ctx_t *ctx, uint64_t *out);
npa_status npa_elapsed_ms(nopen_api_ctx_t *ctx, uint64_t *out);
npa_status npa_utc_us(nopen_api_ctx_t *ctx, int64_t *out);
npa_status npa_wait_ms(nopen_api_ctx_t *ctx, uint64_t ms);

#endif
