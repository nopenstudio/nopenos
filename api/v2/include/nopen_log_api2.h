#ifndef NOPEN_LOG_API2_H
#define NOPEN_LOG_API2_H
#include "nopen_os_api2.h"

typedef enum { NPA2_DEBUG, NPA2_INFO, NPA2_WARN, NPA2_ERROR } npa2_level;
npa_status npa2_log_open(nopen_api_ctx_t *, size_t capacity, npa_handle *);
npa_status npa2_log_level(nopen_api_ctx_t *, npa_handle, npa2_level);
npa_status npa2_log_write(nopen_api_ctx_t *, npa_handle, npa2_level, npa_span category, npa_span message);
/* Oldest first. Each record is [monotonic nanoseconds, level, category, message]. */
npa_status npa2_log_read(nopen_api_ctx_t *, npa_handle, npa_value *);
npa_status npa2_stopwatch(nopen_api_ctx_t *, npa_handle *);
npa_status npa2_stopwatch_ns(nopen_api_ctx_t *, npa_handle, uint64_t *);
npa_status npa2_stopwatch_us(nopen_api_ctx_t *, npa_handle, uint64_t *);
npa_status npa2_stopwatch_reset(nopen_api_ctx_t *, npa_handle);

#endif
