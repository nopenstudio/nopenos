#ifndef NOPEN_REGEX_API2_H
#define NOPEN_REGEX_API2_H
#include "nopen_os_api2.h"

typedef struct { size_t start, length; } npa2_match; /* Byte offsets into UTF-8 input. */
npa_status npa2_regex_compile(nopen_api_ctx_t *, npa_span pattern, npa_handle *);
npa_status npa2_regex_matches(nopen_api_ctx_t *, npa_handle, npa_span text, bool *);
npa_status npa2_regex_find(nopen_api_ctx_t *, npa_handle, npa_span text, npa2_match *);
npa_status npa2_regex_find_all(nopen_api_ctx_t *, npa_handle, npa_span text, npa_value *);
npa_status npa2_regex_replace(nopen_api_ctx_t *, npa_handle, npa_span text, npa_span replacement, npa_buf *);
npa_status npa2_regex_split(nopen_api_ctx_t *, npa_handle, npa_span text, npa_value *);

#endif
