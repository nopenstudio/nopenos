#ifndef NOPEN_TEXT_API1_H
#define NOPEN_TEXT_API1_H
#include "nopen_os_api1.h"

/* Indexes count Unicode scalar values, beginning at zero. */
npa_status npa_text_length(npa_span text, size_t *out);
npa_status npa_substring(npa_span text, size_t start, size_t count, npa_span *out);
npa_status npa_split(npa_span text, npa_span delimiter, npa_value *out);
npa_status npa_join(npa_value list, npa_span separator, npa_buf *out);
npa_status npa_trim(npa_span text, npa_span *out);
npa_status npa_replace(npa_span text, npa_span old, npa_span replacement, npa_buf *out);
/* Returns byte offset, or text.len for no match. Empty pattern matches at zero. */
npa_status npa_find(npa_span text, npa_span pattern, size_t *offset, bool *found);
npa_status npa_starts_with(npa_span text, npa_span pattern, bool *out);
npa_status npa_ends_with(npa_span text, npa_span pattern, bool *out);
npa_status npa_case(npa_span text, bool upper, npa_buf *out);
npa_status npa_parse_number(npa_span text, npa_value *out);
npa_status npa_format_number(npa_value value, npa_buf *out);

#endif
