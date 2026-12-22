#ifndef NOPEN_ENCODING_API1_H
#define NOPEN_ENCODING_API1_H
#include "nopen_os_api1.h"

void npa_sha256(npa_span bytes, uint8_t out[32]);
npa_status npa_base64_encode(npa_span bytes, npa_buf *out);
npa_status npa_base64_decode(npa_span text, npa_buf *out);
npa_status npa_hex_encode(npa_span bytes, npa_buf *out);
npa_status npa_hex_decode(npa_span text, npa_buf *out);

#endif
