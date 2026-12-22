#ifndef NOPEN_BYTES_API2_H
#define NOPEN_BYTES_API2_H
#include "nopen_os_api2.h"

typedef enum { NPA2_LE, NPA2_BE } npa2_order;
typedef enum { NPA2_U8, NPA2_U16, NPA2_U32, NPA2_U64, NPA2_I32, NPA2_I64, NPA2_F32, NPA2_F64 } npa2_number;
typedef enum { NPA2_UTF8, NPA2_HEX, NPA2_BASE64 } npa2_encoding;

npa_status npa2_bytes_new(nopen_api_ctx_t *, size_t, npa_handle *);
npa_status npa2_bytes_from(nopen_api_ctx_t *, npa_span, npa_handle *);
/* View remains valid until handle closes. Slices share mutable backing storage. */
npa_status npa2_bytes_view(nopen_api_ctx_t *, npa_handle, npa_span *);
npa_status npa2_bytes_slice(nopen_api_ctx_t *, npa_handle, size_t offset, size_t len, npa_handle *);
npa_status npa2_bytes_concat(nopen_api_ctx_t *, npa_handle, npa_handle, npa_handle *);
npa_status npa2_bytes_copy(nopen_api_ctx_t *, npa_handle, npa_handle *);
/* Integer values use their low-width two's-complement bits. Floats use double bits on this interface. */
npa_status npa2_bytes_read(nopen_api_ctx_t *, npa_handle, size_t, npa2_number, npa2_order, uint64_t *);
npa_status npa2_bytes_write(nopen_api_ctx_t *, npa_handle, size_t, npa2_number, npa2_order, uint64_t);
npa_status npa2_bytes_encode(nopen_api_ctx_t *, npa_handle, npa2_encoding, npa_buf *);
npa_status npa2_bytes_decode(nopen_api_ctx_t *, npa_span, npa2_encoding, npa_handle *);

#endif
