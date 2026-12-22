#ifndef NPA2_INTERNAL_H
#define NPA2_INTERNAL_H

#include "nopen_os_api2.h"
#include "internal.h"

enum { NPA2_BYTES_SLOT = 32, NPA2_RANDOM_SLOT, NPA2_ZIP_SLOT, NPA2_REGEX_SLOT,
       NPA2_LOG_SLOT, NPA2_WATCH_SLOT, NPA2_STORE_SLOT };

static inline npa_status npa2_ready(nopen_api_ctx_t *ctx)
{
    return !ctx ? NPA_INVALID : npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

static inline void *npa2_payload(nopen_api_ctx_t *ctx, npa_handle h, uint32_t kind)
{
    npa_slot *slot = npa_slot_for(ctx, h);
    return slot && slot->kind == kind ? slot->data : NULL;
}

static inline npa_span npa2_span(npa_buf buf) { return (npa_span){buf.data, buf.len}; }
static inline uint32_t npa2_load_le(const void *data, unsigned size)
{
    const unsigned char *p = data;
    uint32_t result = 0;
    for (unsigned i = 0; i < size; ++i)
        result |= (uint32_t)p[i] << (8u * i);
    return result;
}
static inline void npa2_put_le(void *data, uint64_t word, unsigned size)
{
    unsigned char *p = data;
    for (unsigned i = 0; i < size; ++i)
        p[i] = (unsigned char)(word >> (i * 8u));
}
npa_status npa2_append(nopen_api_ctx_t *, npa_builder *, npa_span, size_t max);
npa_status npa2_now(nopen_api_ctx_t *, uint64_t *);
npa_status npa2_store_open_authorized(nopen_api_ctx_t *, npa_span, npa_handle *);
npa_status npa2_crc32(nopen_api_ctx_t *, npa_span, uint32_t *);

#endif
