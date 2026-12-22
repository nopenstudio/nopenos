#ifndef NPA_SHA256_INTERNAL_H
#define NPA_SHA256_INTERNAL_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buf[64];
    size_t buflen;
} npa_sha256_ctx;

void npa_sha256_init(npa_sha256_ctx *);
void npa_sha256_update(npa_sha256_ctx *, const uint8_t *, size_t);
void npa_sha256_final(npa_sha256_ctx *, uint8_t out[32]);

#endif
