#ifndef NOPEN_CRYPTO_API2_H
#define NOPEN_CRYPTO_API2_H
#include "nopen_os_api2.h"

npa_status npa2_random_open(nopen_api_ctx_t *, npa_handle *);
npa_status npa2_random_bytes(nopen_api_ctx_t *, npa_handle, size_t, npa_handle *);
bool npa2_constant_equal(npa_span, npa_span);
npa_status npa2_hmac(nopen_api_ctx_t *, npa_span key, npa_span data, unsigned char out[32]);
npa_status npa2_pbkdf2(nopen_api_ctx_t *, npa_span password, npa_span salt, uint32_t iterations, size_t, npa_buf *);
/* 32-byte key, 12-byte unique nonce per key. Seal appends a 16-byte tag.
 * Open authenticates the entire input before allocating or writing plaintext. */
npa_status npa2_seal(nopen_api_ctx_t *, npa_span key, npa_span nonce, npa_span aad, npa_span plaintext, npa_buf *);
npa_status npa2_unseal(nopen_api_ctx_t *, npa_span key, npa_span nonce, npa_span aad, npa_span ciphertext_and_tag, npa_buf *);

#endif
