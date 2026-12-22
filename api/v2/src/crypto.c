#include "internal2.h"
#include "sha256.h"

#define PBKDF2_MAX_WORK 10000000u
#define PBKDF2_MAX_BYTES 4096u

static void erase(void *bytes, size_t len)
{
    volatile unsigned char *p = bytes;
    while (len--)
        *p++ = 0;
}

npa_status npa2_random_open(nopen_api_ctx_t *ctx, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    if (!ctx->extension.random || !ctx->extension.allow_random ||
        !ctx->extension.allow_random(ctx->extension.user))
        return NPA_DENIED;
    return npa_insert_handle(ctx, NPA2_RANDOM_SLOT, NULL, out);
}

npa_status npa2_random_bytes(nopen_api_ctx_t *ctx, npa_handle h, size_t len, npa_handle *out)
{
    npa_slot *slot = npa_slot_for(ctx, h);
    if (!slot || slot->kind != NPA2_RANDOM_SLOT)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    npa_handle result;
    npa_status status = npa2_bytes_new(ctx, len, &result);
    if (status != NPA_OK)
        return status;
    npa_span view;
    status = npa2_bytes_view(ctx, result, &view);
    if (status == NPA_OK) {
        unsigned char *data = (unsigned char *)view.data;
        status = ctx->extension.random(ctx->extension.user, ctx, data, len);
        if (status != NPA_OK)
            erase(data, len);
    }
    if (status == NPA_OK)
        *out = result;
    else
        npa_close(ctx, result);
    return status;
}

/* The byte count is public. Every byte is always read for equal-length inputs. */
bool npa2_constant_equal(npa_span a, npa_span b)
{
    if (!npa_span_valid(a) || !npa_span_valid(b) || a.len != b.len)
        return false;
    const volatile unsigned char *x = (const unsigned char *)a.data;
    const volatile unsigned char *y = (const unsigned char *)b.data;
    unsigned different = 0;
    for (size_t i = 0; i < a.len; ++i)
        different |= x[i] ^ y[i];
    return different == 0u;
}

typedef struct { npa_sha256_ctx inner, outer; } hmac_key;

static npa_status sha_update(nopen_api_ctx_t *ctx, npa_sha256_ctx *sha, npa_span data)
{
    for (size_t at = 0; at < data.len;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t take = data.len - at > 65536u ? 65536u : data.len - at;
        npa_sha256_update(sha, (const unsigned char *)data.data + at, take);
        at += take;
    }
    return NPA_OK;
}

static npa_status hmac_init(nopen_api_ctx_t *ctx, npa_span key, hmac_key *out)
{
    unsigned char block[64] = {0};
    if (key.len > sizeof(block)) {
        npa_sha256_ctx sha;
        npa_sha256_init(&sha);
        npa_status status = sha_update(ctx, &sha, key);
        if (status == NPA_OK)
            npa_sha256_final(&sha, block);
        erase(&sha, sizeof(sha));
        if (status != NPA_OK) {
            erase(block, sizeof(block));
            return status;
        }
    } else if (key.len) {
        memcpy(block, key.data, key.len);
    }
    for (size_t i = 0; i < sizeof(block); ++i)
        block[i] ^= 0x36;
    npa_sha256_init(&out->inner);
    npa_sha256_update(&out->inner, block, sizeof(block));
    for (size_t i = 0; i < sizeof(block); ++i)
        block[i] ^= 0x36 ^ 0x5c;
    npa_sha256_init(&out->outer);
    npa_sha256_update(&out->outer, block, sizeof(block));
    erase(block, sizeof(block));
    return NPA_OK;
}

static void hmac_final(const hmac_key *key, npa_sha256_ctx *inner, unsigned char out[32])
{
    unsigned char digest[32];
    npa_sha256_ctx outer = key->outer;
    npa_sha256_final(inner, digest);
    npa_sha256_update(&outer, digest, sizeof(digest));
    npa_sha256_final(&outer, out);
    erase(digest, sizeof(digest));
    erase(&outer, sizeof(outer));
}

npa_status npa2_hmac(nopen_api_ctx_t *ctx, npa_span key, npa_span data, unsigned char out[32])
{
    if (!out || !npa_span_valid(key) || !npa_span_valid(data))
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    hmac_key prepared;
    status = hmac_init(ctx, key, &prepared);
    if (status == NPA_OK) {
        npa_sha256_ctx inner = prepared.inner;
        status = sha_update(ctx, &inner, data);
        if (status == NPA_OK)
            hmac_final(&prepared, &inner, out);
        erase(&inner, sizeof(inner));
    }
    erase(&prepared, sizeof(prepared));
    return status;
}

npa_status npa2_pbkdf2(nopen_api_ctx_t *ctx, npa_span password, npa_span salt,
                        uint32_t iterations, size_t len, npa_buf *out)
{
    if (!out || !iterations || !len || !npa_span_valid(password) || !npa_span_valid(salt))
        return NPA_INVALID;
    if (len > PBKDF2_MAX_BYTES || iterations > PBKDF2_MAX_WORK / ((len + 31u) / 32u))
        return NPA_LIMIT;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    hmac_key key;
    status = hmac_init(ctx, password, &key);
    npa_buf derived = {0};
    if (status == NPA_OK)
        status = npa_alloc_buf(len, &derived);
    npa_sha256_ctx salted = {0};
    if (status == NPA_OK) {
        salted = key.inner;
        status = sha_update(ctx, &salted, salt);
    }
    unsigned char u[32], accumulator[32];
    for (size_t at = 0; at < len && status == NPA_OK; at += sizeof(u)) {
        uint32_t index = (uint32_t)(1u + at / sizeof(u));
        unsigned char counter[] = {(unsigned char)(index >> 24), (unsigned char)(index >> 16),
                                   (unsigned char)(index >> 8), (unsigned char)index};
        npa_sha256_ctx inner = salted;
        npa_sha256_update(&inner, counter, sizeof(counter));
        hmac_final(&key, &inner, u);
        memcpy(accumulator, u, sizeof(u));
        for (uint32_t i = 1; i < iterations; ++i) {
            if (!(i & 127u) && npa_cancelled(ctx)) {
                status = NPA_CANCELLED;
                break;
            }
            inner = key.inner;
            npa_sha256_update(&inner, u, sizeof(u));
            hmac_final(&key, &inner, u);
            for (size_t j = 0; j < sizeof(u); ++j)
                accumulator[j] ^= u[j];
        }
        if (status == NPA_OK && npa_cancelled(ctx))
            status = NPA_CANCELLED;
        if (status == NPA_OK)
            memcpy(derived.data + at, accumulator, len - at > sizeof(u) ? sizeof(u) : len - at);
        erase(&inner, sizeof(inner));
    }
    erase(u, sizeof(u));
    erase(accumulator, sizeof(accumulator));
    erase(&salted, sizeof(salted));
    erase(&key, sizeof(key));
    if (status == NPA_OK) {
        *out = derived;
    } else if (derived.data) {
        erase(derived.data, derived.len);
        npa_buf_free(&derived);
    }
    return status;
}

/* RFC 8439 §2.1, §2.3 */
static uint32_t rotate(uint32_t x, unsigned amount)
{
    return (x << amount) | (x >> (32u - amount));
}

static void quarter(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    *a += *b; *d = rotate(*d ^ *a, 16);
    *c += *d; *b = rotate(*b ^ *c, 12);
    *a += *b; *d = rotate(*d ^ *a, 8);
    *c += *d; *b = rotate(*b ^ *c, 7);
}

static void chacha(npa_span key, npa_span nonce, uint32_t counter, unsigned char out[64])
{
    uint32_t state[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}, x[16];
    for (unsigned i = 0; i < 8; ++i)
        state[i + 4] = npa2_load_le(key.data + 4u * i, 4);
    state[12] = counter;
    for (unsigned i = 0; i < 3; ++i)
        state[i + 13] = npa2_load_le(nonce.data + 4u * i, 4);
    memcpy(x, state, sizeof(x));
    for (unsigned i = 0; i < 10; ++i) {
        quarter(&x[0], &x[4], &x[8], &x[12]);
        quarter(&x[1], &x[5], &x[9], &x[13]);
        quarter(&x[2], &x[6], &x[10], &x[14]);
        quarter(&x[3], &x[7], &x[11], &x[15]);
        quarter(&x[0], &x[5], &x[10], &x[15]);
        quarter(&x[1], &x[6], &x[11], &x[12]);
        quarter(&x[2], &x[7], &x[8], &x[13]);
        quarter(&x[3], &x[4], &x[9], &x[14]);
    }
    for (unsigned i = 0; i < 16; ++i)
        npa2_put_le(out + 4u * i, x[i] + state[i], 4);
    erase(x, sizeof(x));
    erase(state, sizeof(state));
}

static npa_status stream_xor(nopen_api_ctx_t *ctx, npa_span key, npa_span nonce, npa_span input, char *out)
{
    unsigned char block[64];
    for (size_t at = 0; at < input.len; at += sizeof(block)) {
        if (!(at & 4095u) && npa_cancelled(ctx)) {
            erase(block, sizeof(block));
            return NPA_CANCELLED;
        }
        chacha(key, nonce, (uint32_t)(1u + at / sizeof(block)), block);
        size_t len = input.len - at > sizeof(block) ? sizeof(block) : input.len - at;
        for (size_t i = 0; i < len; ++i)
            out[at + i] = (char)((unsigned char)input.data[at + i] ^ block[i]);
    }
    erase(block, sizeof(block));
    return NPA_OK;
}

/* RFC 8439 §2.5. Five 26-bit limbs with reduction modulo 2^130 - 5. */
typedef struct { uint32_t r[5], h[5], pad[4]; } poly;

static void poly_init(poly *p, const unsigned char key[32])
{
    const uint32_t masks[] = {0x3ffffff, 0x3ffff03, 0x3ffc0ff, 0x3f03fff, 0x00fffff};
    *p = (poly){0};
    for (unsigned i = 0; i < 5; ++i)
        p->r[i] = (npa2_load_le(key + 3u * i, 4) >> (2u * i)) & masks[i];
    for (unsigned i = 0; i < 4; ++i)
        p->pad[i] = npa2_load_le(key + 16u + 4u * i, 4);
}

static void poly_block(poly *p, const unsigned char block[16])
{
    uint32_t *h = p->h;
    for (unsigned i = 0; i < 5; ++i)
        h[i] += (npa2_load_le(block + 3u * i, 4) >> (2u * i)) & 0x3ffffffu;
    h[4] += 1u << 24;
    uint64_t product[5] = {0};
    for (unsigned i = 0; i < 5; ++i) {
        for (unsigned j = 0; j < 5; ++j) {
            unsigned limb = i + j;
            uint64_t term = (uint64_t)h[i] * p->r[j];
            if (limb >= 5)
                product[limb - 5] += term * 5u;
            else
                product[limb] += term;
        }
    }
    for (unsigned i = 0; i < 4; ++i) {
        h[i] = (uint32_t)product[i] & 0x3ffffffu;
        product[i + 1] += product[i] >> 26;
    }
    h[4] = (uint32_t)product[4] & 0x3ffffffu;
    h[0] += (uint32_t)(product[4] >> 26) * 5u;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffffu;
    erase(product, sizeof(product));
}

static npa_status poly_data(nopen_api_ctx_t *ctx, poly *p, npa_span bytes)
{
    size_t at = 0;
    while (bytes.len - at >= 16) {
        if (!(at & 4095u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        poly_block(p, (const unsigned char *)bytes.data + at);
        at += 16;
    }
    if (at < bytes.len) {
        unsigned char tail[16] = {0};
        memcpy(tail, bytes.data + at, bytes.len - at);
        poly_block(p, tail);
        erase(tail, sizeof(tail));
    }
    return NPA_OK;
}

static void poly_final(poly *p, unsigned char tag[16])
{
    uint32_t *h = p->h;
    for (unsigned i = 1; i < 4; ++i) {
        h[i + 1] += h[i] >> 26;
        h[i] &= 0x3ffffffu;
    }
    h[0] += (h[4] >> 26) * 5u;
    h[4] &= 0x3ffffffu;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffffu;
    uint32_t g[5] = {h[0] + 5u};
    for (unsigned i = 0; i < 4; ++i) {
        g[i + 1] = h[i + 1] + (g[i] >> 26);
        g[i] &= 0x3ffffffu;
    }
    g[4] -= 1u << 26;
    uint32_t use_g = (g[4] >> 31) - 1u;
    for (unsigned i = 0; i < 5; ++i)
        h[i] = (h[i] & ~use_g) | (g[i] & use_g);
    uint32_t packed[] = {h[0] | h[1] << 26, h[1] >> 6 | h[2] << 20,
                          h[2] >> 12 | h[3] << 14, h[3] >> 18 | h[4] << 8};
    uint64_t carry = 0;
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t sum = (uint64_t)packed[i] + p->pad[i] + carry;
        npa2_put_le(tag + 4u * i, sum, 4);
        carry = sum >> 32;
    }
    erase(g, sizeof(g));
    erase(packed, sizeof(packed));
}

static npa_status tag_for(nopen_api_ctx_t *ctx, npa_span key, npa_span nonce, npa_span aad,
                            npa_span ciphertext, unsigned char tag[16])
{
    unsigned char first_block[64];
    chacha(key, nonce, 0, first_block);
    poly p;
    poly_init(&p, first_block);
    erase(first_block, sizeof(first_block));
    npa_status status = poly_data(ctx, &p, aad);
    if (status == NPA_OK)
        status = poly_data(ctx, &p, ciphertext);
    if (status == NPA_OK && npa_cancelled(ctx))
        status = NPA_CANCELLED;
    if (status == NPA_OK) {
        unsigned char lengths[16];
        npa2_put_le(lengths, aad.len, 8);
        npa2_put_le(lengths + 8, ciphertext.len, 8);
        poly_block(&p, lengths);
        poly_final(&p, tag);
    }
    erase(&p, sizeof(p));
    return status;
}

static bool valid_inputs(npa_span key, npa_span nonce, npa_span aad, npa_span input, npa_buf *out)
{
    return out && key.len == 32 && nonce.len == 12 && npa_span_valid(key) &&
           npa_span_valid(nonce) && npa_span_valid(aad) && npa_span_valid(input);
}

npa_status npa2_seal(nopen_api_ctx_t *ctx, npa_span key, npa_span nonce, npa_span aad,
                       npa_span input, npa_buf *out)
{
    if (!valid_inputs(key, nonce, aad, input, out))
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    npa_buf encrypted;
    status = npa_alloc_buf(input.len + 16, &encrypted);
    if (status != NPA_OK)
        return status;
    status = stream_xor(ctx, key, nonce, input, encrypted.data);
    if (status == NPA_OK)
        status = tag_for(ctx, key, nonce, aad, (npa_span){encrypted.data, input.len},
                         (unsigned char *)encrypted.data + input.len);
    if (status == NPA_OK)
        *out = encrypted;
    else
        npa_buf_free(&encrypted);
    return status;
}

npa_status npa2_unseal(nopen_api_ctx_t *ctx, npa_span key, npa_span nonce, npa_span aad,
                         npa_span input, npa_buf *out)
{
    if (!valid_inputs(key, nonce, aad, input, out) || input.len < 16)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    npa_span ciphertext = {input.data, input.len - 16};
    unsigned char tag[16];
    status = tag_for(ctx, key, nonce, aad, ciphertext, tag);
    if (status == NPA_OK &&
        !npa2_constant_equal((npa_span){(const char *)tag, 16}, (npa_span){input.data + ciphertext.len, 16}))
        status = NPA_DENIED;
    erase(tag, sizeof(tag));
    if (status != NPA_OK)
        return status;
    npa_buf plaintext;
    status = npa_alloc_buf(ciphertext.len, &plaintext);
    if (status != NPA_OK)
        return status;
    status = stream_xor(ctx, key, nonce, ciphertext, plaintext.data);
    if (status == NPA_OK && npa_cancelled(ctx))
        status = NPA_CANCELLED;
    if (status == NPA_OK) {
        *out = plaintext;
    } else {
        erase(plaintext.data, plaintext.len);
        npa_buf_free(&plaintext);
    }
    return status;
}
