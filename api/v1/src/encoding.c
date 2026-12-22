#include "internal.h"

/* FIPS 180-4 implementation from NopenScript Runtime/src/napp_native.c (8f46179). */
typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
} sha256_ctx_t;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0ULL;
    ctx->buflen = 0u;
}

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7u) ^ rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17u) ^ rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0u) return;
    ctx->bitcount += (uint64_t)len * 8ULL;
    size_t i = 0u;
    if (ctx->buflen > 0u) {
        size_t need = 64u - ctx->buflen;
        size_t take = len < need ? len : need;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        i += take;
        if (ctx->buflen == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0u;
        }
    }
    while (len - i >= 64u) {
        sha256_transform(ctx, data + i);
        i += 64u;
    }
    if (i < len) {
        ctx->buflen = len - i;
        memcpy(ctx->buf, data + i, ctx->buflen);
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56u) {
        memset(ctx->buf + ctx->buflen, 0, 64u - ctx->buflen);
        sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0u;
    }
    memset(ctx->buf + ctx->buflen, 0, 56u - ctx->buflen);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)((ctx->bitcount >> (56 - i * 8)) & 0xFFULL);
    }
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

void npa_sha256(npa_span bytes, uint8_t out_digest[32]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    if (bytes.data && bytes.len > 0u) sha256_update(&ctx, (const uint8_t *)bytes.data, bytes.len);
    sha256_final(&ctx, out_digest);
}

static const char hex[] = "0123456789abcdef";
static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

npa_status npa_hex_encode(npa_span bytes, npa_buf *out)
{
    if (!npa_span_valid(bytes))
        return NPA_INVALID;
    npa_status status = npa_alloc_buf(bytes.len * 2, out);
    if (status == NPA_OK) {
        for (size_t i = 0; i < bytes.len; ++i) {
            unsigned char c = (unsigned char)bytes.data[i];
            out->data[i * 2] = hex[c >> 4];
            out->data[i * 2 + 1] = hex[c & 15];
        }
    }
    return status;
}

static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

npa_status npa_hex_decode(npa_span text, npa_buf *out)
{
    if (!npa_span_valid(text) || !out || text.len % 2)
        return NPA_INVALID;
    npa_buf result;
    npa_status status = npa_alloc_buf(text.len / 2, &result);
    if (status != NPA_OK)
        return status;
    for (size_t i = 0; i < result.len; ++i) {
        int high = hex_value((unsigned char)text.data[i * 2]);
        int low = hex_value((unsigned char)text.data[i * 2 + 1]);
        if (high < 0 || low < 0) {
            npa_buf_free(&result);
            return NPA_INVALID;
        }
        result.data[i] = (char)(high * 16 + low);
    }
    *out = result;
    return NPA_OK;
}

npa_status npa_base64_encode(npa_span bytes, npa_buf *out)
{
    if (!npa_span_valid(bytes))
        return NPA_INVALID;
    npa_status status = npa_alloc_buf((bytes.len + 2) / 3 * 4, out);
    if (status != NPA_OK)
        return status;
    for (size_t i = 0, dst = 0; i < bytes.len; i += 3, dst += 4) {
        size_t left = bytes.len - i;
        unsigned a = (unsigned char)bytes.data[i];
        unsigned b = left > 1 ? (unsigned char)bytes.data[i + 1] : 0;
        unsigned c = left > 2 ? (unsigned char)bytes.data[i + 2] : 0;
        out->data[dst] = alphabet[a >> 2];
        out->data[dst + 1] = alphabet[(a & 3) * 16 + (b >> 4)];
        out->data[dst + 2] = left > 1 ? alphabet[(b & 15) * 4 + (c >> 6)] : '=';
        out->data[dst + 3] = left > 2 ? alphabet[c & 63] : '=';
    }
    return NPA_OK;
}

static int base64_value(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    return c == '/' ? 63 : -1;
}

npa_status npa_base64_decode(npa_span text, npa_buf *out)
{
    if (!npa_span_valid(text) || !out || text.len % 4)
        return NPA_INVALID;
    size_t pad = 0;
    if (text.len && text.data[text.len - 1] == '=')
        pad = text.data[text.len - 2] == '=' ? 2 : 1;
    npa_buf result;
    npa_status status = npa_alloc_buf(text.len / 4 * 3 - pad, &result);
    if (status != NPA_OK)
        return status;
    for (size_t i = 0, dst = 0; i < text.len; i += 4) {
        size_t tail = i + 4 == text.len ? pad : 0;
        int a = base64_value((unsigned char)text.data[i]);
        int b = base64_value((unsigned char)text.data[i + 1]);
        int c = tail == 2 ? 0 : base64_value((unsigned char)text.data[i + 2]);
        int d = tail ? 0 : base64_value((unsigned char)text.data[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0 || (tail == 2 && (b & 15)) || (tail == 1 && (c & 3))) {
            npa_buf_free(&result);
            return NPA_INVALID;
        }
        result.data[dst++] = (char)(a * 4 + (b >> 4));
        if (tail < 2)
            result.data[dst++] = (char)((b & 15) * 16 + (c >> 2));
        if (!tail)
            result.data[dst++] = (char)((c & 3) * 64 + d);
    }
    *out = result;
    return NPA_OK;
}
