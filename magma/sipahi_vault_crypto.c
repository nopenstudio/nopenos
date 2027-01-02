#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sipahi.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

/* ---- Güvenli bellek temizleme, sabit-zamanlı karşılaştırma, rastgelelik ---- */

void sipahi_secure_zero(void *ptr, size_t len)
{
    if (!ptr || !len)
        return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--)
        *p++ = 0u;
    __asm__ volatile("" : : "r"(ptr) : "memory");
}

bool sipahi_ct_equal(const void *a, const void *b, size_t len)
{
    if (!a || !b)
        return false;
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; ++i)
        diff |= (uint8_t)(x[i] ^ y[i]);
    return diff == 0u;
}

int sipahi_random_bytes(uint8_t *out, size_t len)
{
    if (!out && len)
        return -EINVAL;
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(out + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        off += (size_t)n;
    }
    return 0;
}

static inline uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline uint64_t load64_le(const uint8_t *p)
{
    return (uint64_t)load32_le(p) | ((uint64_t)load32_le(p + 4) << 32);
}

static inline void store64_le(uint8_t *p, uint64_t v)
{
    store32_le(p, (uint32_t)(v & 0xffffffffu));
    store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t load32_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static inline uint64_t rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64u - n));
}

/* ---- SHA-256 (FIPS 180-4) + HMAC-SHA256 + HKDF-SHA256 (RFC 5869) ---------- */

typedef struct {
    uint32_t h[8];
    uint64_t total_bits;
    uint8_t buf[64];
    size_t buf_len;
} sha256_ctx;

static const uint32_t sha256_k[64] = {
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
    0x90befffaU, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_init(sha256_ctx *c)
{
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total_bits = 0u;
    c->buf_len = 0u;
}

static void sha256_compress(sha256_ctx *c, const uint8_t block[64])
{
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i)
        w[i] = load32_be(block + 4u * i);
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
    sipahi_secure_zero(w, sizeof(w));
}

static void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len)
{
    if (!len)
        return;
    c->total_bits += (uint64_t)len * 8u;
    size_t off = 0;
    if (c->buf_len) {
        size_t take = 64u - c->buf_len;
        if (take > len)
            take = len;
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        off += take;
        if (c->buf_len == 64u) {
            sha256_compress(c, c->buf);
            c->buf_len = 0u;
        }
    }
    while (len - off >= 64u) {
        sha256_compress(c, data + off);
        off += 64u;
    }
    if (off < len) {
        c->buf_len = len - off;
        memcpy(c->buf, data + off, c->buf_len);
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    c->buf[c->buf_len++] = 0x80u;
    if (c->buf_len > 56u) {
        memset(c->buf + c->buf_len, 0, 64u - c->buf_len);
        sha256_compress(c, c->buf);
        c->buf_len = 0u;
    }
    memset(c->buf + c->buf_len, 0, 56u - c->buf_len);
    store32_be(c->buf + 56, (uint32_t)(c->total_bits >> 32));
    store32_be(c->buf + 60, (uint32_t)(c->total_bits & 0xffffffffu));
    sha256_compress(c, c->buf);
    for (unsigned i = 0; i < 8; ++i)
        store32_be(out + 4u * i, c->h[i]);
    sipahi_secure_zero(c, sizeof(*c));
}

void sipahi_sha256(const uint8_t *data, size_t len, uint8_t out[SIPAHI_HASH_BYTES])
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    if (data && len)
        sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

void sipahi_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len,
                        uint8_t out[SIPAHI_HASH_BYTES])
{
    uint8_t block[64];
    memset(block, 0, sizeof(block));
    if (key && key_len > sizeof(block)) {
        sipahi_sha256(key, key_len, block);
    } else if (key && key_len) {
        memcpy(block, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64; ++i) {
        ipad[i] = (uint8_t)(block[i] ^ 0x36u);
        opad[i] = (uint8_t)(block[i] ^ 0x5cu);
    }
    sha256_ctx inner;
    sha256_init(&inner);
    sha256_update(&inner, ipad, sizeof(ipad));
    if (data && data_len)
        sha256_update(&inner, data, data_len);
    uint8_t inner_digest[32];
    sha256_final(&inner, inner_digest);

    sha256_ctx outer;
    sha256_init(&outer);
    sha256_update(&outer, opad, sizeof(opad));
    sha256_update(&outer, inner_digest, sizeof(inner_digest));
    sha256_final(&outer, out);

    sipahi_secure_zero(block, sizeof(block));
    sipahi_secure_zero(ipad, sizeof(ipad));
    sipahi_secure_zero(opad, sizeof(opad));
    sipahi_secure_zero(inner_digest, sizeof(inner_digest));
}

int sipahi_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len)
{
    if (!okm || okm_len == 0u || okm_len > 255u * 32u)
        return -EINVAL;
    uint8_t zero_salt[32] = {0};
    const uint8_t *use_salt = (salt && salt_len) ? salt : zero_salt;
    size_t use_salt_len = (salt && salt_len) ? salt_len : sizeof(zero_salt);

    uint8_t prk[32];
    sipahi_hmac_sha256(use_salt, use_salt_len, ikm, ikm_len, prk);

    uint8_t t[32];
    size_t t_len = 0;
    size_t off = 0;
    uint8_t counter = 1u;
    while (off < okm_len) {
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        memcpy(block, prk, 32);
        uint8_t ipad[64], opad[64];
        for (size_t i = 0; i < 64; ++i) {
            ipad[i] = (uint8_t)(block[i] ^ 0x36u);
            opad[i] = (uint8_t)(block[i] ^ 0x5cu);
        }
        sha256_ctx in;
        sha256_init(&in);
        sha256_update(&in, ipad, 64);
        if (t_len)
            sha256_update(&in, t, t_len);
        if (info && info_len)
            sha256_update(&in, info, info_len);
        sha256_update(&in, &counter, 1);
        uint8_t inner_dig[32];
        sha256_final(&in, inner_dig);

        sha256_ctx out_ctx;
        sha256_init(&out_ctx);
        sha256_update(&out_ctx, opad, 64);
        sha256_update(&out_ctx, inner_dig, 32);
        sha256_final(&out_ctx, t);
        t_len = 32;

        size_t take = okm_len - off > 32u ? 32u : okm_len - off;
        memcpy(okm + off, t, take);
        off += take;
        counter++;

        sipahi_secure_zero(block, sizeof(block));
        sipahi_secure_zero(ipad, sizeof(ipad));
        sipahi_secure_zero(opad, sizeof(opad));
        sipahi_secure_zero(inner_dig, sizeof(inner_dig));
    }
    sipahi_secure_zero(prk, sizeof(prk));
    sipahi_secure_zero(t, sizeof(t));
    return 0;
}

/* ---- RFC 7748 X25519 (Curve25519 Montgomery merdiveni, UB-siz saf C11) ---- */

typedef int64_t gf25519[16];

static void gf_carry(gf25519 o)
{
    for (int i = 0; i < 16; ++i) {
        o[i] += 65536;
        int64_t c = o[i] >> 16;
        o[(i + 1) & 15] += c - 1 + (i == 15 ? 37 * (c - 1) : 0);
        o[i] -= c * 65536;
    }
}

static void gf_sel(gf25519 p, gf25519 q, uint64_t bit)
{
    uint64_t mask = 0u - (bit & 1u);
    for (int i = 0; i < 16; ++i) {
        uint64_t pi = (uint64_t)p[i];
        uint64_t qi = (uint64_t)q[i];
        uint64_t t = mask & (pi ^ qi);
        p[i] = (int64_t)(pi ^ t);
        q[i] = (int64_t)(qi ^ t);
    }
}

static void gf_pack(uint8_t out[32], const gf25519 n)
{
    gf25519 t, m;
    for (int i = 0; i < 16; ++i)
        t[i] = n[i];
    gf_carry(t);
    gf_carry(t);
    gf_carry(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        uint64_t b = (uint64_t)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        gf_sel(t, m, 1u - b);
    }
    for (int i = 0; i < 16; ++i) {
        out[2 * i] = (uint8_t)(t[i] & 0xff);
        out[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static void gf_unpack(gf25519 o, const uint8_t n[32])
{
    for (int i = 0; i < 16; ++i)
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void gf_add(gf25519 o, const gf25519 a, const gf25519 b)
{
    for (int i = 0; i < 16; ++i)
        o[i] = a[i] + b[i];
}

static void gf_sub(gf25519 o, const gf25519 a, const gf25519 b)
{
    for (int i = 0; i < 16; ++i)
        o[i] = a[i] - b[i];
}

static void gf_mul(gf25519 o, const gf25519 a, const gf25519 b)
{
    int64_t t[31] = {0};
    for (int i = 0; i < 16; ++i)
        for (int j = 0; j < 16; ++j)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; ++i)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i)
        o[i] = t[i];
    gf_carry(o);
    gf_carry(o);
}

static void gf_sq(gf25519 o, const gf25519 a)
{
    gf_mul(o, a, a);
}

static void gf_inv(gf25519 o, const gf25519 i)
{
    gf25519 c;
    for (int a = 0; a < 16; ++a)
        c[a] = i[a];
    for (int a = 253; a >= 0; --a) {
        gf_sq(c, c);
        if (a != 2 && a != 4)
            gf_mul(c, c, i);
    }
    for (int a = 0; a < 16; ++a)
        o[a] = c[a];
}

int sipahi_x25519(uint8_t shared[SIPAHI_KEY_BYTES],
                  const uint8_t scalar[SIPAHI_KEY_BYTES],
                  const uint8_t peer_point[SIPAHI_KEY_BYTES])
{
    if (!shared || !scalar || !peer_point)
        return -EINVAL;

    uint8_t z[32];
    memcpy(z, scalar, 32);
    z[0] &= 248u;
    z[31] = (uint8_t)((z[31] & 127u) | 64u);

    gf25519 x, a = {1}, b = {0}, c = {0}, d = {1}, e, f;
    static const gf25519 a24 = {0xdb41, 1};
    gf_unpack(x, peer_point);
    for (int i = 0; i < 16; ++i)
        b[i] = x[i];

    for (int i = 254; i >= 0; --i) {
        uint64_t r = (uint64_t)((z[i >> 3] >> (i & 7)) & 1u);
        gf_sel(a, b, r);
        gf_sel(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sq(d, e);
        gf_sq(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sq(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, a24);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sq(b, e);
        gf_sel(a, b, r);
        gf_sel(c, d, r);
    }

    gf_inv(c, c);
    gf_mul(a, a, c);
    gf_pack(shared, a);

    sipahi_secure_zero(z, sizeof(z));
    sipahi_secure_zero(a, sizeof(a));
    sipahi_secure_zero(b, sizeof(b));
    sipahi_secure_zero(c, sizeof(c));
    sipahi_secure_zero(d, sizeof(d));
    sipahi_secure_zero(e, sizeof(e));
    sipahi_secure_zero(f, sizeof(f));

    /* RFC 7748 §6.1: tümü sıfır olan düşük dereceli ortak sırrı reddet. */
    uint8_t nonzero = 0u;
    for (int i = 0; i < 32; ++i)
        nonzero |= shared[i];
    if (nonzero == 0u)
        return -EACCES;
    return 0;
}

void sipahi_x25519_base(uint8_t pub[SIPAHI_KEY_BYTES],
                        const uint8_t priv[SIPAHI_KEY_BYTES])
{
    uint8_t basepoint[32] = {9u};
    (void)sipahi_x25519(pub, priv, basepoint);
}

int sipahi_x25519_keypair(uint8_t priv[SIPAHI_KEY_BYTES],
                          uint8_t pub[SIPAHI_KEY_BYTES])
{
    if (!priv || !pub)
        return -EINVAL;
    int rc = sipahi_random_bytes(priv, SIPAHI_KEY_BYTES);
    if (rc < 0)
        return rc;
    priv[0] &= 248u;
    priv[31] = (uint8_t)((priv[31] & 127u) | 64u);
    sipahi_x25519_base(pub, priv);
    return 0;
}

/* ---- RFC 8439 ChaCha20-Poly1305 AEAD -------------------------------------- */

static void chacha_qr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    *a += *b; *d = rotl32(*d ^ *a, 16);
    *c += *d; *b = rotl32(*b ^ *c, 12);
    *a += *b; *d = rotl32(*d ^ *a, 8);
    *c += *d; *b = rotl32(*b ^ *c, 7);
}

static void chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                           uint32_t counter, uint8_t out[64])
{
    uint32_t st[16] = {0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};
    for (unsigned i = 0; i < 8; ++i)
        st[4 + i] = load32_le(key + 4u * i);
    st[12] = counter;
    for (unsigned i = 0; i < 3; ++i)
        st[13 + i] = load32_le(nonce + 4u * i);

    uint32_t x[16];
    memcpy(x, st, sizeof(x));
    for (unsigned i = 0; i < 10; ++i) {
        chacha_qr(&x[0], &x[4], &x[8],  &x[12]);
        chacha_qr(&x[1], &x[5], &x[9],  &x[13]);
        chacha_qr(&x[2], &x[6], &x[10], &x[14]);
        chacha_qr(&x[3], &x[7], &x[11], &x[15]);
        chacha_qr(&x[0], &x[5], &x[10], &x[15]);
        chacha_qr(&x[1], &x[6], &x[11], &x[12]);
        chacha_qr(&x[2], &x[7], &x[8],  &x[13]);
        chacha_qr(&x[3], &x[4], &x[9],  &x[14]);
    }
    for (unsigned i = 0; i < 16; ++i)
        store32_le(out + 4u * i, x[i] + st[i]);
    sipahi_secure_zero(x, sizeof(x));
    sipahi_secure_zero(st, sizeof(st));
}

static void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                         const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t block[64];
    for (size_t off = 0; off < len; off += 64u) {
        chacha20_block(key, nonce, (uint32_t)(1u + off / 64u), block);
        size_t take = len - off > 64u ? 64u : len - off;
        for (size_t i = 0; i < take; ++i)
            out[off + i] = (uint8_t)(in[off + i] ^ block[i]);
    }
    sipahi_secure_zero(block, sizeof(block));
}

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} poly1305_ctx;

static void poly1305_init(poly1305_ctx *p, const uint8_t key[32])
{
    static const uint32_t masks[5] = {
        0x3ffffffu, 0x3ffff03u, 0x3ffc0ffu, 0x3f03fffu, 0x00fffffu
    };
    memset(p, 0, sizeof(*p));
    for (unsigned i = 0; i < 5; ++i)
        p->r[i] = (load32_le(key + 3u * i) >> (2u * i)) & masks[i];
    for (unsigned i = 0; i < 4; ++i)
        p->pad[i] = load32_le(key + 16u + 4u * i);
}

static void poly1305_block(poly1305_ctx *p, const uint8_t block[16])
{
    uint32_t *h = p->h;
    for (unsigned i = 0; i < 5; ++i)
        h[i] += (load32_le(block + 3u * i) >> (2u * i)) & 0x3ffffffu;
    h[4] += 1u << 24;
    uint64_t prod[5] = {0};
    for (unsigned i = 0; i < 5; ++i) {
        for (unsigned j = 0; j < 5; ++j) {
            unsigned limb = i + j;
            uint64_t term = (uint64_t)h[i] * (uint64_t)p->r[j];
            if (limb >= 5)
                prod[limb - 5] += term * 5u;
            else
                prod[limb] += term;
        }
    }
    for (unsigned i = 0; i < 4; ++i) {
        h[i] = (uint32_t)prod[i] & 0x3ffffffu;
        prod[i + 1] += prod[i] >> 26;
    }
    h[4] = (uint32_t)prod[4] & 0x3ffffffu;
    h[0] += (uint32_t)(prod[4] >> 26) * 5u;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffffu;
    sipahi_secure_zero(prod, sizeof(prod));
}

static void poly1305_padded(poly1305_ctx *p, const uint8_t *data, size_t len)
{
    size_t off = 0;
    while (len - off >= 16u) {
        poly1305_block(p, data + off);
        off += 16u;
    }
    if (off < len) {
        uint8_t tail[16] = {0};
        memcpy(tail, data + off, len - off);
        poly1305_block(p, tail);
        sipahi_secure_zero(tail, sizeof(tail));
    }
}

static void poly1305_final(poly1305_ctx *p, uint8_t tag[16])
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

    uint32_t g[5];
    g[0] = h[0] + 5u;
    for (unsigned i = 0; i < 4; ++i) {
        g[i + 1] = h[i + 1] + (g[i] >> 26);
        g[i] &= 0x3ffffffu;
    }
    g[4] -= 1u << 26;
    uint32_t use_g = (g[4] >> 31) - 1u;
    for (unsigned i = 0; i < 5; ++i)
        h[i] = (h[i] & ~use_g) | (g[i] & use_g);

    uint32_t packed[4] = {
        h[0] | (h[1] << 26),
        (h[1] >> 6) | (h[2] << 20),
        (h[2] >> 12) | (h[3] << 14),
        (h[3] >> 18) | (h[4] << 8)
    };
    uint64_t carry = 0u;
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t sum = (uint64_t)packed[i] + (uint64_t)p->pad[i] + carry;
        store32_le(tag + 4u * i, (uint32_t)(sum & 0xffffffffu));
        carry = sum >> 32;
    }
    sipahi_secure_zero(g, sizeof(g));
    sipahi_secure_zero(packed, sizeof(packed));
    sipahi_secure_zero(p, sizeof(*p));
}

static void aead_compute_tag(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             uint8_t tag[16])
{
    uint8_t poly_key[64];
    chacha20_block(key, nonce, 0u, poly_key);
    poly1305_ctx p;
    poly1305_init(&p, poly_key);
    sipahi_secure_zero(poly_key, sizeof(poly_key));

    if (aad && aad_len)
        poly1305_padded(&p, aad, aad_len);
    if (ct && ct_len)
        poly1305_padded(&p, ct, ct_len);

    uint8_t lens[16];
    store64_le(lens, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_block(&p, lens);
    poly1305_final(&p, tag);
}

int sipahi_chacha20_poly1305_seal(const uint8_t key[SIPAHI_KEY_BYTES],
                                  const uint8_t nonce[SIPAHI_NONCE_BYTES],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *plaintext, size_t pt_len,
                                  uint8_t *ciphertext_and_tag)
{
    if (!key || !nonce || !ciphertext_and_tag || (!plaintext && pt_len))
        return -EINVAL;
    if (pt_len)
        chacha20_xor(key, nonce, plaintext, pt_len, ciphertext_and_tag);
    aead_compute_tag(key, nonce, aad, aad_len, ciphertext_and_tag, pt_len,
                     ciphertext_and_tag + pt_len);
    return 0;
}

int sipahi_chacha20_poly1305_open(const uint8_t key[SIPAHI_KEY_BYTES],
                                  const uint8_t nonce[SIPAHI_NONCE_BYTES],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ciphertext_and_tag, size_t ct_tag_len,
                                  uint8_t *plaintext)
{
    if (!key || !nonce || !ciphertext_and_tag || ct_tag_len < SIPAHI_TAG_BYTES)
        return -EINVAL;
    size_t ct_len = ct_tag_len - SIPAHI_TAG_BYTES;
    if (!plaintext && ct_len)
        return -EINVAL;
    uint8_t expected[SIPAHI_TAG_BYTES];
    aead_compute_tag(key, nonce, aad, aad_len, ciphertext_and_tag, ct_len, expected);
    bool ok = sipahi_ct_equal(expected, ciphertext_and_tag + ct_len, SIPAHI_TAG_BYTES);
    sipahi_secure_zero(expected, sizeof(expected));
    if (!ok)
        return -EBADMSG;
    if (ct_len)
        chacha20_xor(key, nonce, ciphertext_and_tag, ct_len, plaintext);
    return 0;
}

/* ---- BLAKE2b (RFC 7693) + Argon2id (RFC 9106, bellek-sert PIN KDF) -------- */

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t buf[128];
    size_t buf_len;
    size_t out_len;
} blake2b_ctx;

static const uint64_t blake2b_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t blake2b_sigma[12][16] = {
    { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15},
    {14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3},
    {11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4},
    { 7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8},
    { 9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13},
    { 2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9},
    {12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11},
    {13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10},
    { 6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5},
    {10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0},
    { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15},
    {14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3}
};

static void blake2b_init(blake2b_ctx *c, size_t out_len)
{
    memcpy(c->h, blake2b_iv, sizeof(blake2b_iv));
    c->h[0] ^= 0x01010000ULL ^ (uint64_t)out_len;
    c->t[0] = 0u;
    c->t[1] = 0u;
    c->buf_len = 0u;
    c->out_len = out_len;
}

static void blake2b_g(uint64_t v[16], int a, int b, int c, int d, uint64_t x, uint64_t y)
{
    v[a] = v[a] + v[b] + x;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr64(v[b] ^ v[c], 63);
}

static void blake2b_compress(blake2b_ctx *ctx, const uint8_t block[128], bool last)
{
    uint64_t m[16], v[16];
    for (int i = 0; i < 16; ++i)
        m[i] = load64_le(block + 8u * (size_t)i);
    for (int i = 0; i < 8; ++i) {
        v[i] = ctx->h[i];
        v[i + 8] = blake2b_iv[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    if (last)
        v[14] = ~v[14];
    for (int r = 0; r < 12; ++r) {
        const uint8_t *s = blake2b_sigma[r];
        blake2b_g(v, 0, 4,  8, 12, m[s[0]],  m[s[1]]);
        blake2b_g(v, 1, 5,  9, 13, m[s[2]],  m[s[3]]);
        blake2b_g(v, 2, 6, 10, 14, m[s[4]],  m[s[5]]);
        blake2b_g(v, 3, 7, 11, 15, m[s[6]],  m[s[7]]);
        blake2b_g(v, 0, 5, 10, 15, m[s[8]],  m[s[9]]);
        blake2b_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
        blake2b_g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i)
        ctx->h[i] ^= v[i] ^ v[i + 8];
    sipahi_secure_zero(m, sizeof(m));
    sipahi_secure_zero(v, sizeof(v));
}

static void blake2b_update(blake2b_ctx *c, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        if (c->buf_len == 128u) {
            c->t[0] += 128u;
            if (c->t[0] < 128u)
                c->t[1]++;
            blake2b_compress(c, c->buf, false);
            c->buf_len = 0u;
        }
        c->buf[c->buf_len++] = data[i];
    }
}

static void blake2b_final(blake2b_ctx *c, uint8_t *out)
{
    c->t[0] += (uint64_t)c->buf_len;
    if (c->t[0] < (uint64_t)c->buf_len)
        c->t[1]++;
    while (c->buf_len < 128u)
        c->buf[c->buf_len++] = 0u;
    blake2b_compress(c, c->buf, true);
    uint8_t full[64];
    for (int i = 0; i < 8; ++i)
        store64_le(full + 8u * (size_t)i, c->h[i]);
    memcpy(out, full, c->out_len);
    sipahi_secure_zero(full, sizeof(full));
    sipahi_secure_zero(c, sizeof(*c));
}

static void blake2b_u32(blake2b_ctx *c, uint32_t v)
{
    uint8_t b[4];
    store32_le(b, v);
    blake2b_update(c, b, 4);
}

static void argon2_hprime(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
    uint8_t len_le[4];
    store32_le(len_le, (uint32_t)out_len);
    if (out_len <= 64u) {
        blake2b_ctx c;
        blake2b_init(&c, out_len);
        blake2b_update(&c, len_le, 4);
        blake2b_update(&c, in, in_len);
        blake2b_final(&c, out);
        return;
    }
    uint8_t v[64];
    blake2b_ctx c;
    blake2b_init(&c, 64u);
    blake2b_update(&c, len_le, 4);
    blake2b_update(&c, in, in_len);
    blake2b_final(&c, v);
    memcpy(out, v, 32u);
    size_t pos = 32u;
    size_t rem = out_len - 32u;
    while (rem > 64u) {
        blake2b_init(&c, 64u);
        blake2b_update(&c, v, 64u);
        blake2b_final(&c, v);
        memcpy(out + pos, v, 32u);
        pos += 32u;
        rem -= 32u;
    }
    blake2b_init(&c, rem);
    blake2b_update(&c, v, 64u);
    blake2b_final(&c, out + pos);
    sipahi_secure_zero(v, sizeof(v));
}

typedef struct {
    uint64_t v[128];
} argon2_block;

static inline uint64_t fblamka(uint64_t x, uint64_t y)
{
    uint64_t m = (uint64_t)(uint32_t)x * (uint64_t)(uint32_t)y;
    return x + y + 2ULL * m;
}

static void gb(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d)
{
    *a = fblamka(*a, *b); *d = rotr64(*d ^ *a, 32);
    *c = fblamka(*c, *d); *b = rotr64(*b ^ *c, 24);
    *a = fblamka(*a, *b); *d = rotr64(*d ^ *a, 16);
    *c = fblamka(*c, *d); *b = rotr64(*b ^ *c, 63);
}

static void blamka_round(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3,
                         uint64_t *v4, uint64_t *v5, uint64_t *v6, uint64_t *v7,
                         uint64_t *v8, uint64_t *v9, uint64_t *v10, uint64_t *v11,
                         uint64_t *v12, uint64_t *v13, uint64_t *v14, uint64_t *v15)
{
    gb(v0, v4, v8,  v12); gb(v1, v5, v9,  v13);
    gb(v2, v6, v10, v14); gb(v3, v7, v11, v15);
    gb(v0, v5, v10, v15); gb(v1, v6, v11, v12);
    gb(v2, v7, v8,  v13); gb(v3, v4, v9,  v14);
}

static void argon2_compress(argon2_block *dst, const argon2_block *prev,
                            const argon2_block *ref, bool xor_with_dst)
{
    argon2_block r, z;
    for (int i = 0; i < 128; ++i)
        r.v[i] = prev->v[i] ^ ref->v[i];
    z = r;

    /* Satır bazlı P permütasyonu (8 grup x 16 uint64_t). */
    for (int i = 0; i < 8; ++i) {
        uint64_t *row = &z.v[16 * i];
        blamka_round(&row[0],  &row[1],  &row[2],  &row[3],
                     &row[4],  &row[5],  &row[6],  &row[7],
                     &row[8],  &row[9],  &row[10], &row[11],
                     &row[12], &row[13], &row[14], &row[15]);
    }
    /* Sütun bazlı P permütasyonu (8 sütun çifti). */
    for (int i = 0; i < 8; ++i) {
        int c = 2 * i;
        blamka_round(&z.v[c + 0],   &z.v[c + 1],   &z.v[c + 16],  &z.v[c + 17],
                     &z.v[c + 32],  &z.v[c + 33],  &z.v[c + 48],  &z.v[c + 49],
                     &z.v[c + 64],  &z.v[c + 65],  &z.v[c + 80],  &z.v[c + 81],
                     &z.v[c + 96],  &z.v[c + 97],  &z.v[c + 112], &z.v[c + 113]);
    }

    if (xor_with_dst) {
        for (int i = 0; i < 128; ++i)
            dst->v[i] ^= r.v[i] ^ z.v[i];
    } else {
        for (int i = 0; i < 128; ++i)
            dst->v[i] = r.v[i] ^ z.v[i];
    }
    sipahi_secure_zero(&r, sizeof(r));
    sipahi_secure_zero(&z, sizeof(z));
}

static void argon2_gen_addresses(argon2_block *addr, uint32_t pass, uint32_t slice,
                                 uint32_t m_prime, uint32_t iterations, uint32_t counter)
{
    argon2_block zero, input;
    memset(&zero, 0, sizeof(zero));
    memset(&input, 0, sizeof(input));
    input.v[0] = pass;
    input.v[1] = 0u; /* lane 0 (p=1) */
    input.v[2] = slice;
    input.v[3] = m_prime;
    input.v[4] = iterations;
    input.v[5] = 2u; /* Argon2id */
    input.v[6] = counter;
    argon2_compress(addr, &zero, &input, false);
    argon2_compress(addr, &zero, addr, false);
}

static uint32_t argon2_map_index(uint32_t j1, uint32_t pass, uint32_t slice,
                                 uint32_t seg_len, uint32_t idx_in_seg, uint32_t m_prime)
{
    uint32_t ref_area_size;
    if (pass == 0u) {
        if (slice == 0u)
            ref_area_size = idx_in_seg - 1u;
        else
            ref_area_size = slice * seg_len + idx_in_seg - 1u;
    } else {
        ref_area_size = m_prime - seg_len + idx_in_seg - 1u;
    }

    uint64_t rel = j1;
    rel = (rel * rel) >> 32;
    rel = ref_area_size - 1u - ((ref_area_size * rel) >> 32);

    uint32_t start = 0u;
    if (pass != 0u && slice != 3u)
        start = (slice + 1u) * seg_len;
    return (uint32_t)((start + rel) % m_prime);
}

int sipahi_argon2id(const uint8_t *pwd, size_t pwd_len,
                    const uint8_t *salt, size_t salt_len,
                    uint32_t iterations, uint32_t memory_kib,
                    uint8_t *out, size_t out_len)
{
    if (!out || out_len < 4u || out_len > 1024u || !iterations ||
        (!pwd && pwd_len) || (!salt && salt_len) || salt_len < 8u ||
        memory_kib < 8u || memory_kib > 65536u)
        return -EINVAL;

    const uint32_t p = 1u;
    const uint32_t sync_points = 4u;
    uint32_t m_prime = (memory_kib / (sync_points * p)) * (sync_points * p);
    if (m_prime < 8u)
        m_prime = 8u;
    uint32_t seg_len = m_prime / sync_points;

    argon2_block *mem = calloc(m_prime, sizeof(argon2_block));
    if (!mem)
        return -ENOMEM;

    /* H0 = BLAKE2b-64(p || T || m || t || v=0x13 || y=2 || len(P)||P || len(S)||S || 0 || 0) */
    uint8_t h0[64];
    blake2b_ctx c;
    blake2b_init(&c, 64u);
    blake2b_u32(&c, p);
    blake2b_u32(&c, (uint32_t)out_len);
    blake2b_u32(&c, memory_kib);
    blake2b_u32(&c, iterations);
    blake2b_u32(&c, 0x13u);
    blake2b_u32(&c, 2u); /* Argon2id */
    blake2b_u32(&c, (uint32_t)pwd_len);
    if (pwd_len)
        blake2b_update(&c, pwd, pwd_len);
    blake2b_u32(&c, (uint32_t)salt_len);
    if (salt_len)
        blake2b_update(&c, salt, salt_len);
    blake2b_u32(&c, 0u); /* secret len */
    blake2b_u32(&c, 0u); /* associated data len */
    blake2b_final(&c, h0);

    /* İlk iki blok: B[0] ve B[1] */
    uint8_t seed[72];
    memcpy(seed, h0, 64u);
    store32_le(seed + 68, 0u); /* lane 0 */
    uint8_t raw_block[1024];
    for (uint32_t blk = 0; blk < 2u; ++blk) {
        store32_le(seed + 64, blk);
        argon2_hprime(raw_block, sizeof(raw_block), seed, sizeof(seed));
        for (int i = 0; i < 128; ++i)
            mem[blk].v[i] = load64_le(raw_block + 8u * (size_t)i);
    }
    sipahi_secure_zero(h0, sizeof(h0));
    sipahi_secure_zero(seed, sizeof(seed));

    /* Argon2id ana döngüsü */
    argon2_block addr_block;
    for (uint32_t pass = 0; pass < iterations; ++pass) {
        for (uint32_t slice = 0; slice < sync_points; ++slice) {
            bool data_independent = (pass == 0u && slice < 2u);
            uint32_t addr_counter = 0u;
            uint32_t start_idx = (pass == 0u && slice == 0u) ? 2u : 0u;
            for (uint32_t i = start_idx; i < seg_len; ++i) {
                uint32_t cur = slice * seg_len + i;
                uint32_t prev = (cur == 0u) ? (m_prime - 1u) : (cur - 1u);
                uint32_t j1;
                if (data_independent) {
                    if (i % 128u == 0u || (pass == 0u && slice == 0u && i == 2u)) {
                        addr_counter++;
                        argon2_gen_addresses(&addr_block, pass, slice, m_prime,
                                             iterations, addr_counter);
                    }
                    j1 = (uint32_t)(addr_block.v[i % 128u] & 0xffffffffu);
                } else {
                    j1 = (uint32_t)(mem[prev].v[0] & 0xffffffffu);
                }
                uint32_t ref_idx = argon2_map_index(j1, pass, slice, seg_len, i, m_prime);
                argon2_compress(&mem[cur], &mem[prev], &mem[ref_idx], pass > 0u);
            }
        }
    }

    /* Son bloktan çıktı türet ve tüm çalışma belleğini sıfırla. */
    for (int i = 0; i < 128; ++i)
        store64_le(raw_block + 8u * (size_t)i, mem[m_prime - 1u].v[i]);
    argon2_hprime(out, out_len, raw_block, sizeof(raw_block));

    sipahi_secure_zero(raw_block, sizeof(raw_block));
    sipahi_secure_zero(&addr_block, sizeof(addr_block));
    sipahi_secure_zero(mem, (size_t)m_prime * sizeof(argon2_block));
    free(mem);
    return 0;
}
