#include "internal2.h"

/* RFC 1951 length and distance alphabets. */
static const uint16_t lengths[] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
};
static const uint8_t length_extra[] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
};
static const uint16_t distances[] = {
    1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,
    4097,6145,8193,12289,16385,24577
};

typedef struct { npa_span data; size_t at; uint32_t word; unsigned count; } reader;
typedef struct { uint16_t count[16], symbols[288]; } huffman;

static bool read_bits(reader *r, unsigned count, unsigned *out)
{
    while (r->count < count) {
        if (r->at == r->data.len)
            return false;
        r->word |= (uint32_t)(unsigned char)r->data.data[r->at++] << r->count;
        r->count += 8;
    }
    *out = (unsigned)(r->word & ((1u << count) - 1u));
    r->word >>= count;
    r->count -= count;
    return true;
}

static bool build_huffman(huffman *tree, const uint8_t *sizes, unsigned n, bool allow_single, bool allow_empty)
{
    *tree = (huffman){0};
    unsigned max = 0;
    for (unsigned i = 0; i < n; ++i) {
        if (sizes[i] > 15)
            return false;
        ++tree->count[sizes[i]];
        if (max < sizes[i])
            max = sizes[i];
    }
    if (tree->count[0] == n)
        return allow_empty;
    unsigned slots = 1;
    for (unsigned i = 1; i <= 15; ++i) {
        slots *= 2u;
        if (tree->count[i] > slots)
            return false;
        slots -= tree->count[i];
    }
    if (slots && !(allow_single && max == 1))
        return false;
    unsigned offsets[16] = {0};
    for (unsigned i = 1; i < 15; ++i)
        offsets[i + 1] = offsets[i] + tree->count[i];
    for (unsigned i = 0; i < n; ++i) {
        if (sizes[i])
            tree->symbols[offsets[sizes[i]]++] = (uint16_t)i;
    }
    return true;
}

static bool decode(reader *r, const huffman *tree, unsigned *symbol)
{
    unsigned code = 0, first = 0, start = 0;
    for (unsigned len = 1; len <= 15; ++len) {
        unsigned bit;
        if (!read_bits(r, 1, &bit))
            return false;
        code = (code << 1) | bit;
        unsigned count = tree->count[len];
        if (code >= first && code - first < count) {
            *symbol = tree->symbols[start + code - first];
            return true;
        }
        start += count;
        first = (first + count) << 1;
    }
    return false;
}

static unsigned fixed_bits(unsigned symbol)
{
    if (symbol < 144)
        return 8;
    if (symbol < 256)
        return 9;
    return symbol < 280 ? 7 : 8;
}

static void fixed(huffman *lit, huffman *dist)
{
    uint8_t sizes[288];
    for (unsigned i = 0; i < 288; ++i)
        sizes[i] = (uint8_t)fixed_bits(i);
    build_huffman(lit, sizes, 288, false, false);
    memset(sizes, 5, 32);
    build_huffman(dist, sizes, 32, false, false);
}

static bool dynamic(reader *r, huffman *lit, huffman *dist)
{
    unsigned a, b, c;
    if (!read_bits(r, 5, &a) || !read_bits(r, 5, &b) || !read_bits(r, 4, &c))
        return false;
    unsigned nlit = a + 257, ndist = b + 1, ncode = c + 4;
    if (nlit > 286)
        return false;
    static const uint8_t order[] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    uint8_t code_lengths[19] = {0}, data_lengths[318];
    for (unsigned i = 0; i < ncode; ++i) {
        unsigned len;
        if (!read_bits(r, 3, &len))
            return false;
        code_lengths[order[i]] = (uint8_t)len;
    }
    huffman codes;
    if (!build_huffman(&codes, code_lengths, 19, false, false))
        return false;
    for (unsigned i = 0; i < nlit + ndist;) {
        unsigned sym;
        if (!decode(r, &codes, &sym))
            return false;
        if (sym < 16) {
            data_lengths[i++] = (uint8_t)sym;
        } else {
            unsigned repeat;
            unsigned width = sym == 16 ? 2 : sym == 17 ? 3 : 7;
            unsigned base = sym == 18 ? 11 : 3;
            if ((sym == 16 && !i) || !read_bits(r, width, &repeat) ||
                repeat + base > nlit + ndist - i)
                return false;
            uint8_t value = sym == 16 ? data_lengths[i - 1] : 0;
            memset(data_lengths + i, value, repeat + base);
            i += repeat + base;
        }
    }
    return data_lengths[256] &&
           build_huffman(lit, data_lengths, nlit, true, false) &&
           build_huffman(dist, data_lengths + nlit, ndist, true, true);
}

static size_t ratio_cap(size_t input)
{
    return input > (NPA_MAX_BYTES - NPA2_INFLATE_GRACE) / NPA2_INFLATE_RATIO ?
           NPA_MAX_BYTES : input * NPA2_INFLATE_RATIO + NPA2_INFLATE_GRACE;
}

static npa_status grow(npa_builder *b, size_t len, size_t cap)
{
    if (len > cap - b->len)
        return NPA_LIMIT;
    size_t required = b->len + len + 1u;
    if (required > b->cap) {
        size_t updated = b->cap ? b->cap * 2u : 64u;
        if (updated < required)
            updated = required;
        if (updated > cap + 1u)
            updated = cap + 1u;
        char *next = realloc(b->data, updated);
        if (!next)
            return NPA_NOMEM;
        b->data = next;
        b->cap = updated;
    }
    return NPA_OK;
}

static npa_status unpack(nopen_api_ctx_t *ctx, reader *r, const huffman *lit, const huffman *dist,
                          npa_builder *b, size_t cap, size_t origin)
{
    for (size_t count = 0;; ++count) {
        if (!(count & 255u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        unsigned symbol;
        if (!decode(r, lit, &symbol) || symbol > 285)
            return NPA_INVALID;
        if (symbol == 256)
            return NPA_OK;
        unsigned length = 1, distance = 0;
        if (symbol > 256) {
            unsigned code = symbol - 257, n, d;
            if (!read_bits(r, length_extra[code], &n) || !decode(r, dist, &d) || d >= 30)
                return NPA_INVALID;
            length = lengths[code] + n;
            if (!read_bits(r, d < 4 ? 0 : d / 2u - 1u, &n))
                return NPA_INVALID;
            distance = distances[d] + n;
            if (distance > b->len - origin)
                return NPA_INVALID;
        }
        npa_status status = grow(b, length, cap);
        if (status != NPA_OK)
            return status;
        if (symbol < 256) {
            b->data[b->len++] = (char)symbol;
        } else {
            while (length--) {
                b->data[b->len] = b->data[b->len - distance];
                ++b->len;
            }
        }
    }
}

static npa_status inflate_member(nopen_api_ctx_t *ctx, npa_span src, npa_builder *b,
                                 size_t cap, size_t *consumed)
{
    reader r = {.data = src};
    size_t origin = b->len;
    unsigned last;
    do {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        unsigned type;
        if (!read_bits(&r, 1, &last) || !read_bits(&r, 2, &type) || type == 3)
            return NPA_INVALID;
        if (!type) {
            unsigned length, inverse;
            r.word = 0;
            r.count = 0;
            if (!read_bits(&r, 16, &length) || !read_bits(&r, 16, &inverse) ||
                (length ^ inverse) != 65535u || length > src.len - r.at)
                return NPA_INVALID;
            npa_status status = npa2_append(ctx, b, (npa_span){src.data + r.at, length}, cap);
            if (status != NPA_OK)
                return status;
            r.at += length;
        } else {
            huffman lit, dist;
            if (type == 1)
                fixed(&lit, &dist);
            else if (!dynamic(&r, &lit, &dist))
                return NPA_INVALID;
            npa_status status = unpack(ctx, &r, &lit, &dist, b, cap, origin);
            if (status != NPA_OK)
                return status;
        }
    } while (!last);
    if (b->data)
        b->data[b->len] = '\0';
    *consumed = r.at;
    return NPA_OK;
}

npa_status npa2_inflate(nopen_api_ctx_t *ctx, npa_span src, size_t limit, npa_buf *out)
{
    if (!out || !npa_span_valid(src) || limit > NPA_MAX_BYTES)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    size_t cap = ratio_cap(src.len);
    if (cap > limit)
        cap = limit;
    size_t consumed;
    npa_builder b = {0};
    status = inflate_member(ctx, src, &b, cap, &consumed);
    if (status == NPA_OK && consumed != src.len)
        status = NPA_INVALID;
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}

typedef struct { npa_builder b; uint32_t word; unsigned count; npa_status status; } writer;

static void write_bits(writer *w, unsigned word, unsigned count)
{
    if (w->status != NPA_OK)
        return;
    w->word |= (uint32_t)word << w->count;
    w->count += count;
    while (w->count >= 8) {
        char byte = (char)w->word;
        w->status = npa_add(&w->b, &byte, 1, NPA_MAX_BYTES);
        if (w->status != NPA_OK)
            return;
        w->word >>= 8;
        w->count -= 8;
    }
}

static unsigned reverse_bits(unsigned word, unsigned bits)
{
    unsigned reversed = 0;
    for (unsigned i = 0; i < bits; ++i)
        reversed = (reversed << 1) | ((word >> i) & 1u);
    return reversed;
}

static void write_fixed(writer *w, unsigned symbol)
{
    unsigned code;
    if (symbol < 144)
        code = 0x30u + symbol;
    else if (symbol < 256)
        code = 0x190u + symbol - 144u;
    else if (symbol < 280)
        code = symbol - 256u;
    else
        code = 0xc0u + symbol - 280u;
    unsigned bits = fixed_bits(symbol);
    write_bits(w, reverse_bits(code, bits), bits);
}

static void write_match(writer *w, unsigned len, unsigned dist)
{
    unsigned l = 0, d = 0;
    while (l + 1 < sizeof(lengths) / sizeof(lengths[0]) && lengths[l + 1] <= len)
        ++l;
    while (d + 1 < sizeof(distances) / sizeof(distances[0]) && distances[d + 1] <= dist)
        ++d;
    write_fixed(w, l + 257);
    write_bits(w, len - lengths[l], length_extra[l]);
    write_bits(w, reverse_bits(d, 5), 5);
    write_bits(w, dist - distances[d], d < 4 ? 0 : d / 2u - 1u);
}

static uint16_t hash(const char *s)
{
    return (uint16_t)(npa2_load_le(s, 3) * UINT32_C(2654435761) >> 16);
}

static npa_status compress_fixed(nopen_api_ctx_t *ctx, npa_span src, npa_buf *out)
{
    uint32_t *last = calloc(65536u, sizeof(*last));
    if (!last)
        return NPA_NOMEM;
    writer w = {0};
    write_bits(&w, 3, 3); /* final + fixed */
    for (size_t at = 0; at < src.len && w.status == NPA_OK;) {
        if (npa_cancelled(ctx)) {
            w.status = NPA_CANCELLED;
            break;
        }
        unsigned match = 0;
        if (src.len - at >= 3) {
            uint16_t key = hash(src.data + at);
            size_t prev = last[key];
            last[key] = (uint32_t)(at + 1);
            if (prev && at - (prev - 1) <= 32768) {
                size_t max = src.len - at > 258 ? 258 : src.len - at;
                size_t distance = at - (prev - 1);
                while (match < max && src.data[at + match] == src.data[at + match - distance])
                    ++match;
                if (match >= 3) {
                    write_match(&w, match, (unsigned)distance);
                    for (unsigned i = 1; i < match && src.len - at - i >= 3; ++i)
                        last[hash(src.data + at + i)] = (uint32_t)(at + i + 1);
                }
            }
        }
        if (match < 3) {
            write_fixed(&w, (unsigned char)src.data[at]);
            match = 1;
        }
        at += match;
    }
    write_fixed(&w, 256);
    if (w.count)
        write_bits(&w, 0, 8u - w.count);
    if (w.status == NPA_OK)
        w.status = npa_finish(&w.b, out);
    free(w.b.data);
    free(last);
    return w.status;
}

static npa_status compress_stored(nopen_api_ctx_t *ctx, npa_span src, npa_buf *out)
{
    npa_builder b = {0};
    npa_status status;
    size_t at = 0;
    do {
        size_t len = src.len - at > 65535u ? 65535u : src.len - at;
        char header[5] = {(char)(at + len == src.len)};
        npa2_put_le(header + 1, len, 2);
        npa2_put_le(header + 3, len ^ 65535u, 2);
        status = npa_add(&b, header, sizeof(header), NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa2_append(ctx, &b, (npa_span){src.data ? src.data + at : NULL, len}, NPA_MAX_BYTES);
        at += len;
    } while (status == NPA_OK && at < src.len);
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}

npa_status npa2_deflate(nopen_api_ctx_t *ctx, npa_span src, npa_buf *out)
{
    if (!out || !npa_span_valid(src))
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    npa_buf compressed;
    status = compress_fixed(ctx, src, &compressed);
    if (status == NPA_LIMIT)
        return compress_stored(ctx, src, out);
    if (status != NPA_OK)
        return status;
    size_t stored = src.len + 5u * (src.len ? (src.len + 65534u) / 65535u : 1u);
    if ((compressed.len > stored || src.len > ratio_cap(compressed.len)) && stored <= NPA_MAX_BYTES) {
        npa_buf_free(&compressed);
        return compress_stored(ctx, src, out);
    }
    if (src.len > ratio_cap(compressed.len)) {
        npa_buf_free(&compressed);
        return NPA_LIMIT;
    }
    *out = compressed;
    return NPA_OK;
}

npa_status npa2_gzip(nopen_api_ctx_t *ctx, npa_span src, npa_buf *out)
{
    if (!out)
        return NPA_INVALID;
    npa_buf raw = {0};
    npa_status status = npa2_deflate(ctx, src, &raw);
    if (status != NPA_OK)
        return status;
    uint32_t crc;
    status = npa2_crc32(ctx, src, &crc);
    npa_builder b = {0};
    const char header[10] = {0x1f, (char)0x8b, 8, 0, 0, 0, 0, 0, 0, (char)255};
    if (status == NPA_OK)
        status = npa_add(&b, header, sizeof(header), NPA_MAX_BYTES);
    if (status == NPA_OK)
        status = npa2_append(ctx, &b, npa2_span(raw), NPA_MAX_BYTES);
    if (status == NPA_OK) {
        char trailer[8];
        npa2_put_le(trailer, crc, 4);
        npa2_put_le(trailer + 4, src.len, 4);
        status = npa_add(&b, trailer, sizeof(trailer), NPA_MAX_BYTES);
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    npa_buf_free(&raw);
    return status;
}

static npa_status gzip_header(nopen_api_ctx_t *ctx, npa_span src, size_t *offset)
{
    if (src.len < 18 || (unsigned char)src.data[0] != 0x1f ||
        (unsigned char)src.data[1] != 0x8b || src.data[2] != 8)
        return NPA_INVALID;
    unsigned flags = (unsigned char)src.data[3];
    if (flags & 0xe0u)
        return NPA_INVALID;
    size_t at = 10;
    if (flags & 4u) {
        size_t len = npa2_load_le(src.data + at, 2);
        at += 2;
        if (len > src.len - at)
            return NPA_INVALID;
        at += len;
    }
    for (unsigned mask = 8; mask <= 16; mask <<= 1) {
        if (!(flags & mask))
            continue;
        for (;;) {
            if (at >= src.len)
                return NPA_INVALID;
            if (!(at & 4095u) && npa_cancelled(ctx))
                return NPA_CANCELLED;
            if (!src.data[at++])
                break;
        }
    }
    if (flags & 2u) {
        uint32_t crc;
        if (src.len - at < 2)
            return NPA_INVALID;
        npa_status status = npa2_crc32(ctx, (npa_span){src.data, at}, &crc);
        if (status != NPA_OK)
            return status;
        if ((crc & 65535u) != npa2_load_le(src.data + at, 2))
            return NPA_INVALID;
        at += 2;
    }
    if (src.len - at < 8)
        return NPA_INVALID;
    *offset = at;
    return NPA_OK;
}

npa_status npa2_gunzip(nopen_api_ctx_t *ctx, npa_span src, size_t limit, npa_buf *out)
{
    if (!out || !src.len || !npa_span_valid(src) || limit > NPA_MAX_BYTES)
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    size_t cap = ratio_cap(src.len);
    if (cap > limit)
        cap = limit;
    npa_builder b = {0};
    for (size_t at = 0; at < src.len && status == NPA_OK;) {
        size_t header, consumed, origin = b.len;
        status = gzip_header(ctx, (npa_span){src.data + at, src.len - at}, &header);
        if (status != NPA_OK)
            break;
        at += header;
        status = inflate_member(ctx, (npa_span){src.data + at, src.len - at - 8}, &b, cap, &consumed);
        if (status != NPA_OK)
            break;
        at += consumed;
        size_t len = b.len - origin;
        if (len > ratio_cap(consumed)) {
            status = NPA_LIMIT;
            break;
        }
        uint32_t crc;
        status = npa2_crc32(ctx, (npa_span){b.data ? b.data + origin : NULL, len}, &crc);
        if (status == NPA_OK && (crc != npa2_load_le(src.data + at, 4) ||
                                len != npa2_load_le(src.data + at + 4, 4)))
            status = NPA_INVALID;
        at += 8;
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}
