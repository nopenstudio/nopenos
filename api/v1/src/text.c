#include "internal.h"

#include <float.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>

bool npa_utf8_next(npa_span s, size_t *at, uint32_t *code)
{
    if (*at >= s.len)
        return false;
    const unsigned char *bytes = (const unsigned char *)s.data;
    uint32_t ch = bytes[(*at)++];
    if (ch < 0x80) {
        *code = ch;
        return true;
    }
    unsigned more;
    uint32_t min;
    if (ch >= 0xc2 && ch <= 0xdf) {
        more = 1; min = 0x80; ch &= 0x1f;
    } else if (ch >= 0xe0 && ch <= 0xef) {
        more = 2; min = 0x800; ch &= 0x0f;
    } else if (ch >= 0xf0 && ch <= 0xf4) {
        more = 3; min = 0x10000; ch &= 0x07;
    } else {
        return false;
    }
    if (more > s.len - *at)
        return false;
    while (more--) {
        unsigned tail = bytes[(*at)++];
        if ((tail & 0xc0) != 0x80)
            return false;
        ch = (ch << 6) | (tail & 0x3f);
    }
    if (ch < min || ch > 0x10ffff || (ch >= 0xd800 && ch <= 0xdfff))
        return false;
    *code = ch;
    return true;
}

size_t npa_utf8_put(uint32_t cp, char out[4])
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xc0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xe0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    out[0] = (char)(0xf0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
    out[3] = (char)(0x80 | (cp & 0x3f));
    return 4;
}

npa_status npa_text_length(npa_span text, size_t *out)
{
    if (!out || !npa_span_valid(text))
        return NPA_INVALID;
    size_t at = 0, count = 0;
    uint32_t cp;
    while (at < text.len) {
        if (!npa_utf8_next(text, &at, &cp))
            return NPA_INVALID;
        ++count;
    }
    *out = count;
    return NPA_OK;
}

static npa_span slice(npa_span s, size_t start, size_t end)
{
    return (npa_span){s.data ? s.data + start : NULL, end - start};
}

npa_status npa_substring(npa_span text, size_t start, size_t count, npa_span *out)
{
    size_t length;
    if (!out || npa_text_length(text, &length) != NPA_OK)
        return NPA_INVALID;
    if (start > length || count > length - start)
        return NPA_RANGE;
    size_t at = 0;
    uint32_t cp;
    for (size_t i = 0; i < start; ++i)
        npa_utf8_next(text, &at, &cp);
    size_t first = at;
    for (size_t i = 0; i < count; ++i)
        npa_utf8_next(text, &at, &cp);
    *out = slice(text, first, at);
    return NPA_OK;
}

typedef struct { npa_span pattern; uint32_t *prefix; } matcher;

static npa_status prepare(matcher *m, npa_span text, npa_span pattern)
{
    size_t count;
    if (npa_text_length(text, &count) || npa_text_length(pattern, &count))
        return NPA_INVALID;
    *m = (matcher){.pattern = pattern};
    if (pattern.len < 2 || pattern.len > text.len)
        return NPA_OK;
    m->prefix = malloc(pattern.len * sizeof(*m->prefix));
    if (!m->prefix)
        return NPA_NOMEM;
    m->prefix[0] = 0;
    for (size_t i = 1, j = 0; i < pattern.len; ++i) {
        while (j && pattern.data[i] != pattern.data[j])
            j = m->prefix[j - 1];
        if (pattern.data[i] == pattern.data[j])
            ++j;
        m->prefix[i] = (uint32_t)j;
    }
    return NPA_OK;
}

static size_t search(const matcher *m, npa_span text, size_t at)
{
    npa_span p = m->pattern;
    if (!p.len)
        return at;
    if (p.len > text.len - at)
        return text.len;
    if (p.len == 1) {
        const char *found = memchr(text.data + at, p.data[0], text.len - at);
        return found ? (size_t)(found - text.data) : text.len;
    }
    for (size_t j = 0; at < text.len; ++at) {
        while (j && text.data[at] != p.data[j])
            j = m->prefix[j - 1];
        if (text.data[at] == p.data[j] && ++j == p.len)
            return at + 1 - j;
    }
    return text.len;
}

npa_status npa_find(npa_span text, npa_span pattern, size_t *offset, bool *found)
{
    if (!offset || !found)
        return NPA_INVALID;
    matcher m;
    npa_status status = prepare(&m, text, pattern);
    if (status == NPA_OK) {
        *offset = search(&m, text, 0);
        *found = !pattern.len || *offset != text.len;
        free(m.prefix);
    }
    return status;
}

npa_status npa_starts_with(npa_span text, npa_span pattern, bool *out)
{
    size_t count;
    if (!out || npa_text_length(text, &count) || npa_text_length(pattern, &count))
        return NPA_INVALID;
    *out = pattern.len <= text.len && npa_compare(slice(text, 0, pattern.len), pattern) == 0;
    return NPA_OK;
}

npa_status npa_ends_with(npa_span text, npa_span pattern, bool *out)
{
    size_t count;
    if (!out || npa_text_length(text, &count) || npa_text_length(pattern, &count))
        return NPA_INVALID;
    *out = pattern.len <= text.len &&
           npa_compare(slice(text, text.len - pattern.len, text.len), pattern) == 0;
    return NPA_OK;
}

npa_status npa_split(npa_span text, npa_span delimiter, npa_value *out)
{
    if (!out || !delimiter.len)
        return NPA_INVALID;
    matcher m;
    npa_status status = prepare(&m, text, delimiter);
    if (status != NPA_OK)
        return status;

    npa_value *parts = NULL;
    size_t count = 0, cap = 0, start = 0;
    for (;;) {
        size_t end = search(&m, text, start);
        if (count == NPA_MAX_ITEMS) {
            status = NPA_LIMIT;
            break;
        }
        if (count == cap) {
            size_t new_cap = cap ? cap * 2 : 8;
            npa_value *next = realloc(parts, new_cap * sizeof(*parts));
            if (!next) {
                status = NPA_NOMEM;
                break;
            }
            parts = next;
            cap = new_cap;
        }
        status = npa_string(slice(text, start, end), &parts[count]);
        if (status != NPA_OK)
            break;
        ++count;
        if (end == text.len) {
            status = npa_adopt(NPA_LIST, parts, count, 1, out);
            break;
        }
        start = end + delimiter.len;
    }
    if (status != NPA_OK) {
        while (count)
            npa_drop(parts[--count]);
        free(parts);
    }
    free(m.prefix);
    return status;
}

npa_status npa_join(npa_value list, npa_span separator, npa_buf *out)
{
    size_t count;
    if (!out || list.tag != NPA_LIST || npa_text_length(separator, &count))
        return NPA_INVALID;
    npa_builder b = {0};
    npa_status status = NPA_OK;
    for (size_t i = 0; i < npa_count(list) && status == NPA_OK; ++i) {
        npa_value item = list.as.node->as.items[i];
        if (item.tag != NPA_TEXT) {
            status = NPA_INVALID;
            break;
        }
        npa_span text = npa_string_view(item);
        if (i)
            status = npa_add(&b, separator.data, separator.len, NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa_add(&b, text.data, text.len, NPA_MAX_BYTES);
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}

static bool space(uint32_t cp)
{
    return (cp >= 9 && cp <= 13) || cp == 0x20 || cp == 0x85 || cp == 0xa0 ||
           cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) ||
           cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000;
}

npa_status npa_trim(npa_span text, npa_span *out)
{
    if (!out || !npa_span_valid(text))
        return NPA_INVALID;
    size_t first = text.len, last = text.len;
    for (size_t at = 0; at < text.len;) {
        size_t start = at;
        uint32_t cp;
        if (!npa_utf8_next(text, &at, &cp))
            return NPA_INVALID;
        if (!space(cp)) {
            if (first == text.len)
                first = start;
            last = at;
        }
    }
    *out = slice(text, first, last);
    return NPA_OK;
}

npa_status npa_replace(npa_span text, npa_span old, npa_span replacement, npa_buf *out)
{
    size_t count;
    if (!out || !old.len || npa_text_length(replacement, &count))
        return NPA_INVALID;
    matcher m;
    npa_status status = prepare(&m, text, old);
    if (status != NPA_OK)
        return status;

    npa_builder b = {0};
    for (size_t start = 0; status == NPA_OK;) {
        size_t end = search(&m, text, start);
        npa_span part = slice(text, start, end);
        status = npa_add(&b, part.data, part.len, NPA_MAX_BYTES);
        if (status != NPA_OK || end == text.len)
            break;
        status = npa_add(&b, replacement.data, replacement.len, NPA_MAX_BYTES);
        start = end + old.len;
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    free(m.prefix);
    return status;
}

struct case_map { uint32_t from, to[3]; };
struct code_range { uint32_t first, last; };
#include "unicode_case.inc"
#define TABLE_SIZE(t) (sizeof(t) / sizeof((t)[0]))

static bool in_ranges(uint32_t cp, const struct code_range *table, size_t n)
{
    size_t lo = 0;
    while (lo < n) {
        size_t mid = lo + (n - lo) / 2;
        if (cp >= table[mid].first && cp <= table[mid].last)
            return true;
        if (cp < table[mid].first)
            n = mid;
        else
            lo = mid + 1;
    }
    return false;
}

static bool is_cased(uint32_t cp)
{
    return in_ranges(cp, cased_ranges, TABLE_SIZE(cased_ranges));
}

static bool is_ignorable(uint32_t cp)
{
    return in_ranges(cp, case_ignorable_ranges, TABLE_SIZE(case_ignorable_ranges));
}

static bool final_sigma(npa_span text, size_t at)
{
    uint32_t cp;
    while (npa_utf8_next(text, &at, &cp)) {
        if (!is_ignorable(cp))
            return !is_cased(cp);
    }
    return true;
}

static bool before_dot(uint32_t cp)
{
    return in_ranges(cp, before_dot_ranges, TABLE_SIZE(before_dot_ranges));
}

static const uint32_t *case_find(const struct case_map *table, size_t n, uint32_t cp)
{
    size_t lo = 0;
    while (lo < n) {
        size_t mid = lo + (n - lo) / 2;
        if (table[mid].from == cp)
            return table[mid].to;
        if (cp < table[mid].from)
            n = mid;
        else
            lo = mid + 1;
    }
    return NULL;
}

npa_status npa_case(npa_span text, bool upper, npa_buf *out)
{
    if (!out || !npa_span_valid(text))
        return NPA_INVALID;
    const struct case_map *table = upper ? upper_map : lower_map;
    size_t size = upper ? TABLE_SIZE(upper_map) : TABLE_SIZE(lower_map);
    bool after_cased = false, after_i = false;
    npa_builder b = {0};
    npa_status status = NPA_OK;
    for (size_t at = 0; at < text.len && status == NPA_OK;) {
        uint32_t cp;
        if (!npa_utf8_next(text, &at, &cp)) {
            status = NPA_INVALID;
            break;
        }
        uint32_t mapped[3] = {cp, 0, 0};
        if (upper && cp == 'i')
            mapped[0] = 0x130;
        else if (!upper && cp == 0x130)
            mapped[0] = 'i';
        else if (!upper && cp == 'I') {
            uint32_t next;
            size_t scan = at;
            mapped[0] = 0x131;
            while (npa_utf8_next(text, &scan, &next)) {
                if (next == 0x307) {
                    mapped[0] = 'i';
                    break;
                }
                if (!before_dot(next))
                    break;
            }
        } else if (!upper && cp == 0x307 && after_i) {
            after_i = false;
            continue;
        } else if (!upper && cp == 0x3a3 && after_cased && final_sigma(text, at)) {
            mapped[0] = 0x3c2;
        } else {
            const uint32_t *entry = case_find(table, size, cp);
            if (entry)
                memcpy(mapped, entry, sizeof(mapped));
        }
        if (!is_ignorable(cp))
            after_cased = is_cased(cp);
        after_i = cp == 'I' || (after_i && before_dot(cp));
        for (size_t i = 0; i < 3 && (i == 0 || mapped[i]) && status == NPA_OK; ++i) {
            char utf8[4];
            size_t len = npa_utf8_put(mapped[i], utf8);
            status = npa_add(&b, utf8, len, NPA_MAX_BYTES);
        }
    }
    if (status == NPA_OK)
        status = npa_finish(&b, out);
    free(b.data);
    return status;
}

static bool digit(char c) { return c >= '0' && c <= '9'; }

npa_status npa_parse_number(npa_span text, npa_value *out)
{
    if (!out || !npa_span_valid(text) || !text.len)
        return NPA_INVALID;
    if (text.len > 1024)
        return NPA_LIMIT;

    size_t i = text.data[0] == '-' || text.data[0] == '+', first = i;
    uint64_t magnitude = 0;
    uint64_t max = (uint64_t)INT64_MAX + (text.data[0] == '-');
    bool fits = true;
    while (i < text.len && digit(text.data[i])) {
        unsigned n = (unsigned)(text.data[i++] - '0');
        if (magnitude > (max - n) / 10u)
            fits = false;
        if (fits)
            magnitude = magnitude * 10u + n;
    }
    if (i == first)
        return NPA_INVALID;
    if (i == text.len && fits) {
        *out = npa_int(text.data[0] == '-' ?
                      (magnitude == max ? INT64_MIN : -(int64_t)magnitude) : (int64_t)magnitude);
        return NPA_OK;
    }

    size_t dot = i;
    if (i < text.len && text.data[i] == '.') {
        first = ++i;
        while (i < text.len && digit(text.data[i]))
            ++i;
        if (i == first)
            return NPA_INVALID;
    }
    if (i < text.len && (text.data[i] == 'e' || text.data[i] == 'E')) {
        ++i;
        if (i < text.len && (text.data[i] == '-' || text.data[i] == '+'))
            ++i;
        first = i;
        while (i < text.len && digit(text.data[i]))
            ++i;
        if (i == first)
            return NPA_INVALID;
    }
    if (i != text.len)
        return NPA_INVALID;

    char local[1088];
    if (dot < text.len && text.data[dot] == '.') {
        const char *decimal = localeconv()->decimal_point;
        size_t bytes = strlen(decimal);
        if (!bytes || text.len + bytes >= sizeof(local))
            return NPA_LIMIT;
        memcpy(local, text.data, dot);
        memcpy(local + dot, decimal, bytes);
        memcpy(local + dot + bytes, text.data + dot + 1, text.len - dot - 1);
        local[text.len - 1 + bytes] = '\0';
    } else {
        memcpy(local, text.data, text.len);
        local[text.len] = '\0';
    }
    char *end;
    double result = strtod(local, &end);
    if (*end || end == local)
        return NPA_INVALID;
    if (!isfinite(result))
        return NPA_RANGE;
    *out = npa_real(result);
    return NPA_OK;
}

npa_status npa_number_chars(npa_value value, char text[128], size_t *length)
{
    int len;
    if (value.tag == NPA_INT) {
        len = snprintf(text, 128, "%" PRId64, value.as.integer);
    } else if (value.tag == NPA_REAL && isfinite(value.as.real)) {
        len = snprintf(text, 128, "%.*g", DBL_DECIMAL_DIG, value.as.real);
        if (len > 0 && (size_t)len < 128) {
            /* The library emits invariant syntax even with a localized decimal radix. */
            size_t at = strspn(text, "-+0123456789eE");
            if (text[at]) {
                size_t end = at + strcspn(text + at, "-+0123456789eE");
                memmove(text + at + 1, text + end, (size_t)len - end + 1);
                text[at] = '.';
                len -= (int)(end - at - 1);
            }
        }
    } else {
        return NPA_INVALID;
    }
    if (len <= 0 || len >= 128)
        return NPA_RANGE;
    *length = (size_t)len;
    return NPA_OK;
}

npa_status npa_format_number(npa_value value, npa_buf *out)
{
    char text[128];
    size_t len;
    npa_status status = npa_number_chars(value, text, &len);
    if (status == NPA_OK)
        status = npa_alloc_buf(len, out);
    if (status == NPA_OK)
        memcpy(out->data, text, len);
    return status;
}
