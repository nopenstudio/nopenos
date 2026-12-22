#include "internal.h"

typedef struct {
    npa_span text;
    size_t at, nodes;
    npa_json_limits limits;
} parser;

static size_t clamp(size_t given, size_t fallback, size_t max)
{
    return !given ? fallback : given < max ? given : max;
}

static npa_json_limits limits_for(npa_json_limits given)
{
    return (npa_json_limits){
        clamp(given.bytes, 4 * 1024 * 1024, NPA_MAX_BYTES),
        clamp(given.nodes, 100000, NPA_MAX_ITEMS),
        clamp(given.depth, NPA_MAX_DEPTH, NPA_MAX_DEPTH),
    };
}

static char peek(const parser *p) { return p->at < p->text.len ? p->text.data[p->at] : '\0'; }

static bool take(parser *p, char c)
{
    if (p->at >= p->text.len || p->text.data[p->at] != c)
        return false;
    ++p->at;
    return true;
}

static void whitespace(parser *p)
{
    while (p->at < p->text.len && strchr(" \t\r\n", peek(p)) && peek(p))
        ++p->at;
}

static int hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool hex_word(parser *p, uint32_t *value)
{
    if (p->text.len - p->at < 4)
        return false;
    uint32_t cp = 0;
    for (size_t i = 0; i < 4; ++i) {
        int digit = hex_digit((unsigned char)p->text.data[p->at++]);
        if (digit < 0)
            return false;
        cp = cp * 16 + (uint32_t)digit;
    }
    *value = cp;
    return true;
}

static npa_status escape(parser *p, npa_builder *b)
{
    if (p->at == p->text.len)
        return NPA_INVALID;
    char ch = p->text.data[p->at++];
    const char *escaped = "\"\\/bfnrt";
    const char *original = "\"\\/\b\f\n\r\t";
    const char *found = ch ? strchr(escaped, ch) : NULL;
    if (found)
        return npa_add(b, original + (found - escaped), 1, p->limits.bytes);
    uint32_t cp;
    if (ch != 'u' || !hex_word(p, &cp))
        return NPA_INVALID;
    if (cp >= 0xd800 && cp <= 0xdbff) {
        uint32_t low;
        if (!take(p, '\\') || !take(p, 'u') || !hex_word(p, &low) ||
            low < 0xdc00 || low > 0xdfff)
            return NPA_INVALID;
        cp = 0x10000 + ((cp - 0xd800) << 10) + low - 0xdc00;
    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
        return NPA_INVALID;
    }
    char utf8[4];
    size_t len = npa_utf8_put(cp, utf8);
    return npa_add(b, utf8, len, p->limits.bytes);
}

static npa_status parse_string(parser *p, npa_value *out)
{
    if (!take(p, '"'))
        return NPA_INVALID;
    npa_builder b = {0};
    size_t start = p->at;
    npa_status status = NPA_INVALID;
    while (p->at < p->text.len) {
        size_t at = p->at++;
        unsigned char c = (unsigned char)p->text.data[at];
        if (c < 0x20) {
            status = NPA_INVALID;
            break;
        }
        if (c != '\\' && c != '"')
            continue;
        npa_span run = {p->text.data + start, at - start};
        if (c == '"' && !b.data)
            return npa_string(run, out);

        status = npa_add(&b, run.data, run.len, p->limits.bytes);
        if (status != NPA_OK)
            break;
        if (c == '"') {
            status = npa_adopt(NPA_TEXT, b.data, b.len, 0, out);
            if (status == NPA_OK)
                b.data = NULL;
            break;
        }
        status = escape(p, &b);
        if (status != NPA_OK)
            break;
        status = NPA_INVALID;
        start = p->at;
    }
    free(b.data);
    return status;
}

static bool digit(char c) { return c >= '0' && c <= '9'; }

static npa_status parse_number(parser *p, npa_value *out)
{
    size_t start = p->at;
    take(p, '-');
    if (take(p, '0')) {
        if (digit(peek(p)))
            return NPA_INVALID;
    } else {
        if (!digit(peek(p)))
            return NPA_INVALID;
        while (digit(peek(p)))
            ++p->at;
    }
    if (take(p, '.')) {
        if (!digit(peek(p)))
            return NPA_INVALID;
        while (digit(peek(p)))
            ++p->at;
    }
    if (take(p, 'e') || take(p, 'E')) {
        if (!take(p, '+'))
            take(p, '-');
        if (!digit(peek(p)))
            return NPA_INVALID;
        while (digit(peek(p)))
            ++p->at;
    }
    return npa_parse_number((npa_span){p->text.data + start, p->at - start}, out);
}

static npa_status literal(parser *p, npa_span word, npa_value value, npa_value *out)
{
    if (word.len > p->text.len - p->at || memcmp(p->text.data + p->at, word.data, word.len))
        return NPA_INVALID;
    p->at += word.len;
    *out = value;
    return NPA_OK;
}

static int compare_keys(const void *a, const void *b)
{
    const npa_pair *left = a, *right = b;
    return npa_compare(npa_string_view(left->key), npa_string_view(right->key));
}

npa_status npa_object(npa_pair *items, size_t count, npa_value *out)
{
    if (count > 1)
        qsort(items, count, sizeof(*items), compare_keys);
    size_t depth = 1;
    for (size_t i = 0; i < count; ++i) {
        if (i && compare_keys(&items[i - 1], &items[i]) == 0)
            return NPA_INVALID;
        npa_value x = items[i].value;
        if (x.tag >= NPA_LIST && depth <= x.as.node->depth)
            depth = x.as.node->depth + 1;
    }
    if (depth > NPA_MAX_DEPTH)
        return NPA_LIMIT;
    return npa_adopt(NPA_OBJECT, items, count, depth, out);
}

static npa_status parse(parser *p, size_t depth, npa_value *out);

static npa_status parse_compound(parser *p, bool object, size_t depth, npa_value *out)
{
    if (depth >= p->limits.depth)
        return NPA_LIMIT;
    ++p->at;
    char close = object ? '}' : ']';
    size_t count = 0, cap = 0, relative_depth = 1;
    size_t item_size = object ? sizeof(npa_pair) : sizeof(npa_value);
    void *items = NULL;
    npa_status status = NPA_OK;
    whitespace(p);
    if (!take(p, close)) {
        for (;;) {
            whitespace(p);
            if (count == cap) {
                size_t next_cap = cap ? cap * 2 : 8;
                void *next = realloc(items, next_cap * item_size);
                if (!next) {
                    status = NPA_NOMEM;
                    break;
                }
                cap = next_cap;
                items = next;
            }
            npa_value key = {0}, value;
            if (object) {
                status = parse_string(p, &key);
                if (status != NPA_OK)
                    break;
                whitespace(p);
                if (!take(p, ':')) {
                    npa_drop(key);
                    status = NPA_INVALID;
                    break;
                }
            }
            status = parse(p, depth + 1, &value);
            if (status != NPA_OK) {
                npa_drop(key);
                break;
            }
            if (value.tag >= NPA_LIST && relative_depth <= value.as.node->depth)
                relative_depth = value.as.node->depth + 1;
            if (object)
                ((npa_pair *)items)[count++] = (npa_pair){key, value};
            else
                ((npa_value *)items)[count++] = value;
            whitespace(p);
            if (take(p, close))
                break;
            if (!take(p, ',')) {
                status = NPA_INVALID;
                break;
            }
        }
    }
    if (status == NPA_OK)
        status = object ? npa_object(items, count, out) :
                          npa_adopt(NPA_LIST, items, count, relative_depth, out);
    if (status != NPA_OK) {
        for (size_t i = 0; i < count; ++i) {
            if (object) {
                npa_pair entry = ((npa_pair *)items)[i];
                npa_drop(entry.key);
                npa_drop(entry.value);
            } else {
                npa_drop(((npa_value *)items)[i]);
            }
        }
        free(items);
    }
    return status;
}

static npa_status parse(parser *p, size_t depth, npa_value *out)
{
    if (++p->nodes > p->limits.nodes)
        return NPA_LIMIT;
    whitespace(p);
    switch (peek(p)) {
    case '{': return parse_compound(p, true, depth, out);
    case '[': return parse_compound(p, false, depth, out);
    case '"': return parse_string(p, out);
    case 'n': return literal(p, NPA_LITERAL("null"), (npa_value){0}, out);
    case 't': return literal(p, NPA_LITERAL("true"), npa_bool(true), out);
    case 'f': return literal(p, NPA_LITERAL("false"), npa_bool(false), out);
    default: return parse_number(p, out);
    }
}

npa_status npa_json_parse(npa_span input, npa_json_limits limits, npa_value *out)
{
    parser p = {.text = input, .limits = limits_for(limits)};
    if (!out)
        return NPA_INVALID;
    if (input.len > p.limits.bytes)
        return NPA_LIMIT;
    size_t count;
    if (npa_text_length(input, &count) != NPA_OK)
        return NPA_INVALID;
    npa_value value;
    npa_status status = parse(&p, 0, &value);
    if (status != NPA_OK)
        return status;
    whitespace(&p);
    if (p.at != input.len) {
        npa_drop(value);
        return NPA_INVALID;
    }
    *out = value;
    return NPA_OK;
}

typedef struct { npa_builder b; size_t nodes; npa_json_limits limits; } writer;

static npa_status write_span(writer *w, npa_span s)
{
    return npa_add(&w->b, s.data, s.len, w->limits.bytes);
}

static npa_status write_string(writer *w, npa_span s)
{
    static const char hex[] = "0123456789abcdef";
    npa_status status = write_span(w, NPA_LITERAL("\""));
    size_t start = 0;
    for (size_t i = 0; i < s.len && status == NPA_OK; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        if (c >= 0x20 && c != '"' && c != '\\')
            continue;
        status = write_span(w, (npa_span){s.data + start, i - start});
        if (status != NPA_OK)
            break;
        char escaped[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15]};
        size_t len = 6;
        if (c == '"' || c == '\\') {
            escaped[1] = (char)c;
            len = 2;
        }
        status = write_span(w, (npa_span){escaped, len});
        start = i + 1;
    }
    if (status == NPA_OK)
        status = write_span(w, (npa_span){s.data + start, s.len - start});
    return status == NPA_OK ? write_span(w, NPA_LITERAL("\"")) : status;
}

static npa_status write_value(writer *w, npa_value x, size_t depth)
{
    if (++w->nodes > w->limits.nodes)
        return NPA_LIMIT;
    switch (x.tag) {
    case NPA_NULL: return write_span(w, NPA_LITERAL("null"));
    case NPA_BOOL: return write_span(w, x.as.boolean ? NPA_LITERAL("true") : NPA_LITERAL("false"));
    case NPA_INT:
    case NPA_REAL: {
        char number[128];
        size_t len;
        npa_status status = npa_number_chars(x, number, &len);
        if (status == NPA_OK)
            status = write_span(w, (npa_span){number, len});
        return status;
    }
    case NPA_TEXT:
        return write_string(w, npa_string_view(x));
    case NPA_LIST:
    case NPA_OBJECT: {
        if (depth >= w->limits.depth)
            return NPA_LIMIT;
        bool object = x.tag == NPA_OBJECT;
        npa_status status = write_span(w, object ? NPA_LITERAL("{") : NPA_LITERAL("["));
        for (size_t i = 0; i < npa_count(x) && status == NPA_OK; ++i) {
            if (i)
                status = write_span(w, NPA_LITERAL(","));
            npa_value item = {0};
            if (status == NPA_OK && object) {
                npa_span key;
                status = npa_member_at(x, i, &key, &item);
                if (status == NPA_OK)
                    status = write_string(w, key);
                if (status == NPA_OK)
                    status = write_span(w, NPA_LITERAL(":"));
            } else if (status == NPA_OK) {
                status = npa_at(x, i, &item);
            }
            if (status == NPA_OK)
                status = write_value(w, item, depth + 1);
        }
        if (status == NPA_OK)
            status = write_span(w, object ? NPA_LITERAL("}") : NPA_LITERAL("]"));
        return status;
    }
    }
    return NPA_INVALID;
}

npa_status npa_json_write(npa_value x, npa_json_limits limits, npa_buf *out)
{
    if (!out)
        return NPA_INVALID;
    writer w = {.limits = limits_for(limits)};
    npa_status status = write_value(&w, x, 0);
    if (status == NPA_OK)
        status = npa_finish(&w.b, out);
    free(w.b.data);
    return status;
}
