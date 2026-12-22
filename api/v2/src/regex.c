#include "internal2.h"

#define RX_NODES 512
#define RX_STATES 768
#define RX_RANGES 512
#define RX_NEST 48
#define RX_REPEAT 256

typedef enum { EMPTY, CHAR, BOL, EOL, CONCAT, ALT, REPEAT, SPLIT, ACCEPT } opcode;
typedef struct { uint32_t first, last; } range;
typedef struct { unsigned start, count; bool negated; } char_class;
typedef struct { opcode op; int a, b, c; } node;
typedef struct { opcode op; int out, other, cls; } instruction;
typedef struct { int from, next; } reverse_edge;

typedef struct {
    instruction code[RX_STATES];
    int heads[RX_STATES];
    reverse_edge edges[2 * RX_STATES];
    char_class classes[RX_NODES];
    range ranges[RX_RANGES];
    unsigned states, class_count, range_count, edge_count, compile_work;
    int entry;
} regex;

typedef struct {
    regex *out;
    npa_span source;
    size_t at;
    unsigned depth, count;
    node nodes[RX_NODES];
    npa_status status;
} parser;

static uint32_t peek(const parser *p)
{
    size_t at = p->at;
    uint32_t cp;
    return npa_utf8_next(p->source, &at, &cp) ? cp : UINT32_MAX;
}

static uint32_t read_cp(parser *p)
{
    uint32_t cp;
    return npa_utf8_next(p->source, &p->at, &cp) ? cp : UINT32_MAX;
}

static bool accept(parser *p, char c)
{
    if (p->at < p->source.len && p->source.data[p->at] == c) {
        ++p->at;
        return true;
    }
    return false;
}

static int fail(parser *p, npa_status status)
{
    if (p->status == NPA_OK)
        p->status = status;
    return -1;
}

static int add_node(parser *p, opcode op, int a, int b, int c)
{
    if (p->status != NPA_OK)
        return -1;
    if (p->count == RX_NODES)
        return fail(p, NPA_LIMIT);
    p->nodes[p->count] = (node){op, a, b, c};
    return (int)p->count++;
}

static void add_range(parser *p, uint32_t first, uint32_t last)
{
    if (first > last) {
        fail(p, NPA_INVALID);
        return;
    }
    if (p->out->range_count == RX_RANGES) {
        fail(p, NPA_LIMIT);
        return;
    }
    p->out->ranges[p->out->range_count++] = (range){first, last};
}

static bool class_escape(parser *p, uint32_t code)
{
    static const range digit[] = {{'0', '9'}};
    static const range word[] = {{'0','9'}, {'A','Z'}, {'_','_'}, {'a','z'}};
    static const range space[] = {{9,13}, {32,32}};
    const range *items;
    size_t count;
    bool inverse = code >= 'A' && code <= 'Z';
    switch (inverse ? code + ('a' - 'A') : code) {
    case 'd': items = digit; count = sizeof(digit) / sizeof(*digit); break;
    case 'w': items = word; count = sizeof(word) / sizeof(*word); break;
    case 's': items = space; count = sizeof(space) / sizeof(*space); break;
    default: return false;
    }
    uint32_t next = 0;
    for (size_t i = 0; i < count && p->status == NPA_OK; ++i) {
        if (inverse) {
            if (next < items[i].first)
                add_range(p, next, items[i].first - 1u);
            next = items[i].last + 1u;
        } else {
            add_range(p, items[i].first, items[i].last);
        }
    }
    if (inverse && p->status == NPA_OK)
        add_range(p, next, 0x10ffffu);
    return true;
}

static uint32_t class_char(parser *p, uint32_t cp, bool escapes_as_groups, bool *added)
{
    *added = false;
    if (cp != '\\')
        return cp;
    cp = read_cp(p);
    if (cp == UINT32_MAX) {
        fail(p, NPA_INVALID);
        return 0;
    }
    if (escapes_as_groups && class_escape(p, cp)) {
        *added = true;
        return 0;
    }
    if (!escapes_as_groups && (cp == 'd' || cp == 'D' || cp == 's' || cp == 'S' || cp == 'w' || cp == 'W')) {
        fail(p, NPA_INVALID);
        return 0;
    }
    switch (cp) {
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    default: return cp;
    }
}

static int character(parser *p, uint32_t lead)
{
    if (p->out->class_count == RX_NODES)
        return fail(p, NPA_LIMIT);
    unsigned idx = p->out->class_count++;
    char_class *cls = &p->out->classes[idx];
    cls->start = p->out->range_count;
    if (lead == '.') {
        cls->negated = true;
        add_range(p, '\n', '\n');
    } else if (lead == '[') {
        cls->negated = accept(p, '^');
        bool have_item = false;
        while (p->status == NPA_OK && peek(p) != ']' && peek(p) != UINT32_MAX) {
            bool added;
            uint32_t first = class_char(p, read_cp(p), true, &added);
            have_item = true;
            if (added)
                continue;
            uint32_t last = first;
            if (peek(p) == '-' && p->at + 1 < p->source.len && p->source.data[p->at + 1] != ']') {
                ++p->at;
                last = class_char(p, read_cp(p), false, &added);
            }
            if (p->status == NPA_OK)
                add_range(p, first, last);
        }
        if (!have_item || !accept(p, ']'))
            return fail(p, NPA_INVALID);
    } else {
        bool already;
        uint32_t cp = class_char(p, lead, true, &already);
        if (!already && p->status == NPA_OK)
            add_range(p, cp, cp);
    }
    cls->count = p->out->range_count - cls->start;
    return add_node(p, CHAR, (int)idx, 0, 0);
}

static int expression(parser *p);

static int atom(parser *p)
{
    uint32_t cp = read_cp(p);
    if (cp == '(') {
        if (++p->depth > RX_NEST)
            return fail(p, NPA_LIMIT);
        int enclosed = expression(p);
        --p->depth;
        return accept(p, ')') ? enclosed : fail(p, NPA_INVALID);
    }
    if (cp == '^' || cp == '$')
        return add_node(p, cp == '^' ? BOL : EOL, 0, 0, 0);
    if (cp == UINT32_MAX || cp == '*' || cp == '+' || cp == '?' ||
        cp == '{' || cp == '}' || cp == ']' || cp == ')')
        return fail(p, NPA_INVALID);
    return character(p, cp);
}

static int decimal(parser *p)
{
    uint32_t digit = peek(p);
    if (digit < '0' || digit > '9')
        return fail(p, NPA_INVALID);
    int value = 0;
    while (digit >= '0' && digit <= '9') {
        value = value * 10 + (int)(digit - '0');
        if (value > RX_REPEAT)
            return fail(p, NPA_LIMIT);
        ++p->at;
        digit = peek(p);
    }
    return value;
}

static int piece(parser *p)
{
    int a = atom(p), min = 0, max = -1;
    if (a < 0)
        return -1;
    switch (peek(p)) {
    case '+': min = 1; ++p->at; break;
    case '*': ++p->at; break;
    case '?': max = 1; ++p->at; break;
    case '{':
        ++p->at;
        min = decimal(p);
        max = min;
        if (accept(p, ','))
            max = peek(p) == '}' ? -1 : decimal(p);
        if (p->status != NPA_OK || !accept(p, '}') || (max >= 0 && max < min))
            return fail(p, NPA_INVALID);
        break;
    default: return a;
    }
    if (p->nodes[a].op == BOL || p->nodes[a].op == EOL)
        return fail(p, NPA_INVALID);
    return add_node(p, REPEAT, a, min, max);
}

static int sequence(parser *p)
{
    int root = -1;
    for (uint32_t cp = peek(p); cp != UINT32_MAX && cp != '|' && cp != ')' && p->status == NPA_OK; cp = peek(p)) {
        int next = piece(p);
        root = root < 0 ? next : add_node(p, CONCAT, root, next, 0);
    }
    return root < 0 ? add_node(p, EMPTY, 0, 0, 0) : root;
}

static int expression(parser *p)
{
    int root = sequence(p);
    while (p->status == NPA_OK && accept(p, '|')) {
        int rhs = sequence(p);
        root = add_node(p, ALT, root, rhs, 0);
    }
    return root;
}

static int emit(regex *r, opcode op, int first, int second, int cls)
{
    if (r->states == RX_STATES || first < 0 || second < 0)
        return -1;
    r->code[r->states] = (instruction){op, first, second, cls};
    return (int)r->states++;
}

static int compile(regex *r, const node *nodes, int n, int next)
{
    if (next < 0 || ++r->compile_work > 16384u)
        return -1;
    node x = nodes[n];
    switch (x.op) {
    case EMPTY: return next;
    case CHAR: case BOL: case EOL: return emit(r, x.op, next, 0, x.a);
    case CONCAT: {
        int tail = compile(r, nodes, x.b, next);
        return compile(r, nodes, x.a, tail);
    }
    case ALT: {
        int lhs = compile(r, nodes, x.a, next);
        if (lhs < 0)
            return -1;
        int rhs = compile(r, nodes, x.b, next);
        return emit(r, SPLIT, lhs, rhs, 0);
    }
    case REPEAT: {
        int head = next;
        if (x.c < 0) {
            head = emit(r, SPLIT, next, next, 0);
            if (head < 0)
                return -1;
            int body = compile(r, nodes, x.a, head);
            if (body < 0)
                return -1;
            r->code[head].out = body;
        } else {
            for (int i = x.b; i < x.c && head >= 0; ++i) {
                int body = compile(r, nodes, x.a, head);
                head = emit(r, SPLIT, body, next, 0);
            }
        }
        for (int i = 0; i < x.b && head >= 0; ++i)
            head = compile(r, nodes, x.a, head);
        return head;
    }
    default: return -1;
    }
}

static void edge(regex *r, int from, int to)
{
    r->edges[r->edge_count] = (reverse_edge){from, r->heads[to]};
    r->heads[to] = (int)r->edge_count++;
}

static void drop_regex(nopen_api_ctx_t *ctx, void *payload)
{
    (void)ctx;
    free(payload);
}

npa_status npa2_regex_compile(nopen_api_ctx_t *ctx, npa_span src, npa_handle *out)
{
    if (!out || !npa_span_valid(src))
        return NPA_INVALID;
    if (src.len > 4096)
        return NPA_LIMIT;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    size_t chars;
    if (npa_text_length(src, &chars) != NPA_OK)
        return NPA_INVALID;
    regex *r = calloc(1, sizeof(*r));
    if (!r)
        return NPA_NOMEM;
    parser p = {.out = r, .source = src};
    int root = expression(&p);
    status = p.status;
    if (status == NPA_OK && p.at != src.len)
        status = NPA_INVALID;
    if (status == NPA_OK) {
        int end = emit(r, ACCEPT, 0, 0, 0);
        r->entry = compile(r, p.nodes, root, end);
        if (r->entry < 0)
            status = NPA_LIMIT;
    }
    if (status == NPA_OK) {
        for (unsigned i = 0; i < r->states; ++i)
            r->heads[i] = -1;
        for (unsigned i = 0; i < r->states; ++i) {
            instruction *inst = &r->code[i];
            if (inst->op == SPLIT || inst->op == BOL || inst->op == EOL)
                edge(r, (int)i, inst->out);
            if (inst->op == SPLIT)
                edge(r, (int)i, inst->other);
        }
        status = npa_insert_owned(ctx, NPA2_REGEX_SLOT, r, drop_regex, out);
    }
    if (status != NPA_OK)
        free(r);
    return status;
}

static bool matches_class(const regex *r, int index, uint32_t cp)
{
    char_class cls = r->classes[index];
    for (unsigned i = 0; i < cls.count; ++i) {
        range part = r->ranges[cls.start + i];
        if (cp >= part.first && cp <= part.last)
            return !cls.negated;
    }
    return cls.negated;
}

typedef struct { uint32_t end; int state; } seed;

static int longest_first(const void *a, const void *b)
{
    const seed *left = a, *right = b;
    return (right->end > left->end) - (right->end < left->end);
}

/*
 * Compute the longest accepted endpoint at each UTF-8 boundary from right
 * to left. A consuming transition uses the next boundary. Epsilon paths
 * inherit the highest reachable seed. Visiting seeds in decreasing order
 * means each state is reached at most once per boundary, even in cycles.
 */
static npa_status scan(nopen_api_ctx_t *ctx, const regex *r, npa_span text,
                        uint32_t *ends, npa2_match *match, uint32_t *whole)
{
    uint32_t a[RX_STATES] = {0}, b[RX_STATES];
    uint32_t *future = a, *current = b;
    seed seeds[RX_STATES];
    int stack[RX_STATES];
    size_t pos = text.len, count = 0;
    uint32_t cp = UINT32_MAX;
    *match = (npa2_match){SIZE_MAX, 0};
    for (;;) {
        if (!(count++ & 63u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        memset(current, 0, r->states * sizeof(*current));
        size_t size = 0;
        for (unsigned i = 0; i < r->states; ++i) {
            instruction inst = r->code[i];
            uint32_t finish = 0;
            if (inst.op == ACCEPT)
                finish = (uint32_t)pos + 1u;
            else if (inst.op == CHAR && cp != UINT32_MAX && future[inst.out] &&
                     matches_class(r, inst.cls, cp))
                finish = future[inst.out];
            if (finish)
                seeds[size++] = (seed){finish, (int)i};
        }
        if (size > 1)
            qsort(seeds, size, sizeof(*seeds), longest_first);
        for (size_t i = 0; i < size; ++i) {
            seed s = seeds[i];
            if (current[s.state])
                continue;
            size_t top = 0;
            current[s.state] = s.end;
            stack[top++] = s.state;
            while (top) {
                int target = stack[--top];
                for (int e = r->heads[target]; e >= 0; e = r->edges[e].next) {
                    int prev = r->edges[e].from;
                    opcode op = r->code[prev].op;
                    if (current[prev] || (op == BOL && pos != 0) || (op == EOL && pos != text.len))
                        continue;
                    current[prev] = s.end;
                    stack[top++] = prev;
                }
            }
        }
        uint32_t finish = current[r->entry];
        if (finish)
            *match = (npa2_match){pos, finish - 1u - pos};
        if (ends)
            ends[pos] = finish;
        if (!pos) {
            *whole = finish;
            return NPA_OK;
        }
        size_t end = pos--;
        while (pos && ((unsigned char)text.data[pos] & 0xc0u) == 0x80u && end - pos < 4)
            --pos;
        size_t next = pos;
        if (!npa_utf8_next(text, &next, &cp) || next != end)
            return NPA_INVALID;
        uint32_t *swap = future;
        future = current;
        current = swap;
    }
}

static npa_status setup(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, const regex **out)
{
    if (!npa_span_valid(text))
        return NPA_INVALID;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    *out = npa2_payload(ctx, h, NPA2_REGEX_SLOT);
    return *out ? NPA_OK : NPA_DENIED;
}

npa_status npa2_regex_matches(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, bool *out)
{
    if (!out)
        return NPA_INVALID;
    const regex *r;
    npa_status status = setup(ctx, h, text, &r);
    if (status != NPA_OK)
        return status;
    npa2_match match;
    uint32_t whole;
    status = scan(ctx, r, text, NULL, &match, &whole);
    if (status == NPA_OK)
        *out = whole == text.len + 1u;
    return status;
}

npa_status npa2_regex_find(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, npa2_match *out)
{
    if (!out)
        return NPA_INVALID;
    const regex *r;
    npa_status status = setup(ctx, h, text, &r);
    if (status != NPA_OK)
        return status;
    npa2_match match;
    uint32_t whole;
    status = scan(ctx, r, text, NULL, &match, &whole);
    if (status == NPA_OK && match.start == SIZE_MAX)
        return NPA_NOT_FOUND;
    if (status == NPA_OK)
        *out = match;
    return status;
}

typedef struct { npa_value *values; size_t count, capacity; } results;

static npa_status result_take(results *out, npa_value value)
{
    if (out->count == NPA_MAX_ITEMS)
        return NPA_LIMIT;
    if (out->count == out->capacity) {
        size_t cap = out->capacity ? out->capacity * 2u : 16u;
        npa_value *next = realloc(out->values, cap * sizeof(*next));
        if (!next)
            return NPA_NOMEM;
        out->capacity = cap;
        out->values = next;
    }
    out->values[out->count++] = value;
    return NPA_OK;
}

static npa_span slice(npa_span s, size_t start, size_t end)
{
    return (npa_span){s.data ? s.data + start : NULL, end - start};
}

static npa_status add_result(results *out, npa_span input, size_t start, size_t end, bool tuple)
{
    npa_value text;
    npa_status status = npa_string(slice(input, start, end), &text);
    if (status != NPA_OK)
        return status;
    npa_value item = text;
    if (tuple) {
        npa_value parts[] = {npa_int((int64_t)start), npa_int((int64_t)(end - start)), text};
        status = npa_list(parts, 3, &item);
        npa_drop(text);
        if (status != NPA_OK)
            return status;
    }
    status = result_take(out, item);
    if (status != NPA_OK)
        npa_drop(item);
    return status;
}

typedef enum { FIND_ALL, REPLACE, SPLIT_TEXT } action;

static npa_status apply(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, npa_span replacement,
                         action how, npa_value *list, npa_buf *out)
{
    if ((!list && how != REPLACE) || (!out && how == REPLACE))
        return NPA_INVALID;
    const regex *r;
    npa_status status = setup(ctx, h, text, &r);
    if (status != NPA_OK)
        return status;
    if (how == REPLACE) {
        size_t chars;
        if (npa_text_length(replacement, &chars) != NPA_OK)
            return NPA_INVALID;
    }
    uint32_t *ends = malloc((text.len + 1u) * sizeof(*ends));
    if (!ends)
        return NPA_NOMEM;
    npa2_match first;
    uint32_t whole;
    status = scan(ctx, r, text, ends, &first, &whole);
    size_t last = 0, pos = first.start;
    results items = {0};
    npa_builder merged = {0};
    while (status == NPA_OK && pos <= text.len) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        uint32_t found = ends[pos];
        if (found) {
            size_t end = found - 1u;
            if (how == FIND_ALL) {
                status = add_result(&items, text, pos, end, true);
            } else if (how == SPLIT_TEXT) {
                status = add_result(&items, text, last, pos, false);
            } else {
                status = npa2_append(ctx, &merged, slice(text, last, pos), NPA_MAX_BYTES);
                if (status == NPA_OK)
                    status = npa2_append(ctx, &merged, replacement, NPA_MAX_BYTES);
            }
            last = end;
            if (end != pos) {
                pos = end;
                continue;
            }
        }
        if (pos == text.len)
            break;
        uint32_t cp;
        if (!npa_utf8_next(text, &pos, &cp))
            status = NPA_INVALID;
    }
    if (status == NPA_OK && how == SPLIT_TEXT)
        status = add_result(&items, text, last, text.len, false);
    if (status == NPA_OK && how == REPLACE) {
        status = npa2_append(ctx, &merged, slice(text, last, text.len), NPA_MAX_BYTES);
        if (status == NPA_OK)
            status = npa_finish(&merged, out);
    } else if (status == NPA_OK) {
        status = npa_adopt(NPA_LIST, items.values, items.count, how == FIND_ALL ? 2 : 1, list);
        if (status == NPA_OK)
            items = (results){0};
    }
    free(ends);
    free(merged.data);
    for (size_t i = 0; i < items.count; ++i)
        npa_drop(items.values[i]);
    free(items.values);
    return status;
}

npa_status npa2_regex_find_all(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, npa_value *out)
{
    return apply(ctx, h, text, (npa_span){0}, FIND_ALL, out, NULL);
}

npa_status npa2_regex_replace(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, npa_span replacement, npa_buf *out)
{
    return apply(ctx, h, text, replacement, REPLACE, NULL, out);
}

npa_status npa2_regex_split(nopen_api_ctx_t *ctx, npa_handle h, npa_span text, npa_value *out)
{
    return apply(ctx, h, text, (npa_span){0}, SPLIT_TEXT, out, NULL);
}
