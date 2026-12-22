#define _POSIX_C_SOURCE 200809L

#include "nopen_os_api1.h"
#include "nopen_net_api1.h"
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define OK(expr) assert((expr) == NPA_OK)
#define EQ(s, expected) assert((s).len == sizeof(expected) - 1 && !memcmp((s).data, expected, (s).len))

void test_files(void);

typedef struct {
    uint64_t now;
    unsigned auth_count, clears;
    char output[128];
    size_t used;
    atomic_bool entered;
} fake_host;

static npa_status authorize(void *context, npa_service service)
{
    fake_host *host = context;
    ++host->auth_count;
    return service == NPA_CONSOLE ? NPA_OK : NPA_DENIED;
}

static npa_status output(void *context, nopen_api_ctx_t *ctx, npa_span bytes)
{
    (void)ctx;
    fake_host *host = context;
    assert(bytes.len <= sizeof(host->output) - host->used);
    memcpy(host->output + host->used, bytes.data, bytes.len);
    host->used += bytes.len;
    return NPA_OK;
}

static npa_status input(void *context, nopen_api_ctx_t *ctx, size_t limit, npa_buf *out)
{
    (void)context;
    (void)ctx;
    const char input_value[] = "İstanbul";
    assert(limit > sizeof(input_value));
    out->data = strdup(input_value);
    out->len = sizeof(input_value) - 1;
    return out->data ? NPA_OK : NPA_NOMEM;
}

static npa_status clear(void *context, nopen_api_ctx_t *ctx)
{
    (void)ctx;
    ++((fake_host *)context)->clears;
    return NPA_OK;
}

static npa_status monotonic(void *context, uint64_t *out)
{
    *out = ((fake_host *)context)->now;
    return NPA_OK;
}

static npa_status utc(void *context, int64_t *out)
{
    (void)context;
    *out = INT64_C(1700000000123456);
    return NPA_OK;
}

static npa_status wait_fake(void *context, nopen_api_ctx_t *ctx, uint32_t us)
{
    fake_host *host = context;
    host->now += us;
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

static npa_status wait_real(void *context, nopen_api_ctx_t *ctx, uint32_t us)
{
    fake_host *host = context;
    atomic_store_explicit(&host->entered, true, memory_order_release);
    struct timespec interval = {.tv_nsec = (long)us * 1000};
    if (!npa_cancelled(ctx))
        nanosleep(&interval, NULL);
    host->now += us;
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

typedef struct { fake_host *host; nopen_api_ctx_t *ctx; } cancel_job;
static void *cancel_worker(void *user)
{
    cancel_job *job = user;
    struct timespec interval = {.tv_nsec = 1000000};
    while (!atomic_load_explicit(&job->host->entered, memory_order_acquire))
        nanosleep(&interval, NULL);
    npa_cancel(job->ctx);
    return NULL;
}

static void test_system_time(void)
{
    fake_host a = {.now = 1000}, b = {0};
    atomic_init(&a.entered, false);
    atomic_init(&b.entered, false);
    npa_host host = {.user = &a, .platform = "test", .authorize = authorize, .terminal_write = output,
                     .terminal_read = input, .terminal_clear = clear, .monotonic_us = monotonic,
                     .unix_us = utc, .sleep_us = wait_fake};
    const char *const args[] = {"ş", "two"};
    nopen_api_ctx_t *ctx = npa_create(&host, 2, args, 27);
    host.user = &b;
    host.sleep_us = wait_real;
    nopen_api_ctx_t *other = npa_create(&host, 0, NULL, 28);
    assert(ctx && other);
    assert(!strcmp(npa_version(), "NopenOS API 1") && !strcmp(npa_platform(ctx), "test"));
    assert(npa_argc(ctx) == 2 && npa_argc(other) == 0);
    npa_span arg;
    OK(npa_arg(ctx, 0, &arg));
    EQ(arg, "ş");
    assert(npa_arg(ctx, 2, &arg) == NPA_NOT_FOUND);

    npa_handle console;
    OK(npa_open(ctx, NPA_CONSOLE, &console));
    OK(npa_print(ctx, console, NPA_LITERAL("İ")));
    OK(npa_print_number(ctx, console, npa_int(INT64_MIN)));
    npa_buf line = {0};
    OK(npa_read_line(ctx, console, &line));
    EQ(line, "İstanbul");
    npa_buf_free(&line);
    OK(npa_clear(ctx, console));
    EQ(((npa_span){a.output, a.used}), "İ\n-9223372036854775808\n");
    assert(a.auth_count == 1 && a.clears == 1 && b.auth_count == 0 && !b.used);
    assert(npa_open(ctx, NPA_SAVE, &console) == NPA_DENIED);
    OK(npa_close(ctx, console));
    assert(npa_print(ctx, console, NPA_LITERAL("invalid")) == NPA_DENIED);
    assert(npa_print(other, console, NPA_LITERAL("invalid")) == NPA_DENIED);
    puts("Sistem/Konsol PASS (arguments, buffering, policy once, isolated instances)");

    uint64_t elapsed = 0;
    int64_t timestamp;
    OK(npa_wait_ms(ctx, 25));
    OK(npa_elapsed_ms(ctx, &elapsed));
    assert(elapsed == 25);
    OK(npa_elapsed_us(ctx, &elapsed));
    assert(elapsed == 25000);
    OK(npa_utc_us(ctx, &timestamp));
    assert(timestamp == INT64_C(1700000000123456));
    cancel_job job = {&b, other};
    pthread_t thread;
    assert(pthread_create(&thread, NULL, cancel_worker, &job) == 0);
    assert(npa_wait_ms(other, 10000) == NPA_CANCELLED);
    assert(pthread_join(thread, NULL) == 0);
    assert(!npa_cancelled(ctx) && npa_cancelled(other));
    assert(b.now < 100000);
    puts("Zaman PASS (monotonic us/ms, UTC, cross-thread pending wait cancellation)");
    npa_destroy(other);
    npa_destroy(ctx);
}

static void test_text(void)
{
    size_t count, offset;
    bool yes;
    npa_span span;
    npa_buf buf = {0};
    npa_value list;
    OK(npa_text_length(NPA_LITERAL("aİ🌿"), &count));
    assert(count == 3);
    for (size_t i = 0; i < 5; ++i) {
        const npa_span invalid[] = {NPA_LITERAL("\xc0\x80"), NPA_LITERAL("\xed\xa0\x80"),
            NPA_LITERAL("\xf4\x90\x80\x80"), NPA_LITERAL("\xf0\x9f"), NPA_LITERAL("\x80")};
        assert(npa_text_length(invalid[i], &count) == NPA_INVALID);
    }
    OK(npa_substring(NPA_LITERAL("aİ🌿b"), 1, 2, &span));
    EQ(span, "İ🌿");
    assert(npa_substring(NPA_LITERAL("é"), 2, 0, &span) == NPA_RANGE);
    OK(npa_split(NPA_LITERAL("a🌿bc🌿"), NPA_LITERAL("🌿"), &list));
    assert(npa_count(list) == 3);
    OK(npa_join(list, NPA_LITERAL(":"), &buf));
    EQ(buf, "a:bc:");
    npa_buf_free(&buf);
    npa_drop(list);

    OK(npa_trim(NPA_LITERAL(" \t\xc2\xa0İzmir\xe3\x80\x80"), &span));
    EQ(span, "İzmir");
    OK(npa_replace(NPA_LITERAL("aaaaaaab--aaaaaaab"), NPA_LITERAL("aaaab"), NPA_LITERAL("🌿"), &buf));
    EQ(buf, "aaa🌿--aaa🌿");
    npa_buf_free(&buf);
    OK(npa_find(NPA_LITERAL("a🌿b"), NPA_LITERAL("🌿"), &offset, &yes));
    assert(yes && offset == 1);
    OK(npa_find((npa_span){0}, (npa_span){0}, &offset, &yes));
    assert(yes && offset == 0);
    OK(npa_starts_with(NPA_LITERAL("İzmir"), NPA_LITERAL("İz"), &yes)); assert(yes);
    OK(npa_ends_with(NPA_LITERAL("İzmir"), NPA_LITERAL("mir"), &yes)); assert(yes);
    OK(npa_case(NPA_LITERAL("iı İstanbul Straße"), true, &buf));
    EQ(buf, "İI İSTANBUL STRASSE");
    npa_buf_free(&buf);
    OK(npa_case(NPA_LITERAL("İI I\xcc\x87 ΟΣ СТ"), false, &buf));
    EQ(buf, "iı i ος ст");
    npa_buf_free(&buf);
    OK(npa_case(NPA_LITERAL("I\xcc\xa3\xcc\x87"), false, &buf));
    EQ(buf, "i\xcc\xa3");
    npa_buf_free(&buf);
    npa_value number;
    OK(npa_parse_number(NPA_LITERAL("-9223372036854775808"), &number));
    assert(number.tag == NPA_INT && number.as.integer == INT64_MIN);
    OK(npa_parse_number(NPA_LITERAL("1.25e+2"), &number));
    assert(number.tag == NPA_REAL && number.as.real == 125.0);
    assert(npa_parse_number(NPA_LITERAL("1e+"), &number) == NPA_INVALID);
    assert(npa_parse_number(NPA_LITERAL("1e500"), &number) == NPA_RANGE);
    OK(npa_format_number(npa_real(0.125), &buf));
    EQ(buf, "0.125");
    npa_buf_free(&buf);
    puts("Metin PASS (UTF-8 scalars, Turkish/Unicode casing, malformed input, conversions)");
}

static npa_span make_key(char buf[32], int index)
{
    return (npa_span){buf, (size_t)snprintf(buf, 32, "key%d", index)};
}

static void test_collections(void)
{
    nopen_api_ctx_t *ctx = npa_create(NULL, 0, NULL, 42);
    assert(ctx);
    npa_handle map, set, queue, stack;
    OK(npa_collection(ctx, NPA_MAP, &map));
    OK(npa_collection(ctx, NPA_SET, &set));
    OK(npa_collection(ctx, NPA_QUEUE, &queue));
    OK(npa_collection(ctx, NPA_STACK, &stack));
    char buf[32];
    bool yes;
    npa_value value;
    for (int i = 0; i < 50000; ++i)
        OK(npa_put(ctx, map, make_key(buf, i), npa_int(i)));
    for (int i = 0; i < 50000; i += 2) {
        OK(npa_remove(ctx, map, make_key(buf, i), &yes));
        assert(yes);
    }
    for (int i = 0; i < 50000; ++i) {
        OK(npa_has(ctx, map, make_key(buf, i), &yes));
        assert(yes == (i % 2 != 0));
        if (yes) {
            OK(npa_get(ctx, map, make_key(buf, i), &value));
            assert(value.as.integer == i);
            npa_drop(value);
        }
        OK(npa_put(ctx, set, make_key(buf, i % 1000), npa_int(i)));
    }
    for (int i = 50000; i < 75000; ++i)
        OK(npa_put(ctx, map, make_key(buf, i), npa_int(i)));
    OK(npa_keys(ctx, map, &value));
    assert(npa_count(value) == 50000);
    npa_drop(value);
    npa_value snapshot, member;
    OK(npa_snapshot(ctx, map, &snapshot));
    assert(npa_count(snapshot) == 50000);
    OK(npa_member(snapshot, NPA_LITERAL("key1"), &member));
    assert(member.as.integer == 1);
    npa_drop(snapshot);
    size_t size;
    OK(npa_size(ctx, set, &size));
    assert(size == 1000);
    OK(npa_get(ctx, set, NPA_LITERAL("key1"), &value));
    assert(value.tag == NPA_BOOL && value.as.boolean);

    for (int i = 0; i < 4096; ++i) {
        OK(npa_push(ctx, queue, npa_int(i)));
        OK(npa_push(ctx, stack, npa_int(i)));
    }
    for (int i = 0; i < 4096; ++i) {
        OK(npa_peek(ctx, queue, &value));
        assert(value.as.integer == i);
        OK(npa_pop(ctx, queue, &value));
        assert(value.as.integer == i);
        OK(npa_pop(ctx, stack, &value));
        assert(value.as.integer == 4095 - i);
        OK(npa_push(ctx, queue, npa_int(i + 4096)));
    }
    for (int i = 4096; i < 8192; ++i) {
        OK(npa_pop(ctx, queue, &value));
        assert(value.as.integer == i);
    }
    assert(npa_pop(ctx, stack, &value) == NPA_EMPTY);
    assert(npa_push(ctx, map, npa_int(0)) == NPA_DENIED);
    OK(npa_close(ctx, queue));
    assert(npa_size(ctx, queue, &size) == NPA_DENIED);
    npa_handle new_queue;
    OK(npa_collection(ctx, NPA_QUEUE, &new_queue));
    assert(queue != new_queue);

    npa_value list, sorted, reversed;
    npa_value mixed[] = {npa_int(7), npa_real(2.5), npa_int(-1)};
    OK(npa_list(mixed, 3, &list));
    OK(npa_sort(list, &sorted));
    OK(npa_reverse(sorted, &reversed));
    OK(npa_at(sorted, 1, &value));
    assert(value.tag == NPA_REAL && value.as.real == 2.5);
    OK(npa_at(reversed, 0, &value));
    assert(value.as.integer == 7);
    npa_drop(list);
    npa_drop(sorted);
    npa_drop(reversed);
    npa_destroy(ctx);
    puts("Koleksiyon PASS (75,000 map puts, 25,000 deletes, wrapped FIFO/LIFO, stale handles)");
}

static void test_math(void)
{
    const double expected[] = {2, 3, 8, 3, 2, 3, 2, 3, 3, 0, 1};
    const double values[] = {-2, 9, 2, 2.5, 2.9, 2.1, 2, 2, 10, 0, 0};
    for (int op = NPA_ABS; op <= NPA_COS; ++op) {
        double x;
        OK(npa_math((npa_math_op)op, values[op], op == NPA_CLAMP ? 0 : 3, 3, &x));
        assert(x == expected[op]);
    }
    double x;
    assert(npa_math(NPA_SQRT, -1, 0, 0, &x) == NPA_RANGE);
    assert(npa_math(NPA_CLAMP, 0, 2, 1, &x) == NPA_INVALID);
    assert(fabs(npa_pi() - 3.141592653589793) < 1e-15);
    nopen_api_ctx_t *a = npa_create(NULL, 0, NULL, 123), *b = npa_create(NULL, 0, NULL, 123);
    assert(a && b);
    for (int i = 0; i < 10000; ++i) {
        int64_t r1, r2;
        OK(npa_random_int(a, INT64_MIN, INT64_MAX, &r1));
        OK(npa_random_int(b, INT64_MIN, INT64_MAX, &r2));
        assert(r1 == r2);
        OK(npa_random_int(a, -5, 7, &r1));
        OK(npa_random_int(b, -5, 7, &r2));
        assert(r1 == r2 && r1 >= -5 && r1 <= 7);
        double d1 = npa_random_real(a);
        double d2 = npa_random_real(b);
        assert(d1 == d2 && d1 >= 0 && d1 < 1);
    }
    assert(npa_random_int(a, 2, 1, &(int64_t){0}) == NPA_INVALID);
    npa_destroy(a);
    npa_destroy(b);
    puts("Matematik PASS (all scalar ops, domain errors, deterministic bounded xoshiro256**)");
}

static void test_json(void)
{
    npa_json_limits defaults = {0};
    npa_value root, value, item;
    npa_buf serialized = {0};
    OK(npa_json_parse(NPA_LITERAL("{\"z\":[null,true,2.5],\"ad\":\"\xc4\xb0\\uD83C\\uDF3F\\u0000\"}"),
                      defaults, &root));
    OK(npa_member(root, NPA_LITERAL("ad"), &value));
    EQ(npa_string_view(value), "İ🌿\0");
    OK(npa_member(root, NPA_LITERAL("z"), &value));
    OK(npa_at(value, 0, &item)); assert(item.tag == NPA_NULL);
    OK(npa_at(value, 1, &item)); assert(item.tag == NPA_BOOL && item.as.boolean);
    OK(npa_at(value, 2, &item)); assert(item.tag == NPA_REAL && item.as.real == 2.5);
    OK(npa_json_write(root, defaults, &serialized));
    EQ(serialized, "{\"ad\":\"İ🌿\\u0000\",\"z\":[null,true,2.5]}");
    assert(npa_json_write(root, (npa_json_limits){.bytes = 10}, &serialized) == NPA_LIMIT);
    npa_buf_free(&serialized);
    npa_drop(root);
    const npa_span invalid[] = {NPA_LITERAL("[1,]"), NPA_LITERAL("{\"a\":1,\"\\u0061\":2}"),
        NPA_LITERAL("012"), NPA_LITERAL("true false"), NPA_LITERAL("\"\\ud800\""),
        NPA_LITERAL("\"\\udc00\""), NPA_LITERAL("\"\xf4\x90\x80\x80\""),
        NPA_LITERAL("1."), NPA_LITERAL("-"), NPA_LITERAL("1e+"), NPA_LITERAL("\"\n\"")};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        assert(npa_json_parse(invalid[i], defaults, &root) == NPA_INVALID);
    assert(npa_json_parse(NPA_LITERAL("[[[]]]"), (npa_json_limits){.depth = 2}, &root) == NPA_LIMIT);
    assert(npa_json_parse(NPA_LITERAL("[1,2,3]"), (npa_json_limits){.nodes = 3}, &root) == NPA_LIMIT);
    assert(npa_json_parse(NPA_LITERAL("null"), (npa_json_limits){.bytes = 3}, &root) == NPA_LIMIT);
    char deep[200];
    memset(deep, '[', 100);
    memset(deep + 100, ']', 100);
    assert(npa_json_parse((npa_span){deep, sizeof(deep)}, defaults, &root) == NPA_LIMIT);
    puts("JSON PASS (roundtrip, Unicode/surrogates, 11 malformed cases, depth/node/byte limits)");
}

static void test_encoding(void)
{
    uint8_t digest[32];
    npa_buf encoded = {0}, decoded = {0};
    npa_sha256(NPA_LITERAL("abc"), digest);
    OK(npa_hex_encode((npa_span){(const char *)digest, sizeof(digest)}, &encoded));
    EQ(encoded, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    OK(npa_hex_decode((npa_span){encoded.data, encoded.len}, &decoded));
    assert(decoded.len == 32 && !memcmp(decoded.data, digest, 32));
    npa_buf_free(&encoded);
    npa_buf_free(&decoded);
    npa_sha256((npa_span){0}, digest);
    OK(npa_hex_encode((npa_span){(const char *)digest, sizeof(digest)}, &encoded));
    EQ(encoded, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    npa_buf_free(&encoded);

    const npa_span bytes = NPA_LITERAL("\0\xff\x7f\x19\x10");
    OK(npa_base64_encode(bytes, &encoded));
    EQ(encoded, "AP9/GRA=");
    OK(npa_base64_decode((npa_span){encoded.data, encoded.len}, &decoded));
    assert(bytes.len == decoded.len && !memcmp(bytes.data, decoded.data, bytes.len));
    npa_buf_free(&encoded);
    npa_buf_free(&decoded);
    assert(npa_base64_decode(NPA_LITERAL("a==="), &decoded) == NPA_INVALID);
    assert(npa_base64_decode(NPA_LITERAL("AR=="), &decoded) == NPA_INVALID);
    assert(npa_base64_decode(NPA_LITERAL("AAD="), &decoded) == NPA_INVALID);
    assert(npa_base64_decode(NPA_LITERAL("AA=A"), &decoded) == NPA_INVALID);
    assert(npa_hex_decode(NPA_LITERAL("gg"), &decoded) == NPA_INVALID);
    puts("Kodlama PASS (two SHA-256 known answers, binary Base64/Hex, canonical padding)");
}

int main(void)
{
    test_system_time();
    test_text();
    test_collections();
    test_math();
    test_files();
    test_json();
    test_encoding();
    puts("API1_C11_SUMMARY modules=8 failed=0");
    return 0;
}
