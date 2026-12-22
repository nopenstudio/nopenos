#define _POSIX_C_SOURCE 200809L
#include "nopen_os_api2.h"
#include "nopen_host_api2.h"
#include "nopen_host_api1.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define OK(expr) assert((expr) == NPA_OK)

static npa_span span(npa_buf b) { return (npa_span){b.data, b.len}; }

static void equals(npa_span a, npa_span b)
{
    assert(a.len == b.len);
    assert(!a.len || !memcmp(a.data, b.data, a.len));
}

static npa_buf unhex(const char *hex)
{
    npa_buf bytes;
    OK(npa_hex_decode((npa_span){hex, strlen(hex)}, &bytes));
    return bytes;
}

static void bytes(nopen_api_ctx_t *ctx)
{
    npa_handle base, sub, copy, joined;
    OK(npa2_bytes_new(ctx, 16, &base));
    OK(npa2_bytes_slice(ctx, base, 4, 8, &sub));
    OK(npa2_bytes_write(ctx, sub, 0, NPA2_U64, NPA2_BE, UINT64_C(0x80fe0123456789ab)));
    uint64_t word;
    OK(npa2_bytes_read(ctx, base, 4, NPA2_U64, NPA2_LE, &word));
    assert(word == UINT64_C(0xab8967452301fe80));
    npa_span all, sliced;
    OK(npa2_bytes_view(ctx, base, &all));
    OK(npa2_bytes_view(ctx, sub, &sliced));
    assert(all.data + 4 == sliced.data);
    OK(npa2_bytes_copy(ctx, sub, &copy));
    OK(npa2_bytes_write(ctx, sub, 0, NPA2_U16, NPA2_LE, 0x1234));
    OK(npa2_bytes_read(ctx, copy, 0, NPA2_U16, NPA2_BE, &word));
    assert(word == 0x80fe);
    OK(npa2_bytes_concat(ctx, copy, sub, &joined));
    OK(npa2_bytes_view(ctx, joined, &all));
    assert(all.len == 16);
    OK(npa_close(ctx, base));
    OK(npa2_bytes_read(ctx, sub, 0, NPA2_U16, NPA2_LE, &word));
    assert(word == 0x1234);
    OK(npa2_bytes_write(ctx, sub, 4, NPA2_I32, NPA2_LE, (uint64_t)(int64_t)INT32_MIN));
    OK(npa2_bytes_read(ctx, sub, 4, NPA2_I32, NPA2_LE, &word));
    assert(word == (uint64_t)(int64_t)INT32_MIN);
    double number = 1.25;
    memcpy(&word, &number, sizeof(number));
    OK(npa2_bytes_write(ctx, sub, 0, NPA2_F32, NPA2_BE, word));
    OK(npa2_bytes_read(ctx, sub, 0, NPA2_F32, NPA2_BE, &word));
    memcpy(&number, &word, sizeof(number));
    assert(number == 1.25);
    assert(npa2_bytes_read(ctx, sub, SIZE_MAX, NPA2_U64, NPA2_BE, &word) == NPA_RANGE);
    assert(npa2_bytes_write(ctx, sub, 0, NPA2_U8, NPA2_BE, UINT64_MAX) == NPA_RANGE);
    assert(npa2_bytes_write(ctx, sub, 0, NPA2_I32, NPA2_LE, INT64_MAX) == NPA_RANGE);
    assert(npa2_bytes_slice(ctx, sub, 1, SIZE_MAX, &copy) == NPA_RANGE);
    assert(npa2_bytes_new(ctx, SIZE_MAX, &copy) == NPA_LIMIT);
    assert(npa2_bytes_read(ctx, base, 0, NPA2_U8, NPA2_LE, &word) == NPA_DENIED);
    npa_handle big[3];
    for (size_t i = 0; i < 3; ++i)
        OK(npa2_bytes_new(ctx, NPA_MAX_BYTES, &big[i]));
    assert(npa2_bytes_new(ctx, NPA_MAX_BYTES, &copy) == NPA_LIMIT);
    for (size_t i = 0; i < 3; ++i)
        OK(npa_close(ctx, big[i]));
    npa_handle encoded, decoded;
    OK(npa2_bytes_decode(ctx, NPA_LITERAL("İzmir🌊"), NPA2_UTF8, &encoded));
    for (npa2_encoding format = NPA2_UTF8; format <= NPA2_BASE64; ++format) {
        npa_buf text;
        OK(npa2_bytes_encode(ctx, encoded, format, &text));
        OK(npa2_bytes_decode(ctx, span(text), format, &decoded));
        OK(npa2_bytes_view(ctx, decoded, &sliced));
        equals(sliced, NPA_LITERAL("İzmir🌊"));
        OK(npa_close(ctx, decoded));
        npa_buf_free(&text);
    }
    assert(npa2_bytes_decode(ctx, NPA_LITERAL("\xc0\x80"), NPA2_UTF8, &decoded) == NPA_INVALID);
    puts("BYTES PASS zero-copy, endian, bounds, overflow, quota, UTF-8/Hex/Base64");
}

static void crypto(nopen_api_ctx_t *ctx)
{
    unsigned char mac[32], key_bytes[20];
    memset(key_bytes, 0x0b, sizeof(key_bytes));
    OK(npa2_hmac(ctx, (npa_span){(const char *)key_bytes, sizeof(key_bytes)}, NPA_LITERAL("Hi There"), mac));
    npa_buf expected = unhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    equals((npa_span){(const char *)mac, 32}, span(expected));
    npa_buf_free(&expected);

    unsigned char long_key[131];
    memset(long_key, 0xaa, sizeof(long_key));
    OK(npa2_hmac(ctx, (npa_span){(const char *)long_key, sizeof(long_key)},
                 NPA_LITERAL("Test Using Larger Than Block-Size Key - Hash Key First"), mac));
    expected = unhex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    equals((npa_span){(const char *)mac, 32}, span(expected));
    npa_buf_free(&expected);

    npa_buf derived;
    OK(npa2_pbkdf2(ctx, NPA_LITERAL("password"), NPA_LITERAL("salt"), 2, 32, &derived));
    expected = unhex("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    equals(span(derived), span(expected));
    npa_buf_free(&expected);
    npa_buf_free(&derived);

    npa_buf key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    npa_buf nonce = unhex("070000004041424344454647");
    npa_buf aad = unhex("50515253c0c1c2c3c4c5c6c7");
    npa_span plaintext = NPA_LITERAL("Ladies and Gentlemen of the class of '99: If I could offer you only "
                                    "one tip for the future, sunscreen would be it.");
    expected = unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                     "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                     "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                     "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691");
    npa_buf sealed, opened;
    OK(npa2_seal(ctx, span(key), span(nonce), span(aad), plaintext, &sealed));
    equals(span(sealed), span(expected));
    OK(npa2_unseal(ctx, span(key), span(nonce), span(aad), span(sealed), &opened));
    equals(span(opened), plaintext);
    npa_buf_free(&opened);
    const size_t changed[] = {0, sealed.len - 1};
    for (size_t i = 0; i < sizeof(changed) / sizeof(*changed); ++i) {
        sealed.data[changed[i]] ^= 1;
        assert(npa2_unseal(ctx, span(key), span(nonce), span(aad), span(sealed), &opened) == NPA_DENIED);
        assert(opened.data == NULL && opened.len == 0);
        sealed.data[changed[i]] ^= 1;
    }
    aad.data[0] ^= 1;
    assert(npa2_unseal(ctx, span(key), span(nonce), span(aad), span(sealed), &opened) == NPA_DENIED);
    npa_buf_free(&opened);
    npa_buf_free(&sealed);
    npa_buf_free(&expected);
    npa_buf_free(&aad);
    npa_buf_free(&nonce);
    npa_buf_free(&key);

    nopen_api_ctx_t *denied = npa_create(NULL, 0, NULL, 0);
    assert(denied);
    OK(npa2_configure_system(denied, false));
    npa_handle random, one, two;
    assert(npa2_random_open(denied, &random) == NPA_DENIED);
    npa_destroy(denied);
    OK(npa2_random_open(ctx, &random));
    OK(npa2_random_bytes(ctx, random, 32, &one));
    OK(npa2_random_bytes(ctx, random, 32, &two));
    npa_span a, b;
    OK(npa2_bytes_view(ctx, one, &a));
    OK(npa2_bytes_view(ctx, two, &b));
    assert(npa2_constant_equal(a, a) && !npa2_constant_equal(a, b));
    OK(npa_close(ctx, random));
    assert(npa2_random_bytes(ctx, random, 32, &one) == NPA_DENIED);
    puts("CRYPTO PASS RFC8439, RFC4231 (2 cases), PBKDF2, tag/ciphertext/AAD rejection, OS RNG");
}

static void patterns(nopen_api_ctx_t *ctx)
{
    npa_handle re, sw;
    npa2_match found;
    bool yes;
    OK(npa2_regex_compile(ctx, NPA_LITERAL("^([a-z]{2,4}|İ\\d+)$"), &re));
    OK(npa2_regex_matches(ctx, re, NPA_LITERAL("abcd"), &yes)); assert(yes);
    OK(npa2_regex_matches(ctx, re, NPA_LITERAL("İ999"), &yes)); assert(yes);
    OK(npa2_regex_matches(ctx, re, NPA_LITERAL("abcde"), &yes)); assert(!yes);
    OK(npa2_regex_compile(ctx, NPA_LITERAL("[^b]*a+"), &re));
    OK(npa2_regex_find(ctx, re, NPA_LITERAL("bbb aaa"), &found));
    assert(found.start == 3 && found.length == 4);
    OK(npa2_regex_compile(ctx, NPA_LITERAL("\\d{2,3}"), &re));
    npa_value list;
    OK(npa2_regex_find_all(ctx, re, NPA_LITERAL("x12 y345 z6"), &list));
    assert(npa_count(list) == 2);
    npa_drop(list);
    OK(npa2_regex_split(ctx, re, NPA_LITERAL("x12y345z"), &list));
    assert(npa_count(list) == 3);
    npa_drop(list);
    npa_buf output;
    OK(npa2_regex_replace(ctx, re, NPA_LITERAL("x12y345z"), NPA_LITERAL("_"), &output));
    equals(span(output), NPA_LITERAL("x_y_z"));
    npa_buf_free(&output);
    OK(npa2_regex_compile(ctx, NPA_LITERAL("a*"), &re));
    OK(npa2_regex_replace(ctx, re, NPA_LITERAL("İb"), NPA_LITERAL("_"), &output));
    equals(span(output), NPA_LITERAL("_İ_b_"));
    npa_buf_free(&output);
    assert(npa2_regex_compile(ctx, NPA_LITERAL("[z-a]"), &re) == NPA_INVALID);
    assert(npa2_regex_compile(ctx, NPA_LITERAL("a{2,1}"), &re) == NPA_INVALID);
    assert(npa2_regex_compile(ctx, NPA_LITERAL("(a*){256}{256}"), &re) == NPA_INVALID);
    assert(npa2_regex_compile(ctx, NPA_LITERAL("(((a{0}){256}){256}){256}"), &re) == NPA_LIMIT);
    OK(npa2_regex_compile(ctx, NPA_LITERAL("(a+)+b"), &re));
    const size_t length = 256 * 1024;
    char *input = malloc(length);
    assert(input);
    memset(input, 'a', length);
    input[length - 1] = 'c';
    OK(npa2_stopwatch(ctx, &sw));
    OK(npa2_regex_matches(ctx, re, (npa_span){input, length}, &yes));
    uint64_t us;
    OK(npa2_stopwatch_us(ctx, sw, &us));
    assert(!yes && us < 1500000);
    printf("REGEX PASS UTF-8, classes/quantifiers, replacement/split, ReDoS length=%zu elapsed_us=%llu\n",
           length, (unsigned long long)us);
    free(input);
}

static void logs(nopen_api_ctx_t *ctx)
{
    npa_handle log, watch;
    OK(npa2_log_open(ctx, 2, &log));
    OK(npa2_log_write(ctx, log, NPA2_DEBUG, NPA_LITERAL("Debug"), NPA_LITERAL("filtered")));
    OK(npa2_log_write(ctx, log, NPA2_WARN, NPA_LITERAL("Build"), NPA_LITERAL("1")));
    OK(npa2_log_level(ctx, log, NPA2_DEBUG));
    OK(npa2_log_write(ctx, log, NPA2_DEBUG, NPA_LITERAL("Build"), NPA_LITERAL("2")));
    OK(npa2_log_write(ctx, log, NPA2_ERROR, NPA_LITERAL("Build"), NPA_LITERAL("3")));
    npa_value records, line, text;
    OK(npa2_log_read(ctx, log, &records));
    assert(npa_count(records) == 2);
    OK(npa_at(records, 0, &line));
    OK(npa_at(line, 3, &text));
    equals(npa_string_view(text), NPA_LITERAL("2"));
    npa_drop(records);
    OK(npa2_stopwatch(ctx, &watch));
    uint64_t a, b;
    OK(npa2_stopwatch_ns(ctx, watch, &a));
    OK(npa2_stopwatch_ns(ctx, watch, &b));
    assert(b >= a);
    OK(npa2_stopwatch_reset(ctx, watch));
    OK(npa2_stopwatch_us(ctx, watch, &a));
    puts("LOG/METRIC PASS threshold, ring order, structured rows, ns/us, reset");
}

static void archives(nopen_api_ctx_t *ctx, npa_handle save)
{
    char data[12000];
    for (size_t i = 0; i < sizeof(data); ++i)
        data[i] = "nopen/test/"[i % 11];
    npa_span src = {data, sizeof(data)};
    npa_buf compressed, restored;
    OK(npa2_deflate(ctx, src, &compressed));
    assert(compressed.len < src.len);
    OK(npa2_inflate(ctx, span(compressed), sizeof(data), &restored));
    equals(span(restored), src);
    npa_buf_free(&restored);
    OK(npa_file_write(ctx, save, NPA_LITERAL("ours.deflate"), span(compressed)));
    npa_buf_free(&compressed);
    OK(npa2_gzip(ctx, src, &compressed));
    assert(npa2_gunzip(ctx, span(compressed), 100, &restored) == NPA_LIMIT);
    OK(npa2_gunzip(ctx, span(compressed), sizeof(data), &restored));
    equals(span(restored), src);
    npa_buf_free(&restored);
    OK(npa_file_write(ctx, save, NPA_LITERAL("ours.gz"), span(compressed)));
    compressed.data[compressed.len - 8] ^= 1;
    assert(npa2_gunzip(ctx, span(compressed), sizeof(data), &restored) == NPA_INVALID);
    npa_buf_free(&compressed);

    npa_handle zip, parsed;
    OK(npa2_zip_new(ctx, &zip));
    OK(npa2_zip_add(ctx, zip, NPA_LITERAL("veri/"), (npa_span){0}));
    OK(npa2_zip_add(ctx, zip, NPA_LITERAL("veri/İçerik.txt"), src));
    assert(npa2_zip_add(ctx, zip, NPA_LITERAL("../unsafe"), src) == NPA_DENIED);
    OK(npa2_zip_write(ctx, zip, &compressed));
    OK(npa2_zip_open(ctx, span(compressed), &parsed));
    npa_value names;
    OK(npa2_zip_list(ctx, parsed, &names));
    assert(npa_count(names) == 2);
    npa_drop(names);
    OK(npa2_zip_read(ctx, parsed, NPA_LITERAL("veri/İçerik.txt"), sizeof(data), &restored));
    equals(span(restored), src);
    npa_buf_free(&restored);
    OK(npa_file_write(ctx, save, NPA_LITERAL("ours.zip"), span(compressed)));
    npa_buf_free(&compressed);

    OK(npa_file_read(ctx, save, NPA_LITERAL("external.deflate"), &compressed));
    OK(npa2_inflate(ctx, span(compressed), NPA_MAX_BYTES, &restored));
    assert(restored.len == 12000);
    equals(span(restored), src);
    npa_buf_free(&restored);
    assert(npa2_inflate(ctx, (npa_span){compressed.data, compressed.len - 1}, NPA_MAX_BYTES, &restored) == NPA_INVALID);
    npa_buf_free(&compressed);
    OK(npa_file_read(ctx, save, NPA_LITERAL("external.gz"), &compressed));
    OK(npa2_gunzip(ctx, span(compressed), NPA_MAX_BYTES, &restored));
    assert(restored.len == 24000 && !memcmp(restored.data, data, sizeof(data)) &&
           !memcmp(restored.data + sizeof(data), data, sizeof(data)));
    npa_buf_free(&restored);
    npa_buf_free(&compressed);
    OK(npa_file_read(ctx, save, NPA_LITERAL("external.zip"), &compressed));
    OK(npa2_zip_open(ctx, span(compressed), &zip));
    OK(npa2_zip_read(ctx, zip, NPA_LITERAL("d/data"), 12000, &restored));
    equals(span(restored), src);
    npa_buf_free(&restored);
    npa_buf_free(&compressed);
    const char *rejected[] = {"unsafe.zip", "link.zip", "bomb.zip", "bomb.gz"};
    const npa_status reason[] = {NPA_DENIED, NPA_DENIED, NPA_LIMIT, NPA_LIMIT};
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
        OK(npa_file_read(ctx, save, (npa_span){rejected[i], strlen(rejected[i])}, &compressed));
        npa_status status = i == 3 ? npa2_gunzip(ctx, span(compressed), NPA_MAX_BYTES, &restored) :
                                     npa2_zip_open(ctx, span(compressed), &zip);
        assert(status == reason[i]);
        npa_buf_free(&compressed);
    }
    puts("ARCHIVE PASS DEFLATE/Gzip/ZIP roundtrip, external dynamic stream, multipart Gzip, descriptor, CRC, path, symlink and bomb rejection");
}

static void storage(nopen_api_ctx_t *ctx, npa_handle save)
{
    npa_span path = NPA_LITERAL("records.nkv");
    npa_handle db;
    OK(npa2_store_open(ctx, save, path, &db));
    npa_handle duplicate;
    assert(npa2_store_open(ctx, save, path, &duplicate) == NPA_DENIED);
    for (unsigned i = 0; i < 10000; ++i) {
        char key[16];
        int len = snprintf(key, sizeof(key), "key-%05u", i);
        OK(npa2_store_put(ctx, db, (npa_span){key, (size_t)len}, NPA_LITERAL("binary\0value")));
    }
    size_t count;
    OK(npa2_store_count(ctx, db, &count));
    assert(count == 10000);
    bool changed;
    OK(npa2_store_remove(ctx, db, NPA_LITERAL("key-00001"), &changed));
    assert(changed);
    OK(npa2_store_commit(ctx, db));
    OK(npa2_store_compact(ctx, db));
    OK(npa2_store_close(ctx, db));

    pid_t child = fork();
    assert(child != -1);
    if (!child) {
        OK(npa2_store_open(ctx, save, path, &db));
        OK(npa2_store_put(ctx, db, NPA_LITERAL("key-00000"), NPA_LITERAL("uncommitted")));
        _exit(42);
    }
    int code;
    assert(waitpid(child, &code, 0) == child && WIFEXITED(code) && WEXITSTATUS(code) == 42);
    OK(npa2_store_open(ctx, save, path, &db));
    bool has;
    OK(npa2_store_has(ctx, db, NPA_LITERAL("key-00001"), &has));
    assert(!has);
    npa_buf got;
    OK(npa2_store_get(ctx, db, NPA_LITERAL("key-00000"), &got));
    equals(span(got), NPA_LITERAL("binary\0value"));
    npa_buf_free(&got);
    OK(npa2_store_close(ctx, db));
    npa_buf stored;
    OK(npa_file_read(ctx, save, path, &stored));
    OK(npa_file_write(ctx, save, NPA_LITERAL("truncated"), (npa_span){stored.data, stored.len - 1}));
    stored.data[stored.len - 1] ^= 1;
    OK(npa_file_write(ctx, save, NPA_LITERAL("bad-crc"), span(stored)));
    npa_buf_free(&stored);
    assert(npa2_store_open(ctx, save, NPA_LITERAL("truncated"), &db) == NPA_INVALID);
    assert(npa2_store_open(ctx, save, NPA_LITERAL("bad-crc"), &db) == NPA_INVALID);
    puts("STORE PASS 10,000 keys, reopen, compact, child crash before commit, truncation, CRC");
}


static void *cancel_worker(void *opaque)
{
    nopen_api_ctx_t *ctx = opaque;
    struct timespec interval = {.tv_sec = 0, .tv_nsec = 1000000};
    nanosleep(&interval, NULL);
    npa_cancel(ctx);
    return NULL;
}

static void cancellation(void)
{
    nopen_api_ctx_t *ctx = npa_create(NULL, 0, NULL, 0);
    assert(ctx);
    pthread_t worker;
    assert(!pthread_create(&worker, NULL, cancel_worker, ctx));
    npa_buf derived = {0};
    assert(npa2_pbkdf2(ctx, NPA_LITERAL("password"), NPA_LITERAL("salt"), 1000000, 32, &derived) == NPA_CANCELLED);
    assert(!derived.data && !derived.len);
    assert(!pthread_join(worker, NULL));
    npa_destroy(ctx);
    puts("CANCEL PASS atomic pending PBKDF2 cancellation, no result");
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    npa_host host;
    npa_system_host *system;
    OK(npa_system_host_create(NULL, argv[1], false, &system, &host));
    nopen_api_ctx_t *ctx = npa_create(&host, 0, NULL, 0);
    assert(ctx);
    OK(npa2_configure_system(ctx, true));
    npa_handle save;
    OK(npa_open(ctx, NPA_SAVE, &save));
    bytes(ctx);
    crypto(ctx);
    patterns(ctx);
    logs(ctx);
    archives(ctx, save);
    storage(ctx, save);
    cancellation();
    npa_destroy(ctx);
    npa_system_host_destroy(system);
    puts("API2A_C11_SUMMARY modules=6 failed=0");
    return 0;
}
