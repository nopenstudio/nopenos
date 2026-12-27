#define _GNU_SOURCE
#include "ota.h"
#include "nopen_net_api35.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static npa_status start_fetch(nopen_api_ctx_t *ctx, ota_feed feed, npa_handle *grant)
{
    const uint32_t protocols = NPA_NET_PROTO_HTTPS | NPA_NET_PROTO_TLS;
    npa_net_allow_rule rules[] = {
        {NPA_LITERAL("github.com"), 443, 443, protocols},
        {NPA_LITERAL("release-assets.githubusercontent.com"), 443, 443, protocols},
    };
    npa_net_config config = {
        .rules = rules, .rule_count = sizeof(rules) / sizeof(*rules),
        .max_read_bytes = OTA_CHUNK, .max_header_bytes = 16u * 1024u, .max_redirects = 2
    };
#ifdef NOPEN_OTA_TEST
    if (feed.test_port) {
        rules[0] = (npa_net_allow_rule){NPA_LITERAL("127.0.0.1"), feed.test_port, feed.test_port, protocols};
        config.rule_count = 1;
        config.ca_file = feed.test_ca;
    }
#else
    (void)feed;
#endif
    npa_status status = npa_open(ctx, NPA_NETWORK, grant);
    if (status != NPA_OK)
        return status;
    status = npa_net_configure(ctx, &config);
    if (status != NPA_OK)
        npa_close(ctx, *grant);
    return status;
}

static npa_status get(nopen_api_ctx_t *ctx, npa_handle grant, const char *url,
                      const char *range, npa_handle *response)
{
    npa_handle request = 0;
    npa_status status = npa_http_request_new(ctx, grant,
        NPA_LITERAL("GET"), (npa_span){url, strlen(url)}, &request);
    if (status == NPA_OK && range)
        status = npa_http_request_header(ctx, request, NPA_LITERAL("Range"),
                                          (npa_span){range, strlen(range)});
    if (status == NPA_OK)
        status = npa_http_request_header(ctx, request, NPA_LITERAL("Accept-Encoding"), NPA_LITERAL("identity"));
    if (status == NPA_OK)
        status = npa_http_request_send(ctx, request, response);
    if (request)
        npa_net_close(ctx, request);
    return status;
}

npa_status ota_check(nopen_api_ctx_t *ctx, ota_feed feed, EVP_PKEY *trusted_key, ota_manifest *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    char url[512];
    npa_status status = ota_manifest_url(feed, url);
    if (status != NPA_OK)
        return status;
    npa_handle grant = 0, response = 0;
    status = start_fetch(ctx, feed, &grant);
    if (status != NPA_OK)
        return status;
    status = get(ctx, grant, url, NULL, &response);
    if (status == NPA_OK) {
        unsigned code = 0;
        npa_span body;
        status = npa_http_response_status(ctx, response, &code);
        if (status == NPA_OK && code != 200)
            status = NPA_IO;
        if (status == NPA_OK)
            status = npa_http_response_body(ctx, response, &body);
        ota_manifest manifest;
        if (status == NPA_OK)
            status = ota_manifest_parse(body, feed, &manifest);
        if (status == NPA_OK)
            status = ota_manifest_verify(&manifest, trusted_key);
        if (status == NPA_OK)
            *out = manifest;
    }
    if (response)
        npa_net_close(ctx, response);
    npa_close(ctx, grant);
    return status;
}

static int cache_file(int directory)
{
    int fd = openat(directory, ".", O_RDWR | O_CLOEXEC | O_TMPFILE, 0600);
    if (fd >= 0)
        return fd;
    if (errno != EOPNOTSUPP && errno != EINVAL)
        return -1;
    unsigned char suffix[12];
    if (RAND_bytes(suffix, sizeof(suffix)) != 1)
        return -1;
    char name[sizeof(suffix) * 2 + 6] = ".ota-";
    for (size_t i = 0; i < sizeof(suffix); ++i)
        snprintf(name + 5 + 2 * i, 3, "%02x", suffix[i]);
    fd = openat(directory, name, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
    if (fd >= 0 && unlinkat(directory, name, 0) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static npa_status save_body(nopen_api_ctx_t *ctx, npa_span body, int fd)
{
    size_t offset = 0;
    while (offset < body.len) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        ssize_t bytes = write(fd, body.data + offset, body.len - offset);
        if (bytes < 0 && errno == EINTR)
            continue;
        if (bytes <= 0)
            return NPA_IO;
        offset += (size_t)bytes;
    }
    return NPA_OK;
}

static npa_status fetch_range(nopen_api_ctx_t *ctx, npa_handle grant, const ota_manifest *m,
                               uint64_t offset, uint64_t bytes, int fd)
{
    char range[96], expected[96];
    snprintf(range, sizeof(range), "bytes=%" PRIu64 "-%" PRIu64, offset, offset + bytes - 1);
    snprintf(expected, sizeof(expected), "bytes %" PRIu64 "-%" PRIu64 "/%" PRIu64,
             offset, offset + bytes - 1, m->size);
    npa_handle response = 0;
    npa_status status = get(ctx, grant, m->url, range, &response);
    if (status != NPA_OK)
        return status;
    unsigned code = 0;
    status = npa_http_response_status(ctx, response, &code);
    if (status == NPA_OK && code == 206) {
        npa_buf actual = {0};
        status = npa_http_response_header(ctx, response, NPA_LITERAL("Content-Range"), &actual);
        if (status == NPA_OK &&
            (actual.len != strlen(expected) || memcmp(actual.data, expected, actual.len)))
            status = NPA_INVALID;
        npa_buf_free(&actual);
    } else if (status == NPA_OK && (code != 200 || offset || bytes != m->size)) {
        status = NPA_IO;
    }
    npa_span body;
    if (status == NPA_OK)
        status = npa_http_response_body(ctx, response, &body);
    if (status == NPA_OK)
        status = body.len == bytes ? save_body(ctx, body, fd) : NPA_IO;
    npa_net_close(ctx, response);
    return status;
}

npa_status ota_download(nopen_api_ctx_t *ctx, ota_feed feed, EVP_PKEY *trusted_key,
                        const ota_manifest *manifest, int cache_directory,
                        ota_progress progress, void *user, int *verified_fd)
{
    if (!ctx || !manifest || !verified_fd || !manifest->size || manifest->size > OTA_IMAGE_LIMIT)
        return NPA_INVALID;
    *verified_fd = -1;
    npa_status status = ota_package_url(feed, manifest->url);
    if (status == NPA_OK)
        status = ota_manifest_verify(manifest, trusted_key);
    if (status != NPA_OK)
        return status;
    npa_handle grant = 0;
    status = start_fetch(ctx, feed, &grant);
    if (status != NPA_OK)
        return status;
    int fd = cache_file(cache_directory);
    if (fd < 0)
        status = NPA_IO;
    uint64_t done = 0;
    while (status == NPA_OK && done < manifest->size) {
        uint64_t left = manifest->size - done;
        uint64_t next = left < OTA_CHUNK ? left : OTA_CHUNK;
        status = fetch_range(ctx, grant, manifest, done, next, fd);
        if (status == NPA_OK) {
            done += next;
            if (progress)
                progress(user, done, manifest->size);
        }
    }
    npa_close(ctx, grant);
    if (status == NPA_OK)
        status = ota_verify_image(ctx, fd, manifest);
    if (status == NPA_OK && fsync(fd) < 0)
        status = NPA_IO;
    if (status == NPA_OK)
        *verified_fd = fd;
    else if (fd >= 0)
        close(fd);
    return status;
}
