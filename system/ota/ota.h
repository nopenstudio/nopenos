#ifndef NOPEN_OTA_H
#define NOPEN_OTA_H

#include "nopen_os_api1.h"
#include <openssl/evp.h>

#define OTA_MANIFEST_LIMIT (16u * 1024u)
#define OTA_IMAGE_LIMIT (224u * 1024u * 1024u)
#define OTA_NOTES_LIMIT 8192
#define OTA_CHUNK (1024u * 1024u)

typedef enum { OTA_STABLE, OTA_DEVELOPMENT } ota_channel;

typedef struct {
    char version[32], published[21], commit[41], url[512], notes[OTA_NOTES_LIMIT + 1];
    ota_channel channel;
    uint64_t size;
    uint8_t digest[32], signature[64];
} ota_manifest;

/* The production feed is fixed. A caller in a test harness may supply a
 * loopback feed and a test CA through a separately built test binary. */
typedef struct {
    ota_channel channel;
#ifdef NOPEN_OTA_TEST
    uint16_t test_port;
    const char *test_ca;
#endif
} ota_feed;

typedef void (*ota_progress)(void *user, uint64_t done, uint64_t total);

npa_status ota_manifest_url(ota_feed feed, char result[512]);
npa_status ota_package_url(ota_feed feed, const char *url);
npa_status ota_manifest_parse(npa_span json, ota_feed feed, ota_manifest *out);
npa_status ota_manifest_message(const ota_manifest *manifest, npa_buf *out);
npa_status ota_manifest_verify(const ota_manifest *manifest, EVP_PKEY *trusted_key);
int ota_version_compare(const char *current, const char *candidate);

/* A fresh API 1 context is required for each operation. Only the broker
 * authorizes NPA_NETWORK and constructs this per-operation context. */
npa_status ota_check(nopen_api_ctx_t *ctx, ota_feed feed, EVP_PKEY *trusted_key, ota_manifest *out);
npa_status ota_download(nopen_api_ctx_t *ctx, ota_feed feed, EVP_PKEY *trusted_key,
                        const ota_manifest *manifest, int cache_directory,
                        ota_progress progress, void *user, int *verified_fd);

/* Takes already-open descriptions. An unsigned or modified input is rejected
 * before the first output byte. Only the passive descriptor is ever writable. */
npa_status ota_stage(nopen_api_ctx_t *ctx, EVP_PKEY *trusted_key,
                     const ota_manifest *manifest, int verified_fd, int active_fd,
                     int passive_fd);
npa_status ota_stage_progress(nopen_api_ctx_t *ctx, EVP_PKEY *trusted_key,
                              const ota_manifest *manifest, int verified_fd, int active_fd,
                              int passive_fd, ota_progress progress, void *user);
npa_status ota_verify_image(nopen_api_ctx_t *ctx, int fd, const ota_manifest *manifest);

#endif
