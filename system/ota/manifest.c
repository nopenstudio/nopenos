#include "ota.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RELEASE_URL "https://github.com/nopenstudio/nopenos/releases/download/"

static const char *channel_name(ota_channel c)
{
    return c == OTA_STABLE ? "kararlı" : "geliştirme";
}

static const char *channel_tag(ota_channel c)
{
    return c == OTA_STABLE ? "ota-stable" : "ota-development";
}

npa_status ota_manifest_url(ota_feed feed, char result[512])
{
    if (!result || (feed.channel != OTA_STABLE && feed.channel != OTA_DEVELOPMENT))
        return NPA_INVALID;
#ifdef NOPEN_OTA_TEST
    if (feed.test_port) {
        snprintf(result, 512, "https://127.0.0.1:%u/%s/nopenos-update-manifest.json",
                 feed.test_port, channel_tag(feed.channel));
        return NPA_OK;
    }
#endif
    snprintf(result, 512, RELEASE_URL "%s/nopenos-update-manifest.json", channel_tag(feed.channel));
    return NPA_OK;
}

npa_status ota_package_url(ota_feed feed, const char *url)
{
    char prefix[512];
    if (!url || ota_manifest_url(feed, prefix) != NPA_OK)
        return NPA_INVALID;
    strrchr(prefix, '/')[1] = 0;
    size_t limit = strlen(prefix);
    if (strncmp(url, prefix, limit) != 0)
        return NPA_DENIED;
    const char *name = url + limit;
    size_t length = strlen(name);
    if (length <= 5 || length > 128 || strcmp(name + length - 5, ".nimg"))
        return NPA_DENIED;
    for (size_t i = 0; i < length - 5; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_'))
            return NPA_DENIED;
    }
    return name[0] != '.' && !strstr(name, "..") ? NPA_OK : NPA_DENIED;
}

static bool version_parts(const char *text, uint32_t version[3])
{
    for (unsigned i = 0; i < 3; ++i) {
        if (*text < '0' || *text > '9' ||
            (*text == '0' && text[1] >= '0' && text[1] <= '9'))
            return false;
        uint64_t value = 0;
        while (*text >= '0' && *text <= '9') {
            value = value * 10 + (unsigned)(*text++ - '0');
            if (value > UINT32_MAX)
                return false;
        }
        version[i] = (uint32_t)value;
        if (i != 2 && *text++ != '.')
            return false;
    }
    return !*text;
}

int ota_version_compare(const char *current, const char *candidate)
{
    uint32_t a[3], b[3];
    if (!current || !candidate || !version_parts(current, a) || !version_parts(candidate, b))
        return 0;
    for (unsigned i = 0; i < 3; ++i)
        if (a[i] != b[i])
            return b[i] > a[i] ? 1 : -1;
    return 0;
}

static int nibble(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static bool decode_hex(const char *s, uint8_t *out, size_t count)
{
    if (strlen(s) != 2 * count)
        return false;
    for (size_t i = 0; i < count; ++i) {
        int high = nibble((unsigned char)s[2 * i]);
        int low = nibble((unsigned char)s[2 * i + 1]);
        if (high < 0 || low < 0)
            return false;
        out[i] = (uint8_t)((high << 4) | low);
    }
    return true;
}

static bool date_valid(const char *date)
{
    const char shape[] = "0000-00-00T00:00:00Z";
    if (strlen(date) != sizeof(shape) - 1)
        return false;
    for (size_t i = 0; i < sizeof(shape) - 1; ++i)
        if (shape[i] == '0' ? (date[i] < '0' || date[i] > '9') : date[i] != shape[i])
            return false;
    return true;
}

static bool text_member(npa_value root, npa_span key, char *dest, size_t capacity)
{
    npa_value field;
    if (npa_member(root, key, &field) != NPA_OK || field.tag != NPA_TEXT)
        return false;
    npa_span value = npa_string_view(field);
    if (value.len >= capacity || (value.len && memchr(value.data, 0, value.len)))
        return false;
    if (value.len)
        memcpy(dest, value.data, value.len);
    dest[value.len] = 0;
    return true;
}

npa_status ota_manifest_parse(npa_span json, ota_feed feed, ota_manifest *out)
{
    if (!out || json.len > OTA_MANIFEST_LIMIT)
        return NPA_INVALID;
    npa_value root = {0}, size;
    npa_status rc = npa_json_parse(json, (npa_json_limits){OTA_MANIFEST_LIMIT, 12, 2}, &root);
    if (rc != NPA_OK)
        return rc;
    ota_manifest data = {.channel = feed.channel};
    char channel[24], sha[65], signature[129];
    uint8_t commit[20];
    uint32_t version[3];
    bool fields = root.tag == NPA_OBJECT && npa_count(root) == 9 &&
        text_member(root, NPA_LITERAL("sürüm"), data.version, sizeof(data.version)) &&
        text_member(root, NPA_LITERAL("kanal"), channel, sizeof(channel)) &&
        text_member(root, NPA_LITERAL("yayın tarihi"), data.published, sizeof(data.published)) &&
        text_member(root, NPA_LITERAL("commit"), data.commit, sizeof(data.commit)) &&
        text_member(root, NPA_LITERAL("sha256"), sha, sizeof(sha)) &&
        text_member(root, NPA_LITERAL("imza"), signature, sizeof(signature)) &&
        text_member(root, NPA_LITERAL("değişiklik notları"), data.notes, sizeof(data.notes)) &&
        text_member(root, NPA_LITERAL("paket adresi"), data.url, sizeof(data.url)) &&
        npa_member(root, NPA_LITERAL("boyut"), &size) == NPA_OK && size.tag == NPA_INT &&
        size.as.integer > 0 && size.as.integer <= OTA_IMAGE_LIMIT &&
        strcmp(channel, channel_name(feed.channel)) == 0 && version_parts(data.version, version) &&
        date_valid(data.published) && decode_hex(data.commit, commit, sizeof(commit)) &&
        decode_hex(sha, data.digest, sizeof(data.digest)) &&
        decode_hex(signature, data.signature, sizeof(data.signature));
    npa_drop(root);
    if (!fields)
        return NPA_INVALID;
    rc = ota_package_url(feed, data.url);
    if (rc == NPA_OK) {
        data.size = (uint64_t)size.as.integer;
        *out = data;
    }
    return rc;
}

npa_status ota_manifest_message(const ota_manifest *m, npa_buf *out)
{
    if (!m || !out)
        return NPA_INVALID;
    char sha[65];
    for (size_t i = 0; i < sizeof(m->digest); ++i)
        snprintf(sha + 2 * i, 3, "%02x", m->digest[i]);
    size_t capacity = strlen(m->notes) + sizeof(m->url) + 256;
    char *data = malloc(capacity);
    if (!data)
        return NPA_NOMEM;
    int n = snprintf(data, capacity, "NOPENOS-OTA-1\n%s\n%s\n%s\n%s\n%" PRIu64
                     "\n%s\n%s\n%s", m->version, channel_name(m->channel), m->published,
                     m->commit, m->size, sha, m->url, m->notes);
    if (n < 0 || (size_t)n >= capacity) {
        free(data);
        return NPA_INVALID;
    }
    *out = (npa_buf){data, (size_t)n};
    return NPA_OK;
}

npa_status ota_manifest_verify(const ota_manifest *manifest, EVP_PKEY *trusted_key)
{
    if (!trusted_key || EVP_PKEY_base_id(trusted_key) != EVP_PKEY_ED25519)
        return NPA_DENIED;
    npa_buf message = {0};
    npa_status status = ota_manifest_message(manifest, &message);
    if (status != NPA_OK)
        return status;
    EVP_MD_CTX *signer = EVP_MD_CTX_new();
    if (!signer)
        status = NPA_NOMEM;
    else if (EVP_DigestVerifyInit(signer, NULL, NULL, NULL, trusted_key) != 1 ||
             EVP_DigestVerify(signer, manifest->signature, sizeof(manifest->signature),
                              (const uint8_t *)message.data, message.len) != 1)
        status = NPA_DENIED;
    EVP_MD_CTX_free(signer);
    npa_buf_free(&message);
    return status;
}
