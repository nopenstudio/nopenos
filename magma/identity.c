#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/identity.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

const char *nopenium_os_name(void)
{
    return NOPENIUM_OS_NAME;
}

const char *nopenium_os_id(void)
{
    return NOPENIUM_OS_ID;
}

const char *nopenium_os_version(void)
{
    return NOPENIUM_OS_VERSION;
}

const char *nopenium_home_url(void)
{
    return NOPENIUM_HOME_URL;
}

const char *nopenos_api_name(void)
{
    return NOPENOS_API_NAME;
}

const char *nopenos_api_level(void)
{
    return NOPENOS_API_LEVEL_STRING;
}

const char *nopenium_architecture(void)
{
#if defined(__x86_64__)
    return "x86_64";
#elif defined(__aarch64__)
    return "aarch64";
#elif defined(__riscv) && (__riscv_xlen == 64)
    return "riscv64";
#else
    return "unknown";
#endif
}

static bool safe_os_release_value(const char *s, size_t max_len)
{
    if (!s || !*s)
        return false;
    size_t len = strlen(s);
    if (len >= max_len)
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\' || c == '$' || c == '`')
            return false;
    }
    return true;
}

static bool safe_os_id(const char *s)
{
    if (!s || !*s)
        return false;
    size_t len = strlen(s);
    if (len >= NOPENIUM_ID_SMALL_MAX)
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(islower(c) || isdigit(c) || c == '-' || c == '_' || c == '.'))
            return false;
    }
    return true;
}

int nopenium_identity_default(nopenium_identity *out)
{
    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    snprintf(out->os_name, sizeof(out->os_name), "%s", nopenium_os_name());
    snprintf(out->os_id, sizeof(out->os_id), "%s", nopenium_os_id());
    snprintf(out->os_version, sizeof(out->os_version), "%s", nopenium_os_version());
    snprintf(out->pretty_name, sizeof(out->pretty_name), "%s %s",
             nopenium_os_name(), nopenium_os_version());
    snprintf(out->home_url, sizeof(out->home_url), "%s", nopenium_home_url());
    snprintf(out->api_name, sizeof(out->api_name), "%s", nopenos_api_name());
    snprintf(out->api_version, sizeof(out->api_version), "%s", nopenos_api_level());
    out->api_abi_version = nopenos_api_version();
    out->api_providers = NOPENOS_API_SEALED_PROVIDERS;
    out->api_verbs = NOPENOS_API_SEALED_VERBS;

    struct utsname uts;
    if (uname(&uts) == 0 && safe_os_release_value(uts.machine, sizeof(out->architecture))) {
        snprintf(out->architecture, sizeof(out->architecture), "%s", uts.machine);
    } else {
        snprintf(out->architecture, sizeof(out->architecture), "%s", nopenium_architecture());
    }
    return 0;
}

int nopenium_os_release_format(const nopenium_identity *id, char *out, size_t capacity)
{
    if (!id || !out || capacity == 0u)
        return -EINVAL;
    if (!safe_os_release_value(id->os_name, sizeof(id->os_name)) ||
        !safe_os_id(id->os_id) ||
        !safe_os_release_value(id->os_version, sizeof(id->os_version)) ||
        !safe_os_release_value(id->pretty_name, sizeof(id->pretty_name)) ||
        !safe_os_release_value(id->home_url, sizeof(id->home_url)) ||
        !safe_os_release_value(id->api_name, sizeof(id->api_name)) ||
        !safe_os_release_value(id->api_version, sizeof(id->api_version)))
        return -EINVAL;

    int n = snprintf(out, capacity,
                     "NAME=\"%s\"\n"
                     "ID=%s\n"
                     "VERSION_ID=\"%s\"\n"
                     "PRETTY_NAME=\"%s\"\n"
                     "HOME_URL=\"%s\"\n"
                     "NOPEN_API_NAME=\"%s\"\n"
                     "NOPEN_API_VERSION=\"%s\"\n"
                     "NOPEN_API_ABI=%u\n"
                     "NOPEN_API_PROVIDERS=%u\n"
                     "NOPEN_API_VERBS=%u\n",
                     id->os_name, id->os_id, id->os_version, id->pretty_name,
                     id->home_url, id->api_name, id->api_version,
                     id->api_abi_version ? id->api_abi_version : nopenos_api_version(),
                     id->api_providers ? id->api_providers : NOPENOS_API_SEALED_PROVIDERS,
                     id->api_verbs ? id->api_verbs : NOPENOS_API_SEALED_VERBS);
    if (n < 0 || (size_t)n >= capacity)
        return -ENOSPC;
    return n;
}

static int parse_u32_strict(const char *s, uint32_t *out)
{
    if (!s || !*s || !out)
        return -EINVAL;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno || !end || *end != '\0' || v > UINT32_MAX)
        return -EINVAL;
    *out = (uint32_t)v;
    return 0;
}

static int unquote_value(const char *raw, size_t raw_len, char *out, size_t cap)
{
    while (raw_len > 0 && (raw[0] == ' ' || raw[0] == '\t')) {
        ++raw;
        --raw_len;
    }
    while (raw_len > 0 && (raw[raw_len - 1] == ' ' || raw[raw_len - 1] == '\t'))
        --raw_len;
    if (raw_len >= 2u && ((raw[0] == '"' && raw[raw_len - 1] == '"') ||
                          (raw[0] == '\'' && raw[raw_len - 1] == '\''))) {
        ++raw;
        raw_len -= 2u;
    }
    if (raw_len == 0u || raw_len >= cap)
        return -EINVAL;
    for (size_t i = 0; i < raw_len; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\' || c == '$' || c == '`')
            return -EINVAL;
        out[i] = (char)c;
    }
    out[raw_len] = '\0';
    return 0;
}

static void copy_checked(char *dst, size_t cap, const char *src)
{
    size_t len = strlen(src);
    if (len >= cap)
        len = cap - 1u;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

int nopenium_os_release_parse(const char *text, nopenium_identity *out)
{
    if (!text || !out)
        return -EINVAL;
    nopenium_identity parsed;
    int rc = nopenium_identity_default(&parsed);
    if (rc < 0)
        return rc;

    bool seen_name = false, seen_id = false, seen_api = false;
    const char *p = text;
    while (*p) {
        const char *line_start = p;
        while (*p && *p != '\n') {
            unsigned char c = (unsigned char)*p;
            if (c == '\r' || (c < 0x20 && c != '\t') || c == 0x7f)
                return -EINVAL;
            ++p;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n')
            ++p;

        while (line_len > 0 && (*line_start == ' ' || *line_start == '\t')) {
            ++line_start;
            --line_len;
        }
        if (line_len == 0u || line_start[0] == '#')
            continue;

        const char *eq = memchr(line_start, '=', line_len);
        if (!eq || eq == line_start)
            return -EINVAL;
        size_t key_len = (size_t)(eq - line_start);
        const char *val_raw = eq + 1;
        size_t val_raw_len = line_len - key_len - 1u;

        char val[NOPENIUM_ID_URL_MAX];
        if (unquote_value(val_raw, val_raw_len, val, sizeof(val)) < 0)
            return -EINVAL;

        if (key_len == 4u && memcmp(line_start, "NAME", 4u) == 0) {
            if (strlen(val) >= sizeof(parsed.os_name))
                return -EINVAL;
            copy_checked(parsed.os_name, sizeof(parsed.os_name), val);
            seen_name = true;
        } else if (key_len == 2u && memcmp(line_start, "ID", 2u) == 0) {
            if (!safe_os_id(val))
                return -EINVAL;
            copy_checked(parsed.os_id, sizeof(parsed.os_id), val);
            seen_id = true;
        } else if (key_len == 10u && memcmp(line_start, "VERSION_ID", 10u) == 0) {
            if (strlen(val) >= sizeof(parsed.os_version))
                return -EINVAL;
            copy_checked(parsed.os_version, sizeof(parsed.os_version), val);
        } else if (key_len == 11u && memcmp(line_start, "PRETTY_NAME", 11u) == 0) {
            if (strlen(val) >= sizeof(parsed.pretty_name))
                return -EINVAL;
            copy_checked(parsed.pretty_name, sizeof(parsed.pretty_name), val);
        } else if (key_len == 8u && memcmp(line_start, "HOME_URL", 8u) == 0) {
            if (strlen(val) >= sizeof(parsed.home_url))
                return -EINVAL;
            copy_checked(parsed.home_url, sizeof(parsed.home_url), val);
        } else if (key_len == 14u && memcmp(line_start, "NOPEN_API_NAME", 14u) == 0) {
            if (strlen(val) >= sizeof(parsed.api_name))
                return -EINVAL;
            copy_checked(parsed.api_name, sizeof(parsed.api_name), val);
            seen_api = true;
        } else if (key_len == 17u && memcmp(line_start, "NOPEN_API_VERSION", 17u) == 0) {
            if (strlen(val) >= sizeof(parsed.api_version))
                return -EINVAL;
            copy_checked(parsed.api_version, sizeof(parsed.api_version), val);
        } else if (key_len == 13u && memcmp(line_start, "NOPEN_API_ABI", 13u) == 0) {
            if (parse_u32_strict(val, &parsed.api_abi_version) < 0)
                return -EINVAL;
        } else if (key_len == 19u && memcmp(line_start, "NOPEN_API_PROVIDERS", 19u) == 0) {
            if (parse_u32_strict(val, &parsed.api_providers) < 0)
                return -EINVAL;
        } else if (key_len == 15u && memcmp(line_start, "NOPEN_API_VERBS", 15u) == 0) {
            if (parse_u32_strict(val, &parsed.api_verbs) < 0)
                return -EINVAL;
        }
    }

    if (!seen_name || !seen_id || !seen_api)
        return -EBADMSG;
    *out = parsed;
    return 0;
}

int nopenium_identity_load_file(const char *path, nopenium_identity *out)
{
    if (!path || !*path || !out)
        return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    char buf[4096];
    size_t total = 0u;
    for (;;) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1u - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0)
            break;
        total += (size_t)n;
        if (total >= sizeof(buf) - 1u) {
            close(fd);
            return -EFBIG;
        }
    }
    close(fd);
    buf[total] = '\0';
    return nopenium_os_release_parse(buf, out);
}

int nopenium_identity_load(nopenium_identity *out)
{
    if (!out)
        return -EINVAL;
    if (nopenium_identity_load_file(NOPENIUM_OS_RELEASE_PATH, out) == 0)
        return 0;
    if (nopenium_identity_load_file(NOPENIUM_USR_OS_RELEASE_PATH, out) == 0)
        return 0;
    return nopenium_identity_default(out);
}
