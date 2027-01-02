#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/identity.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define DEFAULT_PRODUCT_TOKEN "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

/* HTTP başlık enjeksiyonu (CRLF, kontrol karakteri, tırnak/ters eğik çizgi) reddi. */
static bool safe_header_token(const char *s, size_t max_len, bool allow_spaces)
{
    if (!s || !*s)
        return false;
    size_t len = strlen(s);
    if (len >= max_len)
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\')
            return false;
        if (!allow_spaces && (c == ' ' || c == '\t'))
            return false;
    }
    return true;
}

static bool safe_arch_token(const char *s)
{
    if (!s || !*s)
        return false;
    size_t len = strlen(s);
    if (len >= NOPENIUM_ID_SMALL_MAX)
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-'))
            return false;
    }
    return true;
}

static int normalize_compat_domain(const char *raw, char out[NOPENIUM_BROWSER_DOMAIN_MAX])
{
    if (!raw || !*raw)
        return -EINVAL;
    size_t len = strlen(raw);
    while (len > 0 && raw[len - 1] == '.')
        --len;
    if (len == 0u || len >= NOPENIUM_BROWSER_DOMAIN_MAX)
        return -EINVAL;

    size_t label_len = 0u;
    bool has_dot = false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c == '.') {
            if (label_len == 0u || label_len > 63u)
                return -EINVAL;
            label_len = 0u;
            has_dot = true;
            out[i] = '.';
            continue;
        }
        if (!(isalnum(c) || c == '-'))
            return -EINVAL;
        if (c == '-' && (label_len == 0u || i + 1u == len || raw[i + 1u] == '.'))
            return -EINVAL;
        out[i] = (char)tolower(c);
        label_len++;
    }
    if (label_len == 0u || label_len > 63u || !has_dot)
        return -EINVAL;
    out[len] = '\0';
    return 0;
}

static bool domain_matches(const char *host, const char *rule)
{
    size_t hlen = strlen(host);
    size_t rlen = strlen(rule);
    if (hlen == rlen)
        return strcmp(host, rule) == 0;
    if (hlen > rlen && host[hlen - rlen - 1u] == '.')
        return strcmp(host + (hlen - rlen), rule) == 0;
    return false;
}

static void copy_checked(char *dst, size_t cap, const char *src)
{
    size_t len = strlen(src);
    if (len >= cap)
        len = cap - 1u;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

int nopenium_browser_policy_init(nopenium_browser_policy *policy, const nopenium_identity *id)
{
    if (!policy)
        return -EINVAL;
    nopenium_identity local_id;
    if (!id) {
        int rc = nopenium_identity_default(&local_id);
        if (rc < 0)
            return rc;
        id = &local_id;
    }
    if (!safe_header_token(id->os_name, sizeof(policy->platform), false) ||
        !safe_header_token(id->os_version, sizeof(policy->platform_version), false) ||
        !safe_arch_token(id->architecture))
        return -EINVAL;

    memset(policy, 0, sizeof(*policy));
    copy_checked(policy->platform, sizeof(policy->platform), id->os_name);
    copy_checked(policy->platform_version, sizeof(policy->platform_version), id->os_version);
    copy_checked(policy->architecture, sizeof(policy->architecture), id->architecture);
    copy_checked(policy->product_token, sizeof(policy->product_token), DEFAULT_PRODUCT_TOKEN);
    policy->compat_linux = false;
    return 0;
}

int nopenium_browser_policy_set_product(nopenium_browser_policy *policy, const char *product_token)
{
    if (!policy || !safe_header_token(product_token, sizeof(policy->product_token), true))
        return -EINVAL;
    snprintf(policy->product_token, sizeof(policy->product_token), "%s", product_token);
    return 0;
}

int nopenium_browser_policy_add_compat_domain(nopenium_browser_policy *policy, const char *domain)
{
    if (!policy)
        return -EINVAL;
    char norm[NOPENIUM_BROWSER_DOMAIN_MAX];
    int rc = normalize_compat_domain(domain, norm);
    if (rc < 0)
        return rc;
    for (uint32_t i = 0; i < policy->compat_domain_count; ++i) {
        if (strcmp(policy->compat_domains[i], norm) == 0)
            return 0;
    }
    if (policy->compat_domain_count >= NOPENIUM_BROWSER_MAX_DOMAINS)
        return -ENOSPC;
    snprintf(policy->compat_domains[policy->compat_domain_count++],
             NOPENIUM_BROWSER_DOMAIN_MAX, "%s", norm);
    return 0;
}

bool nopenium_browser_policy_should_compat(const nopenium_browser_policy *policy, const char *host)
{
    if (!policy)
        return false;
    if (policy->compat_linux)
        return true;
    if (!host || !*host)
        return false;
    char norm[NOPENIUM_BROWSER_DOMAIN_MAX];
    if (normalize_compat_domain(host, norm) < 0)
        return false;
    for (uint32_t i = 0; i < policy->compat_domain_count; ++i) {
        if (domain_matches(norm, policy->compat_domains[i]))
            return true;
    }
    return false;
}

int nopenium_browser_resolve_headers(const nopenium_browser_policy *policy,
                                     const char *host,
                                     bool session_compat_linux,
                                     nopenium_browser_headers *out)
{
    if (!policy || !out)
        return -EINVAL;
    if (!safe_header_token(policy->platform, sizeof(policy->platform), false) ||
        !safe_header_token(policy->platform_version, sizeof(policy->platform_version), false) ||
        !safe_arch_token(policy->architecture) ||
        !safe_header_token(policy->product_token, sizeof(policy->product_token), true))
        return -EINVAL;

    if (host && *host) {
        char norm[NOPENIUM_BROWSER_DOMAIN_MAX];
        if (normalize_compat_domain(host, norm) < 0)
            return -EINVAL;
    }

    bool use_compat = session_compat_linux || nopenium_browser_policy_should_compat(policy, host);
    nopenium_browser_headers res;
    memset(&res, 0, sizeof(res));
    res.using_compat_linux = use_compat;

    int n1, n2, n3, n4;
    if (use_compat) {
        /* Banka / ödeme / katı anti-bot siteleri için standart Linux geri dönüşü. */
        n1 = snprintf(res.sec_ch_ua_platform, sizeof(res.sec_ch_ua_platform), "\"Linux\"");
        n2 = snprintf(res.sec_ch_ua_platform_version, sizeof(res.sec_ch_ua_platform_version), "\"\"");
        n3 = snprintf(res.js_navigator_platform, sizeof(res.js_navigator_platform), "Linux");
        n4 = snprintf(res.user_agent, sizeof(res.user_agent),
                      "Mozilla/5.0 (X11; Linux %s) %s",
                      policy->architecture, policy->product_token);
    } else {
        /* Varsayılan Nopenium kimliği (Android modeli: Client Hints + Linux köklü UA). */
        n1 = snprintf(res.sec_ch_ua_platform, sizeof(res.sec_ch_ua_platform),
                      "\"%s\"", policy->platform);
        n2 = snprintf(res.sec_ch_ua_platform_version, sizeof(res.sec_ch_ua_platform_version),
                      "\"%s\"", policy->platform_version);
        n3 = snprintf(res.js_navigator_platform, sizeof(res.js_navigator_platform),
                      "%s", policy->platform);
        n4 = snprintf(res.user_agent, sizeof(res.user_agent),
                      "Mozilla/5.0 (Linux; %s %s; %s) %s",
                      policy->platform, policy->platform_version,
                      policy->architecture, policy->product_token);
    }

    if (n1 < 0 || (size_t)n1 >= sizeof(res.sec_ch_ua_platform) ||
        n2 < 0 || (size_t)n2 >= sizeof(res.sec_ch_ua_platform_version) ||
        n3 < 0 || (size_t)n3 >= sizeof(res.js_navigator_platform) ||
        n4 < 0 || (size_t)n4 >= sizeof(res.user_agent))
        return -ENOSPC;

    *out = res;
    return 0;
}

int nopenium_browser_format_http_headers(const nopenium_browser_headers *headers,
                                         char *out, size_t capacity)
{
    if (!headers || !out || capacity == 0u)
        return -EINVAL;
    int n = snprintf(out, capacity,
                     "User-Agent: %s\n"
                     "Sec-CH-UA-Platform: %s\n"
                     "Sec-CH-UA-Platform-Version: %s\n",
                     headers->user_agent,
                     headers->sec_ch_ua_platform,
                     headers->sec_ch_ua_platform_version);
    if (n < 0 || (size_t)n >= capacity)
        return -ENOSPC;
    return n;
}

int nopenium_browser_conf_format(const nopenium_browser_policy *policy,
                                 char *out, size_t capacity)
{
    if (!policy || !out || capacity == 0u)
        return -EINVAL;
    if (!safe_header_token(policy->platform, sizeof(policy->platform), false) ||
        !safe_header_token(policy->platform_version, sizeof(policy->platform_version), false) ||
        !safe_arch_token(policy->architecture) ||
        !safe_header_token(policy->product_token, sizeof(policy->product_token), true))
        return -EINVAL;

    int pos = snprintf(out, capacity,
                       "# Nopenium Tarayıcı ve WebView Platform Kimliği (/etc/nopenium/browser-identity.conf)\n"
                       "platform=%s\n"
                       "platform_version=%s\n"
                       "architecture=%s\n"
                       "product_token=%s\n"
                       "compat_linux=%s\n",
                       policy->platform,
                       policy->platform_version,
                       policy->architecture,
                       policy->product_token,
                       policy->compat_linux ? "true" : "false");
    if (pos < 0 || (size_t)pos >= capacity)
        return -ENOSPC;

    for (uint32_t i = 0; i < policy->compat_domain_count; ++i) {
        int n = snprintf(out + pos, capacity - (size_t)pos,
                         "compat_domain=%s\n", policy->compat_domains[i]);
        if (n < 0 || (size_t)n >= capacity - (size_t)pos)
            return -ENOSPC;
        pos += n;
    }
    return pos;
}

int nopenium_browser_conf_parse(const char *text, nopenium_browser_policy *policy)
{
    if (!text || !policy)
        return -EINVAL;
    nopenium_browser_policy parsed;
    int rc = nopenium_browser_policy_init(&parsed, NULL);
    if (rc < 0)
        return rc;

    const char *p = text;
    while (*p) {
        const char *line = p;
        while (*p && *p != '\n') {
            unsigned char c = (unsigned char)*p;
            if (c == '\r' || (c < 0x20 && c != '\t') || c == 0x7f)
                return -EINVAL;
            ++p;
        }
        size_t len = (size_t)(p - line);
        if (*p == '\n')
            ++p;
        while (len > 0 && (*line == ' ' || *line == '\t')) {
            ++line;
            --len;
        }
        if (len == 0u || line[0] == '#')
            continue;

        const char *eq = memchr(line, '=', len);
        if (!eq || eq == line)
            return -EINVAL;
        size_t klen = (size_t)(eq - line);
        const char *vraw = eq + 1;
        size_t vlen = len - klen - 1u;
        while (vlen > 0 && (vraw[0] == ' ' || vraw[0] == '\t')) {
            ++vraw;
            --vlen;
        }
        while (vlen > 0 && (vraw[vlen - 1u] == ' ' || vraw[vlen - 1u] == '\t'))
            --vlen;

        char val[NOPENIUM_BROWSER_PRODUCT_MAX];
        if (vlen == 0u || vlen >= sizeof(val))
            return -EINVAL;
        memcpy(val, vraw, vlen);
        val[vlen] = '\0';

        if (klen == 8u && memcmp(line, "platform", 8u) == 0) {
            if (!safe_header_token(val, sizeof(parsed.platform), false))
                return -EINVAL;
            copy_checked(parsed.platform, sizeof(parsed.platform), val);
        } else if (klen == 16u && memcmp(line, "platform_version", 16u) == 0) {
            if (!safe_header_token(val, sizeof(parsed.platform_version), false))
                return -EINVAL;
            copy_checked(parsed.platform_version, sizeof(parsed.platform_version), val);
        } else if (klen == 12u && memcmp(line, "architecture", 12u) == 0) {
            if (!safe_arch_token(val))
                return -EINVAL;
            copy_checked(parsed.architecture, sizeof(parsed.architecture), val);
        } else if (klen == 13u && memcmp(line, "product_token", 13u) == 0) {
            if (nopenium_browser_policy_set_product(&parsed, val) < 0)
                return -EINVAL;
        } else if (klen == 12u && memcmp(line, "compat_linux", 12u) == 0) {
            if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0)
                parsed.compat_linux = true;
            else if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0)
                parsed.compat_linux = false;
            else
                return -EINVAL;
        } else if (klen == 13u && memcmp(line, "compat_domain", 13u) == 0) {
            if (nopenium_browser_policy_add_compat_domain(&parsed, val) < 0)
                return -EINVAL;
        } else {
            return -EINVAL;
        }
    }

    *policy = parsed;
    return 0;
}

int nopenium_browser_conf_load(const char *path, nopenium_browser_policy *policy)
{
    if (!path || !*path || !policy)
        return -EINVAL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    char buf[8192];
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
    return nopenium_browser_conf_parse(buf, policy);
}
