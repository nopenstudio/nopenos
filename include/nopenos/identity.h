#ifndef NOPENOS_IDENTITY_H
#define NOPENOS_IDENTITY_H

#include "nopenos/system.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* NOPENIUM-ID-001 — Tek Kaynak Salt-Okunur Sistem & Tarayıcı Kimlik Sözleşmesi.
 *
 * Kilitli Mimari Karar:
 *   - Nopenium = İşletim sisteminin resmî adı (sonuna "OS" eklenmez).
 *   - NopenOS  = Nopenium'un çekirdek sistem API / ABI / SDK katmanının adı.
 *
 * Not: Çekirdek ABI sürümü için mevcut `uint32_t nopenos_api_version(void)`
 * (`include/nopenos/system.h`) korunur ve değiştirilmez. */

#define NOPENIUM_OS_NAME              "Nopenium"
#define NOPENIUM_OS_ID                "nopenium"
#ifndef NOPENIUM_OS_VERSION
#define NOPENIUM_OS_VERSION           "0.1.0"
#endif
#define NOPENIUM_HOME_URL             "https://nopenstudio.net"

#define NOPENOS_API_NAME              "NopenOS"
#define NOPENOS_API_LEVEL_STRING      "4.0"
#define NOPENOS_API_SEALED_PROVIDERS  20u
#define NOPENOS_API_SEALED_VERBS      273u

#define NOPENIUM_OS_RELEASE_PATH      "/etc/os-release"
#define NOPENIUM_USR_OS_RELEASE_PATH  "/usr/lib/os-release"
#define NOPENIUM_BROWSER_CONF_PATH    "/etc/nopenium/browser-identity.conf"

enum {
    NOPENIUM_ID_SMALL_MAX        = 32,
    NOPENIUM_ID_NAME_MAX         = 64,
    NOPENIUM_ID_PRETTY_MAX       = 96,
    NOPENIUM_ID_URL_MAX          = 128,
    NOPENIUM_BROWSER_PRODUCT_MAX = 160,
    NOPENIUM_BROWSER_UA_MAX      = 288,
    NOPENIUM_BROWSER_DOMAIN_MAX  = 128,
    NOPENIUM_BROWSER_MAX_DOMAINS = 32
};

typedef struct {
    char os_name[NOPENIUM_ID_NAME_MAX];
    char os_id[NOPENIUM_ID_SMALL_MAX];
    char os_version[NOPENIUM_ID_SMALL_MAX];
    char pretty_name[NOPENIUM_ID_PRETTY_MAX];
    char home_url[NOPENIUM_ID_URL_MAX];
    char api_name[NOPENIUM_ID_SMALL_MAX];
    char api_version[NOPENIUM_ID_SMALL_MAX];
    uint32_t api_abi_version;
    uint32_t api_providers;
    uint32_t api_verbs;
    char architecture[NOPENOS_SYSTEM_NAME_SIZE];
} nopenium_identity;

typedef struct {
    char platform[NOPENIUM_ID_SMALL_MAX];
    char platform_version[NOPENIUM_ID_SMALL_MAX];
    char architecture[NOPENIUM_ID_SMALL_MAX];
    char product_token[NOPENIUM_BROWSER_PRODUCT_MAX];
    bool compat_linux;
    uint32_t compat_domain_count;
    char compat_domains[NOPENIUM_BROWSER_MAX_DOMAINS][NOPENIUM_BROWSER_DOMAIN_MAX];
} nopenium_browser_policy;

typedef struct {
    char sec_ch_ua_platform[NOPENIUM_ID_NAME_MAX];
    char sec_ch_ua_platform_version[NOPENIUM_ID_NAME_MAX];
    char js_navigator_platform[NOPENIUM_ID_SMALL_MAX];
    char user_agent[NOPENIUM_BROWSER_UA_MAX];
    bool using_compat_linux;
} nopenium_browser_headers;

/* ---- 1. Sistem Kimliği Salt-Okunur API'si --------------------------------- */

const char *nopenium_os_name(void);
const char *nopenium_os_id(void);
const char *nopenium_os_version(void);
const char *nopenium_home_url(void);
const char *nopenos_api_name(void);
const char *nopenos_api_level(void);
const char *nopenium_architecture(void);

int nopenium_identity_default(nopenium_identity *out);
int nopenium_os_release_format(const nopenium_identity *id, char *out, size_t capacity);
int nopenium_os_release_parse(const char *text, nopenium_identity *out);
int nopenium_identity_load_file(const char *path, nopenium_identity *out);
int nopenium_identity_load(nopenium_identity *out);

/* ---- 2. Tarayıcı & WebView Platform Kimliği Sözleşmesi -------------------- */

int nopenium_browser_policy_init(nopenium_browser_policy *policy, const nopenium_identity *id);
int nopenium_browser_policy_set_product(nopenium_browser_policy *policy, const char *product_token);
int nopenium_browser_policy_add_compat_domain(nopenium_browser_policy *policy, const char *domain);
bool nopenium_browser_policy_should_compat(const nopenium_browser_policy *policy, const char *host);

int nopenium_browser_resolve_headers(const nopenium_browser_policy *policy,
                                     const char *host,
                                     bool session_compat_linux,
                                     nopenium_browser_headers *out);
int nopenium_browser_format_http_headers(const nopenium_browser_headers *headers,
                                         char *out, size_t capacity);

int nopenium_browser_conf_format(const nopenium_browser_policy *policy,
                                 char *out, size_t capacity);
int nopenium_browser_conf_parse(const char *text, nopenium_browser_policy *policy);
int nopenium_browser_conf_load(const char *path, nopenium_browser_policy *policy);

#ifdef __cplusplus
}
#endif

#endif
