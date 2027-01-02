#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/identity.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line=%d (%s) errno=%d (%s)\n", __LINE__, #cond, errno, strerror(errno)); \
        exit(1); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    CHECK(d != NULL);
    int dfd = dirfd(d);
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        if (atoi(ent->d_name) != dfd)
            count++;
    }
    closedir(d);
    return count;
}

static void test_system_identity_and_os_release(const char *tmp_dir)
{
    /* Kilitli mimari: Nopenium = OS, NopenOS = çekirdek API katmanı */
    CHECK(strcmp(nopenium_os_name(), "Nopenium") == 0);
    CHECK(strcmp(nopenium_os_id(), "nopenium") == 0);
    CHECK(strcmp(nopenium_home_url(), "https://nopenstudio.net") == 0);
    CHECK(strcmp(nopenos_api_name(), "NopenOS") == 0);
    CHECK(nopenos_api_version() == NOPENOS_API_VERSION);
    CHECK(strcmp(nopenos_api_level(), "4.0") == 0);
    CHECK(strlen(nopenium_architecture()) > 0);

    nopenium_identity def;
    CHECK(nopenium_identity_default(&def) == 0);
    CHECK(strcmp(def.os_name, "Nopenium") == 0);
    CHECK(strcmp(def.os_id, "nopenium") == 0);
    CHECK(strcmp(def.api_name, "NopenOS") == 0);
    CHECK(def.api_providers == 20u && def.api_verbs == 273u);

    /* /etc/os-release biçimlendirme ve geri ayrıştırma */
    char formatted[1024];
    int len = nopenium_os_release_format(&def, formatted, sizeof(formatted));
    CHECK(len > 0);
    CHECK(strstr(formatted, "NAME=\"Nopenium\"\n") != NULL);
    CHECK(strstr(formatted, "ID=nopenium\n") != NULL);
    CHECK(strstr(formatted, "PRETTY_NAME=\"Nopenium ") != NULL);
    CHECK(strstr(formatted, "HOME_URL=\"https://nopenstudio.net\"\n") != NULL);
    CHECK(strstr(formatted, "NOPEN_API_NAME=\"NopenOS\"\n") != NULL);
    CHECK(strstr(formatted, "NOPEN_API_PROVIDERS=20\n") != NULL);
    CHECK(strstr(formatted, "NOPEN_API_VERBS=273\n") != NULL);

    nopenium_identity parsed;
    CHECK(nopenium_os_release_parse(formatted, &parsed) == 0);
    CHECK(strcmp(parsed.os_name, "Nopenium") == 0);
    CHECK(strcmp(parsed.os_id, "nopenium") == 0);
    CHECK(strcmp(parsed.os_version, def.os_version) == 0);
    CHECK(strcmp(parsed.pretty_name, def.pretty_name) == 0);
    CHECK(strcmp(parsed.home_url, "https://nopenstudio.net") == 0);
    CHECK(strcmp(parsed.api_name, "NopenOS") == 0);
    CHECK(parsed.api_abi_version == 1u && parsed.api_providers == 20u && parsed.api_verbs == 273u);

    /* Diskten okuma doğrulaması */
    char path[256];
    snprintf(path, sizeof(path), "%s/os-release", tmp_dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0 && write(fd, formatted, (size_t)len) == (ssize_t)len);
    close(fd);
    nopenium_identity loaded;
    CHECK(nopenium_identity_load_file(path, &loaded) == 0);
    CHECK(strcmp(loaded.os_name, "Nopenium") == 0 && strcmp(loaded.api_name, "NopenOS") == 0);
    unlink(path);

    /* Eksik zorunlu alan ve enjeksiyon/kontrol karakteri reddi */
    CHECK(nopenium_os_release_parse("NAME=\"Nopenium\"\nID=nopenium\n", &parsed) == -EBADMSG);
    CHECK(nopenium_os_release_parse("NAME=\"Nopenium\"\r\nID=nopenium\nNOPEN_API_NAME=\"NopenOS\"\n", &parsed) == -EINVAL);
    CHECK(nopenium_os_release_parse("NAME=\"Nopenium$(id)\"\nID=nopenium\nNOPEN_API_NAME=\"NopenOS\"\n", &parsed) == -EINVAL);
    CHECK(nopenium_os_release_parse("NAME=\"Nopenium\"\nID=Bad_ID!\nNOPEN_API_NAME=\"NopenOS\"\n", &parsed) == -EINVAL);

    nopenium_identity bad = def;
    snprintf(bad.os_name, sizeof(bad.os_name), "Nopenium\nEVIL=1");
    CHECK(nopenium_os_release_format(&bad, formatted, sizeof(formatted)) == -EINVAL);
    puts("PASS OS_RELEASE_IDENTITY (NAME=Nopenium, ID=nopenium, NOPEN_API_NAME=NopenOS, injection=EINVAL)");
}

static void test_browser_platform_identity(const char *tmp_dir)
{
    nopenium_identity id;
    CHECK(nopenium_identity_default(&id) == 0);
    snprintf(id.os_version, sizeof(id.os_version), "0.1.0");
    snprintf(id.architecture, sizeof(id.architecture), "x86_64");

    nopenium_browser_policy policy;
    CHECK(nopenium_browser_policy_init(&policy, &id) == 0);
    CHECK(nopenium_browser_policy_add_compat_domain(&policy, "banka.example.com") == 0);
    CHECK(nopenium_browser_policy_add_compat_domain(&policy, "odeme.example.org") == 0);

    /* 1. Varsayılan mod: Client Hints "Nopenium" + Linux köklü Nopenium UA (x86_64) */
    nopenium_browser_headers hdr;
    CHECK(nopenium_browser_resolve_headers(&policy, "nopenstudio.net", false, &hdr) == 0);
    CHECK(!hdr.using_compat_linux);
    CHECK(strcmp(hdr.sec_ch_ua_platform, "\"Nopenium\"") == 0);
    CHECK(strcmp(hdr.sec_ch_ua_platform_version, "\"0.1.0\"") == 0);
    CHECK(strcmp(hdr.js_navigator_platform, "Nopenium") == 0);
    CHECK(strncmp(hdr.user_agent, "Mozilla/5.0 (Linux; Nopenium 0.1.0; x86_64) ", 44) == 0);

    char http_buf[512];
    CHECK(nopenium_browser_format_http_headers(&hdr, http_buf, sizeof(http_buf)) > 0);
    CHECK(strstr(http_buf, "Sec-CH-UA-Platform: \"Nopenium\"\n") != NULL);
    CHECK(strstr(http_buf, "Sec-CH-UA-Platform-Version: \"0.1.0\"\n") != NULL);
    CHECK(strstr(http_buf, "User-Agent: Mozilla/5.0 (Linux; Nopenium 0.1.0; x86_64) ") != NULL);

    /* 2. Dinamik mimari: aarch64 doğrulaması */
    snprintf(policy.architecture, sizeof(policy.architecture), "aarch64");
    CHECK(nopenium_browser_resolve_headers(&policy, "nopenstudio.net", false, &hdr) == 0);
    CHECK(strncmp(hdr.user_agent, "Mozilla/5.0 (Linux; Nopenium 0.1.0; aarch64) ", 45) == 0);
    snprintf(policy.architecture, sizeof(policy.architecture), "x86_64");

    /* 3. Alan adı bazlı compat_linux geri dönüşü (alt alan adı dahil) */
    CHECK(nopenium_browser_resolve_headers(&policy, "giris.banka.example.com", false, &hdr) == 0);
    CHECK(hdr.using_compat_linux);
    CHECK(strcmp(hdr.sec_ch_ua_platform, "\"Linux\"") == 0);
    CHECK(strcmp(hdr.sec_ch_ua_platform_version, "\"\"") == 0);
    CHECK(strcmp(hdr.js_navigator_platform, "Linux") == 0);
    CHECK(strncmp(hdr.user_agent, "Mozilla/5.0 (X11; Linux x86_64) ", 32) == 0);

    /* 4. Oturum bazlı compat_linux = true geri dönüşü */
    CHECK(nopenium_browser_resolve_headers(&policy, "nopenstudio.net", true, &hdr) == 0);
    CHECK(hdr.using_compat_linux);
    CHECK(strcmp(hdr.sec_ch_ua_platform, "\"Linux\"") == 0);
    CHECK(strncmp(hdr.user_agent, "Mozilla/5.0 (X11; Linux x86_64) ", 32) == 0);

    /* 5. /etc/nopenium/browser-identity.conf biçimlendirme / diskten okuma + repo şablonu */
    char conf_text[2048];
    int clen = nopenium_browser_conf_format(&policy, conf_text, sizeof(conf_text));
    CHECK(clen > 0);
    char conf_path[256];
    snprintf(conf_path, sizeof(conf_path), "%s/browser-identity.conf", tmp_dir);
    int fd = open(conf_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0444);
    CHECK(fd >= 0 && write(fd, conf_text, (size_t)clen) == (ssize_t)clen);
    close(fd);
    nopenium_browser_policy loaded;
    CHECK(nopenium_browser_conf_load(conf_path, &loaded) == 0);
    CHECK(strcmp(loaded.platform, "Nopenium") == 0 && loaded.compat_domain_count == 2u);
    CHECK(nopenium_browser_policy_should_compat(&loaded, "banka.example.com"));
    CHECK(!nopenium_browser_policy_should_compat(&loaded, "nopenstudio.net"));
    unlink(conf_path);

    /* Repo içindeki varsayılan şablon dosyasının geçerliliği */
    CHECK(nopenium_browser_conf_load("assets/browser-identity/browser-identity.conf", &loaded) == 0);
    CHECK(strcmp(loaded.platform, "Nopenium") == 0 && !loaded.compat_linux);

    /* 6. KIRMIZI TAKIM: CRLF, kontrol karakteri ve tırnak enjeksiyonu KESİN RET */
    CHECK(nopenium_browser_policy_set_product(&policy, "Chrome/131\r\nX-Evil: 1") == -EINVAL);
    CHECK(nopenium_browser_policy_set_product(&policy, "Chrome/131\x07") == -EINVAL);
    CHECK(nopenium_browser_policy_set_product(&policy, "Chrome/\"131\"") == -EINVAL);
    CHECK(nopenium_browser_policy_add_compat_domain(&policy, "evil.com\r\nX: 1") == -EINVAL);
    CHECK(nopenium_browser_policy_add_compat_domain(&policy, "bad domain") == -EINVAL);
    CHECK(nopenium_browser_resolve_headers(&policy, "evil.com\r\n", false, &hdr) == -EINVAL);
    CHECK(nopenium_browser_conf_parse("platform=Nopenium\r\ncompat_linux=false\n", &loaded) == -EINVAL);
    CHECK(nopenium_browser_conf_parse("platform=Nopenium\"Evil\n", &loaded) == -EINVAL);

    nopenium_browser_policy bad_pol = policy;
    snprintf(bad_pol.platform_version, sizeof(bad_pol.platform_version), "0.1\r\nX:1");
    CHECK(nopenium_browser_resolve_headers(&bad_pol, "nopenstudio.net", false, &hdr) == -EINVAL);
    puts("RED/PASS BROWSER_IDENTITY (Sec-CH-UA-Platform=Nopenium, UA=Linux; Nopenium, compat_linux=Linux, CRLF/ctrl=EINVAL)");
}

int main(void)
{
    int fds_before = count_open_fds();
    char tmp[] = "/tmp/nopenium-id-test-XXXXXX";
    CHECK(mkdtemp(tmp) != NULL);

    test_system_identity_and_os_release(tmp);
    test_browser_platform_identity(tmp);

    rmdir(tmp);
    int fds_after = count_open_fds();
    CHECK(fds_before == fds_after);
    printf("PASS NOPENIUM-ID-001 all checks fds_before=%d fds_after=%d\n", fds_before, fds_after);
    return 0;
}
