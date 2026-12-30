#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/perm.h"
#include "nopenos/files.h"
#include "nopenos/roots.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif

#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

#if defined(__x86_64__)
#define MAGMA_PERM_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define MAGMA_PERM_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

static const struct {
    uint32_t bit;
    const char *name;
} perm_names[8] = {
    {PERM_GIR,        "gir"},
    {PERM_LISTELE,    "listele"},
    {PERM_OKU,        "oku"},
    {PERM_SATIR_EKLE, "satir_ekle"},
    {PERM_DEGISTIR,   "degistir"},
    {PERM_DIZIN_AC,   "dizin_ac"},
    {PERM_DOSYA_AC,   "dosya_ac"},
    {PERM_MUDAHALE,   "mudahale"}
};

/* ---- Yardımcılar: ad/yol doğrulama ve maske metni ------------------------- */

static int valid_ident(const char *s, size_t max_len)
{
    if (!s || !*s)
        return 0;
    size_t len = strlen(s);
    if (len >= max_len)
        return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || c == '|' || c == '=' || c == '\n' || c == '\r' || c == '/')
            return 0;
    }
    return 1;
}

static int normalize_path(const char *raw, char out[MAGMA_PERM_PATH])
{
    if (!raw || !*raw)
        return -EINVAL;
    size_t len = strlen(raw);
    if (len >= MAGMA_PERM_PATH)
        return -ENAMETOOLONG;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20 || c == 0x7f || c == '|' || c == '\n' || c == '\r')
            return -EINVAL;
    }
    while (len > 1 && raw[len - 1] == '/')
        --len;
    if (len == 1 && raw[0] == '/') {
        out[0] = '/';
        out[1] = 0;
        return 0;
    }
    /* Bileşenlerde '.', '..', veya çift '/' yasaktır. */
    size_t pos = raw[0] == '/' ? 1 : 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && raw[pos] != '/')
            ++pos;
        size_t part = pos - start;
        if (!part || (part == 1 && raw[start] == '.') ||
            (part == 2 && raw[start] == '.' && raw[start + 1] == '.'))
            return -EACCES;
        if (pos < len && raw[pos] == '/')
            ++pos;
    }
    memcpy(out, raw, len);
    out[len] = 0;
    return 0;
}

int magma_perm_format_mask(uint32_t mask, char *out, size_t capacity)
{
    if (!out || capacity < 4)
        return -EINVAL;
    mask &= PERM_TUMU;
    if (!mask) {
        snprintf(out, capacity, "yok");
        return 3;
    }
    size_t used = 0;
    out[0] = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (!(mask & perm_names[i].bit))
            continue;
        int n = snprintf(out + used, capacity - used, "%s%s", used ? "," : "", perm_names[i].name);
        if (n < 0 || used + (size_t)n >= capacity)
            return -ENOSPC;
        used += (size_t)n;
    }
    return (int)used;
}

int magma_perm_parse_mask(const char *text, uint32_t *out_mask)
{
    if (!text || !out_mask)
        return -EINVAL;
    *out_mask = PERM_YOK;
    if (!*text || !strcmp(text, "yok") || !strcmp(text, "0"))
        return 0;
    uint32_t mask = 0;
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            ++p;
        if (!*p)
            break;
        const char *end = p;
        while (*end && *end != ',' && *end != ' ' && *end != '\t' && *end != '\n' && *end != '\r')
            ++end;
        size_t len = (size_t)(end - p);
        int matched = 0;
        for (unsigned i = 0; i < 8; ++i) {
            if (strlen(perm_names[i].name) == len && !memcmp(p, perm_names[i].name, len)) {
                mask |= perm_names[i].bit;
                matched = 1;
                break;
            }
        }
        if (!matched)
            return -EINVAL;
        p = end;
    }
    *out_mask = mask;
    return 0;
}

/* ---- Grup şablonları, Kaptan kurtarma ve etkin izin ----------------------- */

static magma_perm_group *find_group(magma_perm_store *store, const char *name)
{
    for (uint32_t i = 0; i < store->group_count; ++i)
        if (!strcmp(store->groups[i].name, name))
            return &store->groups[i];
    return NULL;
}

static const magma_perm_group *cfind_group(const magma_perm_store *store, const char *name)
{
    for (uint32_t i = 0; i < store->group_count; ++i)
        if (!strcmp(store->groups[i].name, name))
            return &store->groups[i];
    return NULL;
}

static magma_perm_app *find_app(magma_perm_store *store, const char *name)
{
    for (uint32_t i = 0; i < store->app_count; ++i)
        if (!strcmp(store->apps[i].name, name))
            return &store->apps[i];
    return NULL;
}

static const magma_perm_app *cfind_app(const magma_perm_store *store, const char *name)
{
    for (uint32_t i = 0; i < store->app_count; ++i)
        if (!strcmp(store->apps[i].name, name))
            return &store->apps[i];
    return NULL;
}

static int set_rule_in_list(magma_perm_rule *rules, uint32_t *count, const char *path, uint32_t mask)
{
    char norm[MAGMA_PERM_PATH];
    int rc = normalize_path(path, norm);
    if (rc < 0)
        return rc;
    mask &= PERM_TUMU;
    for (uint32_t i = 0; i < *count; ++i) {
        if (!strcmp(rules[i].path, norm)) {
            rules[i].mask = mask;
            return 0;
        }
    }
    if (*count >= MAGMA_PERM_MAX_RULES)
        return -ENOSPC;
    snprintf(rules[*count].path, sizeof(rules[*count].path), "%s", norm);
    rules[*count].mask = mask;
    ++(*count);
    return 0;
}

static bool is_under_data_root(const magma_perm_store *store, const char *norm_path)
{
    if (!strcmp(norm_path, "/"))
        return true;
    if (!store->data_root[0])
        return false;
    size_t rlen = strlen(store->data_root);
    return !strcmp(norm_path, store->data_root) ||
           (strncmp(norm_path, store->data_root, rlen) == 0 && norm_path[rlen] == '/');
}

void magma_perm_kaptan_recover(magma_perm_store *store)
{
    if (!store)
        return;
    magma_perm_group *k = find_group(store, "Kaptan");
    if (!k) {
        if (store->group_count >= MAGMA_PERM_MAX_GROUPS)
            store->group_count = MAGMA_PERM_MAX_GROUPS - 1;
        k = &store->groups[store->group_count++];
        memset(k, 0, sizeof(*k));
        snprintf(k->name, sizeof(k->name), "Kaptan");
    }
    k->builtin = 1;
    k->rule_count = 0;
    (void)set_rule_in_list(k->rules, &k->rule_count, "/", PERM_TUMU);
    if (store->data_root[0] && strcmp(store->data_root, "/") != 0)
        (void)set_rule_in_list(k->rules, &k->rule_count, store->data_root, PERM_TUMU);
}

void magma_perm_store_init(magma_perm_store *store, const char *data_root)
{
    if (!store)
        return;
    memset(store, 0, sizeof(*store));
    const char *root = (data_root && *data_root) ? data_root : KABUK_ROOT;
    if (normalize_path(root, store->data_root) < 0)
        snprintf(store->data_root, sizeof(store->data_root), "%s", KABUK_ROOT);

    /* 4 yerleşik grup şablonu: Kaptan, Standart, Cocuk, Misafir (Varsayılan Ret üstüne). */
    magma_perm_kaptan_recover(store);

    (void)magma_perm_group_upsert(store, "Standart", true);
    (void)magma_perm_group_set_rule(store, "Standart", "Kullanicilar/user-2100", PERM_TUMU);
    (void)magma_perm_group_set_rule(store, "Standart", "Ortak", PERM_GIR | PERM_LISTELE | PERM_OKU);

    (void)magma_perm_group_upsert(store, "Cocuk", true);
    (void)magma_perm_group_set_rule(store, "Cocuk", "Kullanicilar/user-2100/Belgeler",
                                    PERM_GIR | PERM_LISTELE | PERM_OKU);
    (void)magma_perm_group_set_rule(store, "Cocuk", "Ortak", PERM_GIR | PERM_LISTELE | PERM_OKU);

    (void)magma_perm_group_upsert(store, "Misafir", true);
    (void)magma_perm_group_set_rule(store, "Misafir", "Ortak", PERM_GIR | PERM_LISTELE | PERM_OKU);
}

int magma_perm_group_upsert(magma_perm_store *store, const char *group_name, bool builtin)
{
    if (!store || !valid_ident(group_name, MAGMA_PERM_NAME))
        return -EINVAL;
    magma_perm_group *g = find_group(store, group_name);
    if (g) {
        if (builtin)
            g->builtin = 1;
        return 0;
    }
    if (store->group_count >= MAGMA_PERM_MAX_GROUPS)
        return -ENOSPC;
    g = &store->groups[store->group_count++];
    memset(g, 0, sizeof(*g));
    snprintf(g->name, sizeof(g->name), "%s", group_name);
    g->builtin = builtin ? 1u : 0u;
    return 0;
}

int magma_perm_group_set_rule(magma_perm_store *store, const char *group_name, const char *path, uint32_t mask)
{
    if (!store || !valid_ident(group_name, MAGMA_PERM_NAME))
        return -EINVAL;
    char norm[MAGMA_PERM_PATH];
    int rc = normalize_path(path, norm);
    if (rc < 0)
        return rc;
    /* Kaptan'ın NOPEN_DATA veya '/' üzerindeki yönetim yetkisi hiçbir kuralla kısıtlanamaz. */
    if (!strcmp(group_name, "Kaptan") && (mask & PERM_TUMU) != PERM_TUMU &&
        (is_under_data_root(store, norm) || norm[0] != '/'))
        return -EPERM;
    rc = magma_perm_group_upsert(store, group_name, false);
    if (rc < 0)
        return rc;
    magma_perm_group *g = find_group(store, group_name);
    return g ? set_rule_in_list(g->rules, &g->rule_count, norm, mask) : -ENOENT;
}

int magma_perm_group_delete(magma_perm_store *store, const char *group_name)
{
    if (!store || !valid_ident(group_name, MAGMA_PERM_NAME))
        return -EINVAL;
    for (uint32_t i = 0; i < store->group_count; ++i) {
        if (!strcmp(store->groups[i].name, group_name)) {
            if (store->groups[i].builtin)
                return -EPERM;
            for (uint32_t j = i + 1; j < store->group_count; ++j)
                store->groups[j - 1] = store->groups[j];
            --store->group_count;
            memset(&store->groups[store->group_count], 0, sizeof(store->groups[0]));
            return 0;
        }
    }
    return -ENOENT;
}

int magma_perm_app_set_group(magma_perm_store *store, const char *app_name, const char *group_name)
{
    if (!store || !valid_ident(app_name, MAGMA_PERM_NAME) || !valid_ident(group_name, MAGMA_PERM_NAME))
        return -EINVAL;
    if (!cfind_group(store, group_name))
        return -ENOENT;
    magma_perm_app *app = find_app(store, app_name);
    if (!app) {
        if (store->app_count >= MAGMA_PERM_MAX_APPS)
            return -ENOSPC;
        app = &store->apps[store->app_count++];
        memset(app, 0, sizeof(*app));
        snprintf(app->name, sizeof(app->name), "%s", app_name);
    }
    snprintf(app->group, sizeof(app->group), "%s", group_name);
    return 0;
}

int magma_perm_app_set_override(magma_perm_store *store, const char *app_name, const char *path, uint32_t mask)
{
    if (!store || !valid_ident(app_name, MAGMA_PERM_NAME))
        return -EINVAL;
    magma_perm_app *app = find_app(store, app_name);
    if (!app) {
        int rc = magma_perm_app_set_group(store, app_name, "Misafir");
        if (rc < 0)
            return rc;
        app = find_app(store, app_name);
    }
    return app ? set_rule_in_list(app->overrides, &app->override_count, path, mask) : -ENOENT;
}

static bool prefix_matches(const char *rule_path, const char *target_path)
{
    if (!strcmp(rule_path, "/"))
        return true;
    size_t rlen = strlen(rule_path);
    if (!strcmp(rule_path, target_path))
        return true;
    return strncmp(target_path, rule_path, rlen) == 0 && target_path[rlen] == '/';
}

static uint32_t lookup_rules(const magma_perm_store *store, const magma_perm_rule *rules,
                             uint32_t count, const char *norm_path)
{
    /* Hem tam yola hem de data_root altı göreli yola en derin önek eşleşmesi. */
    const char *rel = NULL;
    if (store->data_root[0]) {
        size_t dlen = strlen(store->data_root);
        if (strncmp(norm_path, store->data_root, dlen) == 0 && norm_path[dlen] == '/')
            rel = norm_path + dlen + 1;
    }
    int best_score = -1;
    uint32_t best_mask = PERM_YOK;
    for (uint32_t i = 0; i < count; ++i) {
        const char *rp = rules[i].path;
        if (prefix_matches(rp, norm_path)) {
            int score = (int)strlen(rp) + 1000;
            if (!strcmp(rp, "/"))
                score = 1;
            if (score > best_score) {
                best_score = score;
                best_mask = rules[i].mask;
            }
        }
        if (rel && rp[0] != '/' && prefix_matches(rp, rel)) {
            int score = (int)strlen(rp) + 500;
            if (score > best_score) {
                best_score = score;
                best_mask = rules[i].mask;
            }
        }
    }
    return best_mask;
}

uint32_t magma_perm_effective(const magma_perm_store *store, const char *app_name,
                              const char *path, uint32_t requested_mask)
{
    if (!store || !app_name || !path)
        return PERM_YOK;
    char norm[MAGMA_PERM_PATH];
    if (normalize_path(path, norm) < 0)
        return PERM_YOK;
    requested_mask &= PERM_TUMU;
    if (!requested_mask)
        return PERM_YOK;

    const magma_perm_app *app = cfind_app(store, app_name);
    const char *group_name = app ? app->group : (!strcmp(app_name, "Kaptan") ? "Kaptan" : NULL);

    /* Kaptan mutlak sahipligi: NOPEN_DATA üzerinde hiçbir kural Kaptan'ı kilitleyemez. */
    if (group_name && !strcmp(group_name, "Kaptan") && (is_under_data_root(store, norm) || norm[0] != '/'))
        return requested_mask & PERM_TUMU;

    uint32_t group_mask = PERM_YOK;
    if (group_name) {
        const magma_perm_group *grp = cfind_group(store, group_name);
        if (grp)
            group_mask = lookup_rules(store, grp->rules, grp->rule_count, norm);
    }
    uint32_t override_mask = app ? lookup_rules(store, app->overrides, app->override_count, norm) : PERM_YOK;
    return requested_mask & (group_mask | override_mask);
}

int magma_perm_effective_rules(const magma_perm_store *store, const char *app_name,
                               const magma_perm_rule *requests, size_t request_count,
                               magma_perm_rule *out_rules, size_t capacity, size_t *out_count)
{
    if (!store || !app_name || !requests || !out_rules || !out_count)
        return -EINVAL;
    *out_count = 0;
    for (size_t i = 0; i < request_count; ++i) {
        char norm[MAGMA_PERM_PATH];
        int rc = normalize_path(requests[i].path, norm);
        if (rc < 0)
            return rc;
        uint32_t eff = magma_perm_effective(store, app_name, norm, requests[i].mask);
        if (!eff)
            continue;
        if (*out_count >= capacity)
            return -ENOSPC;
        snprintf(out_rules[*out_count].path, sizeof(out_rules[*out_count].path), "%s", norm);
        out_rules[*out_count].mask = eff;
        ++(*out_count);
    }
    return 0;
}

/* ---- Atomik insan tarafından okunabilir kalıcı saklama -------------------- */

static int write_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        sent += (size_t)n;
    }
    return 0;
}

int magma_perm_store_save(const magma_perm_store *store, const char *file_path)
{
    if (!store || !file_path || !*file_path)
        return -EINVAL;
    char dir[MAGMA_PERM_PATH + 32], tmp[MAGMA_PERM_PATH + 64];
    const char *slash = strrchr(file_path, '/');
    if (slash) {
        size_t dlen = slash == file_path ? 1 : (size_t)(slash - file_path);
        if (dlen >= sizeof(dir))
            return -ENAMETOOLONG;
        memcpy(dir, file_path, dlen);
        dir[dlen] = 0;
    } else {
        snprintf(dir, sizeof(dir), ".");
    }
    int n = snprintf(tmp, sizeof(tmp), "%s/.izinler.tmp.%ld", dir, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -ENAMETOOLONG;

    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -errno;

    char line[512];
    int rc = write_all(fd, "# NopenOS SIPAHI-PERM-001 İzin Kuralları (Varsayılan Ret)\nsurum=1\n",
                       strlen("# NopenOS SIPAHI-PERM-001 İzin Kuralları (Varsayılan Ret)\nsurum=1\n"));
    if (!rc) {
        int m = snprintf(line, sizeof(line), "kok=%s\n", store->data_root);
        rc = (m > 0 && (size_t)m < sizeof(line)) ? write_all(fd, line, (size_t)m) : -ENOSPC;
    }
    for (uint32_t i = 0; !rc && i < store->group_count; ++i) {
        const magma_perm_group *g = &store->groups[i];
        if (!g->rule_count) {
            int m = snprintf(line, sizeof(line), "grup=%s|%s\n", g->name, g->builtin ? "yerlesik" : "ozel");
            rc = (m > 0 && (size_t)m < sizeof(line)) ? write_all(fd, line, (size_t)m) : -ENOSPC;
        }
        for (uint32_t r = 0; !rc && r < g->rule_count; ++r) {
            char mask_str[128];
            if (magma_perm_format_mask(g->rules[r].mask, mask_str, sizeof(mask_str)) < 0) {
                rc = -EINVAL;
                break;
            }
            int m = snprintf(line, sizeof(line), "grup=%s|%s|%s|%s\n",
                             g->name, g->builtin ? "yerlesik" : "ozel", g->rules[r].path, mask_str);
            rc = (m > 0 && (size_t)m < sizeof(line)) ? write_all(fd, line, (size_t)m) : -ENOSPC;
        }
    }
    for (uint32_t i = 0; !rc && i < store->app_count; ++i) {
        const magma_perm_app *a = &store->apps[i];
        int m = snprintf(line, sizeof(line), "uygulama=%s|%s\n", a->name, a->group);
        rc = (m > 0 && (size_t)m < sizeof(line)) ? write_all(fd, line, (size_t)m) : -ENOSPC;
        for (uint32_t r = 0; !rc && r < a->override_count; ++r) {
            char mask_str[128];
            if (magma_perm_format_mask(a->overrides[r].mask, mask_str, sizeof(mask_str)) < 0) {
                rc = -EINVAL;
                break;
            }
            m = snprintf(line, sizeof(line), "ozel=%s|%s|%s\n", a->name, a->overrides[r].path, mask_str);
            rc = (m > 0 && (size_t)m < sizeof(line)) ? write_all(fd, line, (size_t)m) : -ENOSPC;
        }
    }
    if (!rc && fsync(fd) < 0)
        rc = -errno;
    if (close(fd) < 0 && !rc)
        rc = -errno;
    if (!rc && rename(tmp, file_path) < 0)
        rc = -errno;
    if (rc) {
        unlink(tmp);
        return rc;
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return 0;
}

int magma_perm_store_load(magma_perm_store *store, const char *file_path)
{
    if (!store || !file_path || !*file_path)
        return -EINVAL;
    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    FILE *f = fdopen(fd, "r");
    if (!f) {
        int err = -errno;
        close(fd);
        return err;
    }
    char saved_root[MAGMA_PERM_PATH];
    snprintf(saved_root, sizeof(saved_root), "%s", store->data_root[0] ? store->data_root : KABUK_ROOT);
    magma_perm_store fresh;
    memset(&fresh, 0, sizeof(fresh));
    snprintf(fresh.data_root, sizeof(fresh.data_root), "%s", saved_root);

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = 0;
        if (!len || line[0] == '#')
            continue;
        if (!strncmp(line, "kok=", 4)) {
            char norm[MAGMA_PERM_PATH];
            if (normalize_path(line + 4, norm) == 0)
                snprintf(fresh.data_root, sizeof(fresh.data_root), "%s", norm);
        } else if (!strncmp(line, "grup=", 5)) {
            char *p = line + 5;
            char *s1 = strchr(p, '|');
            if (!s1)
                continue;
            *s1++ = 0;
            char *s2 = strchr(s1, '|');
            if (!s2) {
                (void)magma_perm_group_upsert(&fresh, p, !strcmp(s1, "yerlesik"));
                continue;
            }
            *s2++ = 0;
            char *s3 = strchr(s2, '|');
            if (!s3)
                continue;
            *s3++ = 0;
            uint32_t mask = 0;
            if (magma_perm_parse_mask(s3, &mask) == 0) {
                (void)magma_perm_group_upsert(&fresh, p, !strcmp(s1, "yerlesik"));
                (void)magma_perm_group_set_rule(&fresh, p, s2, mask);
            }
        } else if (!strncmp(line, "uygulama=", 9)) {
            char *p = line + 9;
            char *s1 = strchr(p, '|');
            if (!s1)
                continue;
            *s1++ = 0;
            (void)magma_perm_app_set_group(&fresh, p, s1);
        } else if (!strncmp(line, "ozel=", 5)) {
            char *p = line + 5;
            char *s1 = strchr(p, '|');
            if (!s1)
                continue;
            *s1++ = 0;
            char *s2 = strchr(s1, '|');
            if (!s2)
                continue;
            *s2++ = 0;
            uint32_t mask = 0;
            if (magma_perm_parse_mask(s2, &mask) == 0)
                (void)magma_perm_app_set_override(&fresh, p, s1, mask);
        }
    }
    fclose(f);
    /* Yerleşik gruplar ve Kaptan mutlak yetkisi bozulmuş dosyaya karşı her zaman korunur. */
    magma_perm_kaptan_recover(&fresh);
    (void)magma_perm_group_upsert(&fresh, "Standart", true);
    (void)magma_perm_group_upsert(&fresh, "Cocuk", true);
    (void)magma_perm_group_upsert(&fresh, "Misafir", true);
    *store = fresh;
    return 0;
}

/* ---- Canlı Denetim Günlüğü ------------------------------------------------ */

void magma_perm_audit_record(magma_perm_store *store, const char *app, const char *path,
                             uint32_t requested_mask, uint32_t effective_mask, int32_t error,
                             uid_t uid, pid_t pid, const char *reason)
{
    if (!store)
        return;
    magma_perm_audit_entry *e = &store->audit[store->audit_head % MAGMA_PERM_AUDIT_MAX];
    memset(e, 0, sizeof(*e));
    e->timestamp = (uint64_t)time(NULL);
    e->requested_mask = requested_mask & PERM_TUMU;
    e->effective_mask = effective_mask & PERM_TUMU;
    e->error = error;
    e->uid = uid;
    e->pid = pid;
    snprintf(e->app, sizeof(e->app), "%s", app ? app : "");
    snprintf(e->path, sizeof(e->path), "%s", path ? path : "");
    snprintf(e->reason, sizeof(e->reason), "%s", reason ? reason : "");
    store->audit_head = (store->audit_head + 1u) % MAGMA_PERM_AUDIT_MAX;
    if (store->audit_count < MAGMA_PERM_AUDIT_MAX)
        ++store->audit_count;
}

/* ---- Çekirdek Zorlaması: Landlock LSM + O_APPEND + seccomp-bpf ------------ */

int magma_perm_landlock_abi(void)
{
    long abi = syscall(SYS_landlock_create_ruleset, NULL, (size_t)0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        return -errno;
    return (int)abi;
}

uint64_t magma_perm_landlock_handled(int abi)
{
    if (abi < 1)
        return 0;
    uint64_t handled = LANDLOCK_ACCESS_FS_READ_DIR |
                       LANDLOCK_ACCESS_FS_READ_FILE |
                       LANDLOCK_ACCESS_FS_WRITE_FILE |
                       LANDLOCK_ACCESS_FS_REMOVE_DIR |
                       LANDLOCK_ACCESS_FS_REMOVE_FILE |
                       LANDLOCK_ACCESS_FS_MAKE_DIR |
                       LANDLOCK_ACCESS_FS_MAKE_REG |
                       LANDLOCK_ACCESS_FS_MAKE_SYM |
                       LANDLOCK_ACCESS_FS_MAKE_CHAR |
                       LANDLOCK_ACCESS_FS_MAKE_FIFO |
                       LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                       LANDLOCK_ACCESS_FS_MAKE_SOCK;
    if (abi >= 2)
        handled |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3)
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    return handled;
}

uint64_t magma_perm_mask_to_landlock(uint32_t perm_mask, int abi, bool is_dir)
{
    if (abi < 1)
        return 0;
    uint64_t access = 0;
    /* PERM_GIR: üst dizini listelemeden geçiş -> READ_DIR verilmez. */
    if (perm_mask & PERM_LISTELE)
        access |= LANDLOCK_ACCESS_FS_READ_DIR;
    if (perm_mask & PERM_OKU)
        access |= LANDLOCK_ACCESS_FS_READ_FILE;
    /* PERM_SATIR_EKLE: Landlock WRITE_FILE vermez; yalnızca O_APPEND SCM_RIGHTS + seccomp ile zorlanır. */
    if (perm_mask & PERM_DEGISTIR) {
        access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
        if (abi >= 3)
            access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if (perm_mask & PERM_DIZIN_AC)
        access |= LANDLOCK_ACCESS_FS_MAKE_DIR;
    if (perm_mask & PERM_DOSYA_AC)
        access |= LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_WRITE_FILE;
    if (perm_mask & PERM_MUDAHALE) {
        access |= LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                  LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR;
        if (abi >= 2)
            access |= LANDLOCK_ACCESS_FS_REFER;
    }
    if (!is_dir) {
        uint64_t file_only = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
        if (abi >= 3)
            file_only |= LANDLOCK_ACCESS_FS_TRUNCATE;
        access &= file_only;
    }
    return access & magma_perm_landlock_handled(abi);
}

int magma_perm_install_append_seccomp(void)
{
#ifndef MAGMA_PERM_AUDIT_ARCH
    return -EOPNOTSUPP;
#else
#define LOAD_WORD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define DENY_EACCES BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES)
    static const struct sock_filter filter_code[] = {
        LOAD_WORD(arch),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MAGMA_PERM_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        LOAD_WORD(nr),
#ifdef __x86_64__
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000u, 0, 1),
        DENY_EACCES,
#endif
        /* ftruncate / truncate / fallocate: mevcut içeriği kısaltma veya delme kesin yasak. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ftruncate, 0, 1),
        DENY_EACCES,
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_truncate, 0, 1),
        DENY_EACCES,
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fallocate, 0, 1),
        DENY_EACCES,
        /* fcntl(fd, F_SETFL, flags): O_APPEND bayrağı kaldırılamaz. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fcntl, 0, 5),
        LOAD_WORD(args[1]),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_SETFL, 0, 3),
        LOAD_WORD(args[2]),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_APPEND, 1, 0),
        DENY_EACCES,
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
#undef DENY_EACCES
#undef LOAD_WORD
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter_code) / sizeof(*filter_code)),
        .filter = (struct sock_filter *)filter_code
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
        return -errno;
    return 0;
#endif
}

int magma_perm_open_append_fd(const char *root_dir, const char *relative_path)
{
    if (!root_dir || !*root_dir || !relative_path || !*relative_path)
        return -EINVAL;
    int rc = magma_files_path_check(relative_path);
    if (rc < 0)
        return rc;
    int root_fd = open(root_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0)
        return -errno;

    const char *slash = strrchr(relative_path, '/');
    int parent_fd;
    const char *leaf;
    if (slash) {
        char parent_rel[MAGMA_FILES_PATH];
        size_t plen = (size_t)(slash - relative_path);
        if (plen >= sizeof(parent_rel)) {
            close(root_fd);
            return -ENAMETOOLONG;
        }
        memcpy(parent_rel, relative_path, plen);
        parent_rel[plen] = 0;
        parent_fd = magma_files_open_dir(root_fd, parent_rel);
        leaf = slash + 1;
    } else {
        parent_fd = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
        if (parent_fd < 0)
            parent_fd = -errno;
        leaf = relative_path;
    }
    close(root_fd);
    if (parent_fd < 0)
        return parent_fd;

    int fd = openat(parent_fd, leaf, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(parent_fd);
    if (fd < 0)
        return -saved;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        saved = fstat(fd, &st) < 0 ? errno : EPERM;
        close(fd);
        return -saved;
    }
    return fd;
}

int magma_perm_send_fd(int sock, const void *buf, size_t len, int fd)
{
    struct iovec iov = {.iov_base = (void *)buf, .iov_len = len};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } control;
    memset(&control, 0, sizeof(control));
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (fd >= 0) {
        msg.msg_control = control.buf;
        msg.msg_controllen = sizeof(control.buf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    }
    ssize_t sent;
    do {
        sent = sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)len ? 0 : sent < 0 ? -errno : -EIO;
}

int magma_perm_recv_fd(int sock, void *buf, size_t len, int *out_fd)
{
    if (out_fd)
        *out_fd = -1;
    struct iovec iov = {.iov_base = buf, .iov_len = len};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } control;
    memset(&control, 0, sizeof(control));
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = control.buf,
        .msg_controllen = sizeof(control.buf)
    };
    ssize_t got;
    do {
        got = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    } while (got < 0 && errno == EINTR);
    if (got < 0)
        return -errno;
    if ((size_t)got != len || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c))
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                int count = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
                int *fds = (int *)CMSG_DATA(c);
                for (int i = 0; i < count; ++i)
                    close(fds[i]);
            }
        return -EPROTO;
    }
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
            c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int received = -1;
            memcpy(&received, CMSG_DATA(c), sizeof(int));
            if (out_fd && *out_fd < 0)
                *out_fd = received;
            else if (received >= 0)
                close(received);
        }
    }
    return 0;
}

static int add_landlock_path(int ruleset_fd, const char *path, uint32_t perm_mask, int abi)
{
    int path_fd = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (path_fd < 0)
        return -errno;
    struct stat st;
    if (fstat(path_fd, &st) < 0) {
        int err = -errno;
        close(path_fd);
        return err;
    }
    uint64_t allowed = magma_perm_mask_to_landlock(perm_mask, abi, S_ISDIR(st.st_mode));
    int rc = 0;
    if (allowed) {
        struct landlock_path_beneath_attr attr = {
            .allowed_access = allowed,
            .parent_fd = path_fd
        };
        if (syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &attr, 0) < 0)
            rc = -errno;
    }
    close(path_fd);
    return rc;
}

int magma_perm_apply_landlock(const magma_perm_rule *rules, size_t count,
                              const magma_perm_enforce_opts *opts)
{
    bool need_append_seccomp = opts && opts->install_append_seccomp;
    for (size_t i = 0; !need_append_seccomp && i < count; ++i)
        if ((rules[i].mask & PERM_SATIR_EKLE) && !(rules[i].mask & PERM_DEGISTIR))
            need_append_seccomp = true;

    int abi = magma_perm_landlock_abi();
    if (abi < 1) {
        if (need_append_seccomp) {
            int sec = magma_perm_install_append_seccomp();
            if (sec < 0)
                return sec;
        }
        return (opts && opts->require_landlock) ? (abi < 0 ? abi : -EOPNOTSUPP) : abi;
    }

    struct landlock_ruleset_attr attr = {
        .handled_access_fs = magma_perm_landlock_handled(abi)
    };
    int ruleset_fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset_fd < 0)
        return -errno;

    int rc = 0;
    for (size_t i = 0; !rc && i < count; ++i) {
        if (!rules[i].path[0] || !rules[i].mask)
            continue;
        rc = add_landlock_path(ruleset_fd, rules[i].path, rules[i].mask, abi);
    }
    if (!rc && opts && opts->extra_readonly_paths) {
        for (size_t i = 0; !rc && i < opts->extra_readonly_count; ++i) {
            if (!opts->extra_readonly_paths[i])
                continue;
            int er = add_landlock_path(ruleset_fd, opts->extra_readonly_paths[i],
                                       PERM_GIR | PERM_LISTELE | PERM_OKU, abi);
            if (er < 0 && er != -ENOENT)
                rc = er;
        }
    }
    if (!rc) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0 ||
            syscall(SYS_landlock_restrict_self, ruleset_fd, 0) < 0)
            rc = -errno;
    }
    close(ruleset_fd);
    if (rc < 0)
        return rc;
    if (need_append_seccomp) {
        rc = magma_perm_install_append_seccomp();
        if (rc < 0)
            return rc;
    }
    return abi;
}

/* ---- Yarışsız /run/nopenium/perm IPC -------------------------------------- */

static int wait_readable(int fd, int timeout_ms)
{
    struct pollfd wait = {.fd = fd, .events = POLLIN};
    int rc;
    do {
        rc = poll(&wait, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc > 0 && (wait.revents & POLLIN);
}

static bool peer_pidfd_live(int connection, int lifetime_pidfd)
{
    int peerfd = -1;
    socklen_t fd_size = sizeof(peerfd);
    if (getsockopt(connection, SOL_SOCKET, SO_PEERPIDFD, &peerfd, &fd_size) < 0 ||
        peerfd < 0 || fd_size != sizeof(peerfd)) {
        if (peerfd >= 0)
            close(peerfd);
        return false;
    }
    bool live;
    if (lifetime_pidfd >= 0) {
        struct pollfd fds[2] = {
            {.fd = lifetime_pidfd, .events = POLLIN},
            {.fd = peerfd, .events = POLLIN}
        };
        live = poll(fds, 2, 0) == 0;
    } else {
        struct pollfd fd = {.fd = peerfd, .events = POLLIN};
        live = poll(&fd, 1, 0) == 0;
    }
    close(peerfd);
    return live;
}

static bool peer_can_read(int connection, const struct ucred *peer, const magma_perm_auth *auth)
{
    if (!auth || peer->pid <= 0)
        return false;
    if (auth->allow_root && peer->uid == 0)
        return true;
    if (auth->grant_os_us && peer->uid == auth->kaptan_uid &&
        (auth->kaptan_pid <= 0 || peer->pid == auth->kaptan_pid) &&
        peer_pidfd_live(connection, auth->kaptan_lifetime_pidfd))
        return true;
    if (peer->uid == auth->ui_uid &&
        (auth->ui_pid <= 0 || peer->pid == auth->ui_pid) &&
        peer_pidfd_live(connection, auth->ui_lifetime_pidfd))
        return true;
    return false;
}

static bool peer_can_mutate(int connection, const struct ucred *peer, const magma_perm_auth *auth,
                            const magma_perm_request *req)
{
    if (!auth || !req || peer->pid <= 0 || req->capability != MAGMA_PERM_CAP_KAPTAN)
        return false;
    if (auth->allow_root && peer->uid == 0)
        return true;
    if (!auth->grant_os_us)
        return false;
    if (peer->uid != auth->kaptan_uid)
        return false;
    if (auth->kaptan_pid > 0 && peer->pid != auth->kaptan_pid)
        return false;
    return peer_pidfd_live(connection, auth->kaptan_lifetime_pidfd);
}

static bool is_mutation_op(uint32_t op)
{
    return op == MAGMA_PERM_OP_GROUP_SET_RULE || op == MAGMA_PERM_OP_GROUP_DELETE ||
           op == MAGMA_PERM_OP_APP_SET_GROUP || op == MAGMA_PERM_OP_APP_SET_OVERRIDE ||
           op == MAGMA_PERM_OP_KAPTAN_RECOVER;
}

static void fill_audit_reply(const magma_perm_store *store, magma_perm_reply *reply)
{
    uint32_t total = store->audit_count;
    uint32_t take = total < MAGMA_PERM_REPLY_AUDIT ? total : MAGMA_PERM_REPLY_AUDIT;
    reply->audit_count = take;
    for (uint32_t i = 0; i < take; ++i) {
        uint32_t idx = (store->audit_head + MAGMA_PERM_AUDIT_MAX - take + i) % MAGMA_PERM_AUDIT_MAX;
        reply->audit[i] = store->audit[idx];
    }
}

int magma_perm_server_handle_one(int listen_fd, magma_perm_store *store,
                                 const magma_perm_auth *auth, const char *save_path)
{
    if (listen_fd < 0 || !store || !auth)
        return -EINVAL;
    int conn = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (conn < 0)
        return -errno;

    magma_perm_request req = {0};
    magma_perm_reply reply = {
        .version = MAGMA_PERM_IPC_VERSION,
        .error = -EACCES,
        .landlock_abi = magma_perm_landlock_abi(),
        .group_count = store->group_count,
        .app_count = store->app_count
    };
    int send_fd = -1;

    struct ucred peer = {.pid = -1, .uid = (uid_t)-1, .gid = (gid_t)-1};
    socklen_t psize = sizeof(peer);
    bool got_peer = getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &peer, &psize) == 0 &&
                    psize == sizeof(peer) && peer.pid > 0;
    /* İsteği her zaman tüket (yetkisiz istemcide ECONNRESET oluşmaması için). */
    ssize_t got = wait_readable(conn, 250) ? recv(conn, &req, sizeof(req), MSG_TRUNC) : -1;
    if (got != (ssize_t)sizeof(req) || req.version != MAGMA_PERM_IPC_VERSION) {
        reply.error = -EPROTO;
        (void)magma_perm_send_fd(conn, &reply, sizeof(reply), -1);
        close(conn);
        return 0;
    }
    req.group[sizeof(req.group) - 1] = 0;
    req.app[sizeof(req.app) - 1] = 0;
    req.path[sizeof(req.path) - 1] = 0;

    if (!got_peer) {
        magma_perm_audit_record(store, req.app[0] ? req.app : "bilinmeyen", req.path,
                                req.mask, PERM_YOK, -EACCES, (uid_t)-1, -1, "kimlik doğrulanamadı");
        reply.error = -EACCES;
        (void)magma_perm_send_fd(conn, &reply, sizeof(reply), -1);
        close(conn);
        return 0;
    }

    if (is_mutation_op(req.op)) {
        if (!peer_can_mutate(conn, &peer, auth, &req)) {
            magma_perm_audit_record(store, req.app[0] ? req.app : (req.group[0] ? req.group : "yetkisiz"),
                                    req.path[0] ? req.path : MAGMA_PERM_SOCKET,
                                    req.mask ? req.mask : PERM_MUDAHALE, PERM_YOK, -EACCES,
                                    peer.uid, peer.pid, "Kaptan/os:us yetkisi yok");
            reply.error = -EACCES;
            (void)magma_perm_send_fd(conn, &reply, sizeof(reply), -1);
            close(conn);
            return 0;
        }
        switch (req.op) {
        case MAGMA_PERM_OP_GROUP_SET_RULE:
            reply.error = magma_perm_group_set_rule(store, req.group, req.path, req.mask);
            break;
        case MAGMA_PERM_OP_GROUP_DELETE:
            reply.error = magma_perm_group_delete(store, req.group);
            break;
        case MAGMA_PERM_OP_APP_SET_GROUP:
            reply.error = magma_perm_app_set_group(store, req.app, req.group);
            break;
        case MAGMA_PERM_OP_APP_SET_OVERRIDE:
            reply.error = magma_perm_app_set_override(store, req.app, req.path, req.mask);
            break;
        case MAGMA_PERM_OP_KAPTAN_RECOVER:
            magma_perm_kaptan_recover(store);
            reply.error = 0;
            break;
        default:
            reply.error = -EINVAL;
            break;
        }
        if (reply.error == 0 && save_path && *save_path)
            reply.error = magma_perm_store_save(store, save_path);
        reply.group_count = store->group_count;
        reply.app_count = store->app_count;
    } else if (req.op == MAGMA_PERM_OP_OPEN_APPEND_FD) {
        if (!peer_can_read(conn, &peer, auth)) {
            magma_perm_audit_record(store, req.app, req.path, PERM_SATIR_EKLE, PERM_YOK, -EACCES,
                                    peer.uid, peer.pid, "satir_ekle istemci yetkisiz");
            reply.error = -EACCES;
        } else {
            uint32_t eff = magma_perm_effective(store, req.app, req.path, PERM_SATIR_EKLE);
            reply.effective_mask = eff;
            if (!(eff & PERM_SATIR_EKLE)) {
                magma_perm_audit_record(store, req.app, req.path, PERM_SATIR_EKLE, eff, -EACCES,
                                        peer.uid, peer.pid, "satir_ekle izni yok");
                reply.error = -EACCES;
            } else {
                int afd = magma_perm_open_append_fd(store->data_root, req.path);
                if (afd < 0) {
                    reply.error = afd;
                } else {
                    send_fd = afd;
                    reply.error = 0;
                }
            }
        }
    } else {
        if (!peer_can_read(conn, &peer, auth)) {
            magma_perm_audit_record(store, req.app[0] ? req.app : "yetkisiz",
                                    req.path[0] ? req.path : MAGMA_PERM_SOCKET,
                                    PERM_OKU, PERM_YOK, -EACCES,
                                    peer.uid, peer.pid, "okuma yetkisi yok");
            reply.error = -EACCES;
        } else {
            switch (req.op) {
            case MAGMA_PERM_OP_STATUS:
                reply.error = 0;
                reply.audit_count = store->audit_count;
                break;
            case MAGMA_PERM_OP_LIST_GROUPS:
                reply.error = 0;
                reply.group_count = store->group_count;
                for (uint32_t i = 0; i < store->group_count && i < MAGMA_PERM_MAX_GROUPS; ++i) {
                    snprintf(reply.groups[i].name, sizeof(reply.groups[i].name), "%s", store->groups[i].name);
                    reply.groups[i].builtin = store->groups[i].builtin;
                    reply.groups[i].rule_count = store->groups[i].rule_count;
                }
                break;
            case MAGMA_PERM_OP_GET_GROUP_RULES: {
                const magma_perm_group *g = cfind_group(store, req.group);
                if (!g) {
                    reply.error = -ENOENT;
                } else {
                    reply.error = 0;
                    reply.rule_count = g->rule_count < MAGMA_PERM_REPLY_RULES ? g->rule_count : MAGMA_PERM_REPLY_RULES;
                    for (uint32_t i = 0; i < reply.rule_count; ++i)
                        reply.rules[i] = g->rules[i];
                }
                break;
            }
            case MAGMA_PERM_OP_EVALUATE: {
                uint32_t eff = magma_perm_effective(store, req.app, req.path, req.mask);
                reply.effective_mask = eff;
                if ((eff & req.mask) != (req.mask & PERM_TUMU)) {
                    magma_perm_audit_record(store, req.app, req.path, req.mask, eff, -EACCES,
                                            peer.uid, peer.pid, "izin reddedildi");
                    reply.error = -EACCES;
                } else {
                    reply.error = 0;
                }
                break;
            }
            case MAGMA_PERM_OP_GET_AUDIT:
                reply.error = 0;
                fill_audit_reply(store, &reply);
                break;
            default:
                reply.error = -EINVAL;
                break;
            }
        }
    }

    (void)magma_perm_send_fd(conn, &reply, sizeof(reply), send_fd);
    if (send_fd >= 0)
        close(send_fd);
    close(conn);
    return 0;
}

void magma_perm_serve_loop(int listen_fd, int lifetime_fd, magma_perm_store *store,
                           const magma_perm_auth *auth, const char *save_path)
{
    if (listen_fd < 0 || !store || !auth)
        return;
    for (;;) {
        struct pollfd fds[2] = {
            {.fd = listen_fd, .events = POLLIN},
            {.fd = lifetime_fd, .events = POLLIN}
        };
        nfds_t nfds = lifetime_fd >= 0 ? 2 : 1;
        int rc = poll(fds, nfds, -1);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (lifetime_fd >= 0 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR)))
            break;
        if (fds[0].revents & POLLIN)
            (void)magma_perm_server_handle_one(listen_fd, store, auth, save_path);
    }
}

int magma_perm_call_at(const char *socket_path, uid_t expected_server_uid,
                       const magma_perm_request *request, magma_perm_reply *reply, int *out_fd)
{
    if (!request || !reply)
        return -EINVAL;
    if (out_fd)
        *out_fd = -1;
    const char *path = (socket_path && *socket_path) ? socket_path : MAGMA_PERM_SOCKET;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t len = strlen(path);
    if (!len || len >= sizeof(addr.sun_path))
        return -EINVAL;
    memcpy(addr.sun_path, path, len + 1);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    struct ucred server;
    socklen_t size = sizeof(server);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &server, &size) < 0 ||
        size != sizeof(server) || server.uid != expected_server_uid) {
        close(fd);
        return -EACCES;
    }
    magma_perm_request outgoing = *request;
    if (!outgoing.version)
        outgoing.version = MAGMA_PERM_IPC_VERSION;
    int rc = magma_perm_send_fd(fd, &outgoing, sizeof(outgoing), -1);
    if (!rc && wait_readable(fd, 1500)) {
        rc = magma_perm_recv_fd(fd, reply, sizeof(*reply), out_fd);
        if (!rc) {
            if (reply->version != MAGMA_PERM_IPC_VERSION) {
                if (out_fd && *out_fd >= 0) {
                    close(*out_fd);
                    *out_fd = -1;
                }
                rc = -EPROTO;
            } else {
                rc = reply->error;
            }
        }
    } else if (!rc) {
        rc = -ETIMEDOUT;
    }
    close(fd);
    return rc;
}

int magma_perm_call(const magma_perm_request *request, magma_perm_reply *reply, int *out_fd)
{
    return magma_perm_call_at(MAGMA_PERM_SOCKET, 0, request, reply, out_fd);
}
