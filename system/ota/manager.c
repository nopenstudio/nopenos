#define _GNU_SOURCE
#include "boot.h"
#include "dhcp.h"
#include "server.h"
#include "nopenos/roots.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/pem.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define ESP "/run/nopen-ota/esp"
#define DATA KABUK_ROOT
#define CACHE KABUK_BRIDGE "/Guncelleme"
#define KEY "/etc/nopenos/ota-ed25519.pem"

enum { EFI, A, B, PERSIST, PARTITIONS };
static const char *const labels[PARTITIONS] = {"NOPEN_EFI", "NOPEN_A", "NOPEN_B", "NOPEN_DATA"};

typedef struct {
    char slot, version[32];
    char device[PARTITIONS][64];
} ota_system;

static npa_status authorize(void *user, npa_service kind)
{
    (void)user;
    return kind == NPA_NETWORK ? NPA_OK : NPA_DENIED;
}

static bool boot_options(ota_system *state)
{
    FILE *file = fopen("/proc/cmdline", "re");
    if (!file)
        return false;
    char line[4096];
    bool enabled = false;
    bool read = fgets(line, sizeof(line), file) != NULL && strchr(line, '\n') != NULL;
    fclose(file);
    if (!read)
        return false;
    char *save;
    for (char *word = strtok_r(line, " \r\n\t", &save); word; word = strtok_r(NULL, " \r\n\t", &save)) {
        if (!strcmp(word, "nopen.ota=1"))
            enabled = true;
        if (!strcmp(word, "nopen.slot=A") || !strcmp(word, "nopen.slot=B"))
            state->slot = word[11];
        if (!strncmp(word, "nopen.version=", 14) && strlen(word + 14) < sizeof(state->version))
            strcpy(state->version, word + 14);
    }
    return enabled && state->slot && state->version[0];
}

static int find_partitions(ota_system *state)
{
    DIR *devices = opendir("/sys/class/block");
    if (!devices)
        return -errno;
    char base[PATH_MAX] = {0};
    struct dirent *device;
    int status = 0;
    size_t found = 0;
    while ((device = readdir(devices))) {
        if (device->d_name[0] == '.')
            continue;
        char path[PATH_MAX], parent[PATH_MAX];
        snprintf(path, sizeof(path), "/sys/class/block/%s/uevent", device->d_name);
        FILE *event = fopen(path, "re");
        if (!event)
            continue;
        char line[256];
        size_t kind = PARTITIONS;
        while (fgets(line, sizeof(line), event)) {
            line[strcspn(line, "\r\n")] = 0;
            if (strncmp(line, "PARTNAME=", 9))
                continue;
            for (size_t i = 0; i < PARTITIONS; ++i)
                if (!strcmp(line + 9, labels[i]))
                    kind = i;
        }
        fclose(event);
        if (kind == PARTITIONS)
            continue;
        snprintf(path, sizeof(path), "/sys/class/block/%s", device->d_name);
        if (!realpath(path, parent) || !strrchr(parent, '/') || state->device[kind][0]) {
            status = -EINVAL;
            break;
        }
        *strrchr(parent, '/') = 0;
        if (!base[0])
            strcpy(base, parent);
        int length = snprintf(state->device[kind], sizeof(state->device[kind]), "/dev/%s", device->d_name);
        if (strcmp(base, parent) || length < 0 || (size_t)length >= sizeof(state->device[kind])) {
            status = -EINVAL;
            break;
        }
        ++found;
    }
    closedir(devices);
    return status ? status : found == PARTITIONS ? 0 : -ENODEV;
}

static void load_modules(void)
{
    const char *base = "/usr/lib/nopenos/ota-modules";
    struct dirent **entries = NULL;
    int count = scandir(base, &entries, NULL, alphasort);
    for (int i = 0; i < count; ++i) {
        const char *name = entries[i]->d_name;
        size_t length = strlen(name);
        if (length > 3 && !strcmp(name + length - 3, ".ko")) {
            char path[PATH_MAX];
            snprintf(path, sizeof(path), "%s/%s", base, name);
            int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                if (syscall(SYS_finit_module, fd, "", 0) < 0 && errno != EEXIST)
                    fprintf(stderr, "nopen-ota: module %s: %s\n", name, strerror(errno));
                close(fd);
            }
        }
        free(entries[i]);
    }
    free(entries);
}

static int mkdir_private(const char *path, uid_t owner, mode_t permissions)
{
    if (mkdir(path, permissions) < 0 && errno != EEXIST)
        return -errno;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    struct stat info;
    int status = 0;
    if (fstat(fd, &info) < 0 || (info.st_mode & 0777) != permissions)
        status = -EACCES;
    else if (info.st_uid != owner && (info.st_uid != 0 || fchown(fd, owner, owner) < 0))
        status = -EACCES;
    close(fd);
    return status;
}

static int mount_partitions(ota_system *state)
{
    load_modules();
    int status = -ENODEV;
    for (unsigned attempt = 0; attempt < 25; ++attempt) {
        memset(state->device, 0, sizeof(state->device));
        status = find_partitions(state);
        if (status != -ENODEV)
            break;
        usleep(40000);
    }
    if (status)
        return status;
    const unsigned long flags = MS_NODEV | MS_NOSUID | MS_NOEXEC;
    if (mkdir_private("/run/nopen-ota", 0, 0700) || mkdir_private(ESP, 0, 0700) ||
        mkdir_private(DATA, 0, 0755))
        return -EACCES;
    if (mount(state->device[EFI], ESP, "vfat", flags, "fmask=0177,dmask=0077,utf8=1") < 0)
        return -errno;
    if (mount(state->device[PERSIST], DATA, "ext4", flags, NULL) < 0) {
        status = -errno;
        umount(ESP);
        return status;
    }
    int layout = magma_prepare_kabuk();
    int cache = layout ? 0 : mkdir_private(CACHE, 0, 0700);
    if (cache || layout) {
        umount(KABUK_COMMON);
        umount(DATA);
        umount(ESP);
        return cache ? cache : layout;
    }
    fprintf(stderr, "nopen-ota: mounted slot=%c version=%s data=%s\n",
            state->slot, state->version, state->device[PERSIST]);
    return 0;
}

static bool waiting_for_health(int esp, char slot)
{
    int dir = openat(esp, "loader/entries", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return false;
    DIR *entries = fdopendir(dir);
    if (!entries) {
        close(dir);
        return false;
    }
    char prefix[] = "nopen-a+";
    prefix[6] = slot == 'A' ? 'a' : 'b';
    bool trial = false;
    struct dirent *row;
    while ((row = readdir(entries)))
        trial |= !strncmp(row->d_name, prefix, sizeof(prefix) - 1);
    closedir(entries);
    return trial;
}

static int health(ota_system state, int pipe)
{
    int esp = open(ESP, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (esp < 0)
        return 1;
    if (!waiting_for_health(esp, state.slot)) {
        close(esp);
        return 0;
    }
    struct pollfd event = {.fd = pipe, .events = POLLIN};
    char response = 0;
    bool presented = poll(&event, 1, 45000) > 0 && (event.revents & POLLIN) &&
                     read(pipe, &response, 1) == 1 && response == 'V';
    npa_status result = presented ? ota_commit_trial(esp, state.slot, state.version) : NPA_IO;
    close(esp);
    if (result != NPA_OK) {
        fputs("nopen-ota: trial failed health check, restarting\n", stderr);
        return kill(1, SIGUSR1) < 0;
    }
    fprintf(stderr, "nopen-ota: health commit slot=%c version=%s\n", state.slot, state.version);
    return 0;
}

static EVP_PKEY *trusted_key(void)
{
    int fd = open(KEY, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode) || info.st_uid || (info.st_mode & 0022)) {
        close(fd);
        return NULL;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) {
        close(fd);
        return NULL;
    }
    EVP_PKEY *key = PEM_read_PUBKEY(file, NULL, NULL, NULL);
    fclose(file);
    return key;
}

static void report_progress(void *user, uint64_t done, uint64_t total)
{
    (void)user;
    printf("İndirme %llu / %llu bayt\n", (unsigned long long)done, (unsigned long long)total);
    fflush(stdout);
}

static npa_status request_update(ota_system *state, ota_feed feed, bool stage)
{
    EVP_PKEY *key = trusted_key();
    if (!key)
        return NPA_DENIED;
    const npa_host network = {.platform = "NopenOS", .authorize = authorize};
    nopen_api_ctx_t *ctx = npa_create(&network, 0, NULL, 0);
    ota_manifest manifest;
    npa_status status = ctx ? ota_check(ctx, feed, key, &manifest) : NPA_NOMEM;
    if (status == NPA_OK) {
        printf("Mevcut sürüm %s · Yuva %c\nYayın %s\n%s\n",
               state->version, state->slot, manifest.version, manifest.notes);
        if (stage && ota_version_compare(state->version, manifest.version) != 1)
            status = NPA_DENIED;
    }
    if (status == NPA_OK && stage) {
        int esp = open(ESP, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int cache = open(CACHE, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int image = -1, active = -1, passive = -1, lock = -1;
        if (esp < 0 || cache < 0 || find_partitions(state))
            status = NPA_IO;
        if (status == NPA_OK) {
            lock = open("/run/nopen-ota/guncelleme-kilidi", O_RDONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) < 0)
                status = NPA_DENIED;
        }
        if (status == NPA_OK)
            status = ota_download(ctx, feed, key, &manifest, cache, report_progress, NULL, &image);
        if (status == NPA_OK) {
            active = open(state->device[state->slot == 'A' ? A : B], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            passive = open(state->device[state->slot == 'A' ? B : A],
                           O_RDWR | O_EXCL | O_NOFOLLOW | O_CLOEXEC);
            status = active < 0 || passive < 0 ? NPA_IO :
                ota_publish_trial(ctx, key, &manifest, image, active, passive, esp, state->slot, state->version);
        }
        int descriptors[] = {passive, active, image, lock, cache, esp};
        for (size_t i = 0; i < sizeof(descriptors) / sizeof(*descriptors); ++i)
            if (descriptors[i] >= 0)
                close(descriptors[i]);
    }
    if (ctx)
        npa_destroy(ctx);
    EVP_PKEY_free(key);
    return status;
}

static void trigger_reboot(void *user)
{
    (void)user;
    (void)kill(1, SIGUSR1);
}

#ifdef NOPEN_OTA_TEST
static void load_test_feed(ota_server_config *cfg, char ca_buf[256])
{
    int fd = open("/etc/nopenos/ota-test-feed.conf", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0022)) {
        close(fd);
        return;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) {
        close(fd);
        return;
    }
    unsigned port = 0;
    if (fscanf(file, "%u %255s", &port, ca_buf) == 2 && port > 0 && port <= 65535) {
        cfg->test_port = (uint16_t)port;
        cfg->test_ca = ca_buf;
    }
    fclose(file);
}
#endif

static int parse_fd_arg(const char *text, int min_val)
{
    char *end;
    errno = 0;
    long v = strtol(text, &end, 10);
    if (errno || end == text || *end || v < min_val || v > INT_MAX)
        return -1;
    return (int)v;
}

static int serve_ipc(ota_system *state, bool has_ota, int listen_fd, int lifetime_fd, pid_t client_pid)
{
    ota_server_config cfg = {
        .listen_fd = listen_fd,
        .stop_fd = -1,
        .auth = {
            .allowed_uid = 2100u,
            .allowed_pid = client_pid,
            .lifetime_pidfd = lifetime_fd,
            .allow_root = true,
            .grant_os_guncelleme = true
        },
        .active_slot = has_ota ? state->slot : 'A',
        .esp_path = ESP,
        .cache_path = CACHE,
        .lock_path = "/run/nopen-ota/guncelleme-kilidi",
        .key_path = KEY,
        .on_reboot = trigger_reboot
    };
    snprintf(cfg.current_version, sizeof(cfg.current_version), "%s",
             has_ota && state->version[0] ? state->version : "1.0.0");
    if (mkdir_private("/run/nopen-ota", 0, 0700) == 0 && !has_ota) {
        (void)mkdir_private("/run/nopen-ota/cache", 0, 0700);
        cfg.cache_path = "/run/nopen-ota/cache";
    }
    if (has_ota && find_partitions(state) == 0 && access(ESP "/loader/entries", R_OK) == 0) {
        cfg.ota_mounted = true;
        cfg.active_dev = state->device[state->slot == 'A' ? A : B];
        cfg.passive_dev = state->device[state->slot == 'A' ? B : A];
    }
#ifdef NOPEN_OTA_TEST
    char ca_buf[256] = {0};
    load_test_feed(&cfg, ca_buf);
#endif
    fprintf(stderr, "nopen-ota: IPC broker ready slot=%c version=%s mounted=%d client=%ld\n",
            cfg.active_slot, cfg.current_version, cfg.ota_mounted ? 1 : 0, (long)client_pid);
    int rc = ota_server_run(&cfg);
    close(listen_fd);
    close(lifetime_fd);
    return rc != 0;
}

int main(int argc, char **argv)
{
    ota_system state = {0};
    if (geteuid() != 0)
        return 1;
    bool has_ota = boot_options(&state);
    if (argc == 5 && !strcmp(argv[1], "serve")) {
        int listen_fd = parse_fd_arg(argv[2], 3);
        int lifetime_fd = parse_fd_arg(argv[3], 3);
        int client_pid = parse_fd_arg(argv[4], 2);
        if (listen_fd < 0 || lifetime_fd < 0 || client_pid < 2)
            return 1;
        return serve_ipc(&state, has_ota, listen_fd, lifetime_fd, (pid_t)client_pid);
    }
    if (!has_ota)
        return 1;
    if (argc == 2 && !strcmp(argv[0], "/sbin/nopen-ota-dhcp"))
        return ota_dhcp_lease(argv[1]);
    if (argc == 2 && !strcmp(argv[1], "mount") && getppid() == 1) {
        int rc = mount_partitions(&state);
        if (!rc)
            (void)ota_dhcp_start();
        if (rc)
            fprintf(stderr, "nopen-ota: mount: %s\n", strerror(-rc));
        return rc != 0;
    }
    if (argc == 3 && !strcmp(argv[1], "commit") && getppid() == 1) {
        char *end;
        long pipe = strtol(argv[2], &end, 10);
        return *end || pipe < 3 || pipe > INT_MAX ? 1 : health(state, (int)pipe);
    }
    if (argc == 3 && (!strcmp(argv[1], "check") || !strcmp(argv[1], "prepare"))) {
        const char *channel = argv[2];
        if (strcmp(channel, "kararlı") && strcmp(channel, "geliştirme"))
            return 1;
        npa_status status = request_update(&state, (ota_feed){.channel =
            !strcmp(channel, "kararlı") ? OTA_STABLE : OTA_DEVELOPMENT}, !strcmp(argv[1], "prepare"));
        if (status != NPA_OK)
            fprintf(stderr, "Güncelleme işlemi tamamlanamadı (%d).\n", status);
        return status != NPA_OK;
    }
    fputs("Kullanım: nopen-ota check|prepare kararlı|geliştirme\n", stderr);
    return 2;
}
