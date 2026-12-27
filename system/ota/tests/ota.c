#define _GNU_SOURCE
#include "boot.h"

#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/pem.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static npa_status net_permission(void *argument, npa_service kind)
{
    return argument && kind == NPA_NETWORK ? NPA_OK : NPA_DENIED;
}

static nopen_api_ctx_t *context(bool allow)
{
    npa_host host = {.user = allow ? (void *)"net" : NULL, .authorize = net_permission};
    nopen_api_ctx_t *ctx = npa_create(&host, 0, NULL, 42);
    assert(ctx);
    return ctx;
}

static size_t fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    assert(dir);
    size_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)))
        count += entry->d_name[0] != '.';
    closedir(dir);
    return count;
}

static npa_status read_manifest(int directory, const char *name, ota_feed feed, ota_manifest *out)
{
    int fd = openat(directory, name, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    char data[OTA_MANIFEST_LIMIT];
    ssize_t bytes = read(fd, data, sizeof(data));
    assert(close(fd) == 0 && bytes > 0 && (size_t)bytes < sizeof(data));
    return ota_manifest_parse((npa_span){data, (size_t)bytes}, feed, out);
}

static void slot_fixture(int directory, const char *name, size_t size)
{
    int fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(fd >= 0 && ftruncate(fd, (off_t)size) == 0 && close(fd) == 0);
}

static void unchanged(int fd, size_t length)
{
    assert(lseek(fd, 0, SEEK_SET) == 0);
    while (length) {
        unsigned char bytes[4096];
        ssize_t count = read(fd, bytes, length < sizeof(bytes) ? length : sizeof(bytes));
        assert(count > 0);
        for (ssize_t i = 0; i < count; ++i)
            assert(bytes[i] == 0);
        length -= (size_t)count;
    }
}

static void entry_fixture(int directory)
{
    assert(mkdirat(directory, "loader", 0700) == 0);
    assert(mkdirat(directory, "loader/entries", 0700) == 0);
    assert(mkdirat(directory, "nopen", 0700) == 0);
    assert(mkdirat(directory, "nopen/a", 0700) == 0);
    assert(mkdirat(directory, "nopen/b", 0700) == 0);
    int fd = openat(directory, "loader/entries/nopen-a.conf", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    const char row[] = "title NopenOS 1.0.0\nsort-key nopenos\nversion 0000000000000001\n"
                       "options nopen.ota=1 nopen.slot=A nopen.version=1.0.0 nopenium=orbit\n";
    assert(fd >= 0 && write(fd, row, sizeof(row) - 1) == (ssize_t)sizeof(row) - 1 && close(fd) == 0);
}

static void *cancel_later(void *data)
{
    nanosleep(&(struct timespec){.tv_nsec = 200000000}, NULL);
    npa_cancel(data);
    return NULL;
}

static double seconds(void)
{
    struct timespec stamp;
    assert(clock_gettime(CLOCK_MONOTONIC, &stamp) == 0);
    return (double)stamp.tv_sec + (double)stamp.tv_nsec / 1e9;
}

static void record_progress(void *argument, uint64_t done, uint64_t total)
{
    uint64_t *last = argument;
    assert(done > *last && done <= total);
    *last = done;
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    size_t before = fds();
    int directory = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(directory >= 0);
    int key_fd = openat(directory, "pub", O_RDONLY | O_CLOEXEC);
    assert(key_fd >= 0);
    FILE *file = fdopen(key_fd, "r");
    assert(file);
    EVP_PKEY *key = PEM_read_PUBKEY(file, NULL, NULL, NULL);
    assert(fclose(file) == 0 && key);
    char ca[4096];
    assert(snprintf(ca, sizeof(ca), "%s/tls-cert", argv[1]) < (int)sizeof(ca));
    ota_feed feed = {.channel = OTA_STABLE, .test_port = (uint16_t)atoi(argv[2]), .test_ca = ca};
    ota_manifest data;
    nopen_api_ctx_t *ctx = context(false);
    assert(ota_check(ctx, feed, key, &data) == NPA_DENIED);
    npa_destroy(ctx);
    puts("PASS unprivileged context cannot open OTA network");
    ctx = context(true);
    assert(ota_check(ctx, feed, key, &data) == NPA_OK);
    assert(ota_version_compare("1.0.0", data.version) == 1);
    assert(ota_version_compare(data.version, "1.9.9") == -1);
    assert(ota_version_compare(data.version, data.version) == 0);
    assert(ota_version_compare("1.0.0", "02.0.0") == 0);
    size_t size = (size_t)data.size;
    slot_fixture(directory, "active", size);
    slot_fixture(directory, "passive", size);
    int active = openat(directory, "active", O_RDONLY | O_CLOEXEC);
    int passive = openat(directory, "passive", O_RDWR | O_CLOEXEC);
    assert(active >= 0 && passive >= 0);
    assert(read_manifest(directory, "bad-host", feed, &data) == NPA_DENIED);
    assert(read_manifest(directory, "bad-http", feed, &data) == NPA_DENIED);
    assert(ota_package_url(feed, "https://github.com/nopenstudio/nopenos-malicious/releases/download/ota-stable/a.nimg") == NPA_DENIED);
    assert(ota_package_url((ota_feed){0}, "https://github.com/nopenstudio/nopenos/releases/download/ota-stable/../a.nimg") == NPA_DENIED);
    const char *failures[] = {"bad-signature", "bad-sha", "partial", "redirect"};
    int downloaded = -1;
    for (size_t i = 0; i < sizeof(failures) / sizeof(*failures); ++i) {
        assert(read_manifest(directory, failures[i], feed, &data) == NPA_OK);
        assert(ota_download(ctx, feed, key, &data, directory, NULL, NULL, &downloaded) != NPA_OK);
        assert(downloaded == -1);
        unchanged(active, size);
        unchanged(passive, size);
        printf("PASS %s rejected; active_unchanged=yes passive_unchanged=yes\n", failures[i]);
    }
    assert(ota_check(ctx, feed, key, &data) == NPA_OK);
    uint64_t progress = 0;
    assert(ota_download(ctx, feed, key, &data, directory, record_progress, &progress, &downloaded) == NPA_OK);
    assert(progress == size);
    assert(ota_stage(ctx, key, &data, downloaded, active, active) == NPA_DENIED);
    ota_manifest forged = data;
    forged.signature[0] ^= 1;
    assert(ota_stage(ctx, key, &forged, downloaded, active, passive) == NPA_DENIED);
    unchanged(passive, size);
    assert(ota_stage(ctx, key, &data, downloaded, active, passive) == NPA_OK);
    assert(ota_verify_image(ctx, passive, &data) == NPA_OK);
    unchanged(active, size);
    printf("PASS loopback HTTPS Ed25519 + SHA-256, bytes=%" PRIu64 ", passive_readback=identical\n", progress);
    entry_fixture(directory);
    assert(ota_publish_trial(ctx, key, &data, downloaded, active, passive,
                            directory, 'A', "1.0.0") == NPA_OK);
    assert(faccessat(directory, "loader/entries/nopen-a.conf", F_OK, 0) == 0);
    assert(faccessat(directory, "loader/entries/nopen-b+2.conf", F_OK, 0) == 0);
    assert(faccessat(directory, "loader/entries/nopen-b.conf", F_OK, 0) == -1);
    assert(ota_commit_trial(directory, 'B', "1.0.0") == NPA_NOT_FOUND);
    assert(ota_commit_trial(directory, 'B', "2.0.0") == NPA_OK);
    assert(faccessat(directory, "loader/entries/nopen-b.conf", F_OK, 0) == 0);
    assert(faccessat(directory, "loader/entries/nopen-b+2.conf", F_OK, 0) == -1);
    assert(linkat(directory, "loader/entries/nopen-b.conf", directory, "loader/entries/nopen-b+1-1.conf", 0) == 0);
    assert(ota_commit_trial(directory, 'B', "2.0.0") == NPA_OK);
    assert(faccessat(directory, "loader/entries/nopen-b+1-1.conf", F_OK, 0) == -1);
    assert(ota_verify_image(ctx, passive, &data) == NPA_OK);
    unchanged(active, size);
    puts("PASS passive trial has tries=2 and becomes permanent only for the matching boot version");
    close(downloaded);
    close(active);
    close(passive);
    npa_destroy(ctx);

    ctx = context(true);
    assert(read_manifest(directory, "stall", feed, &data) == NPA_OK);
    pthread_t worker;
    assert(pthread_create(&worker, NULL, cancel_later, ctx) == 0);
    double start = seconds();
    assert(ota_download(ctx, feed, key, &data, directory, NULL, NULL, &downloaded) == NPA_CANCELLED);
    double elapsed = seconds() - start;
    assert(pthread_join(worker, NULL) == 0 && elapsed < 1.20);
    printf("PASS cancellation while TLS response stalls, cancel_wait_ms=%.2f\n", elapsed * 1000 - 200);
    npa_destroy(ctx);
    EVP_PKEY_free(key);
    close(directory);
    size_t after = fds();
    assert(before == after);
    printf("PASS fds_before=%zu fds_after=%zu\n", before, after);
    return 0;
}
