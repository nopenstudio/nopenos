#define _GNU_SOURCE
#include "disk_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/fs.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static const char by_id[] = "/dev/disk/by-id/";

static int disk_open(const char *name, bool write, const struct stat *expected,
                     uint64_t *size, struct stat *info)
{
    if (strncmp(name, by_id, sizeof(by_id) - 1) || !name[sizeof(by_id) - 1] ||
        strchr(name + sizeof(by_id) - 1, '/'))
        return -EINVAL;
    char path[PATH_MAX];
    if (!realpath(name, path))
        return -errno;
    if (strncmp(path, "/dev/", 5))
        return -EPERM;
    int fd = open(path, O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (write ? O_RDWR | O_EXCL : O_RDONLY));
    if (fd < 0)
        return -errno;
    int status = fstat(fd, info) < 0 ? -errno : 0;
    if (!status && (!S_ISBLK(info->st_mode) || (expected && expected->st_rdev != info->st_rdev)))
        status = -EPERM;
    if (!status)
        status = ota_disk_guard(info->st_rdev, "/sys/dev/block", "/proc/self/mountinfo", "/proc/swaps");
    if (!status && ioctl(fd, BLKGETSIZE64, size) < 0)
        status = -errno;
    int sector = 0;
    if (!status && ioctl(fd, BLKSSZGET, &sector) < 0)
        status = -errno;
    if (!status && sector != 512)
        status = -EOPNOTSUPP;
    if (!status)
        return fd;
    close(fd);
    return status;
}

static int write_all(int fd, const void *data, size_t bytes)
{
    const unsigned char *p = data;
    while (bytes) {
        ssize_t n = write(fd, p, bytes);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -EIO;
        p += n;
        bytes -= (size_t)n;
    }
    return 0;
}

/* Source must remain an immutable image for this process. Copying and
 * hashing are bounded by the exact previously checked device capacity. */
static int digest_image(int source, int dest, uint64_t remaining, char hex[65])
{
    if (lseek(source, 0, SEEK_SET) < 0)
        return -errno;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (!context)
        return -ENOMEM;
    int status = EVP_DigestInit_ex(context, EVP_sha256(), NULL) == 1 ? 0 : -EIO;
    unsigned char data[128u * 1024u];
    while (!status && remaining) {
        size_t want = remaining < sizeof(data) ? (size_t)remaining : sizeof(data);
        ssize_t count = read(source, data, want);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0 || EVP_DigestUpdate(context, data, (size_t)count) != 1) {
            status = -EIO;
            break;
        }
        if (dest >= 0)
            status = write_all(dest, data, (size_t)count);
        remaining -= (uint64_t)count;
    }
    if (!status) {
        unsigned char digest[32];
        unsigned count = 0;
        if (EVP_DigestFinal_ex(context, digest, &count) != 1 || count != sizeof(digest))
            status = -EIO;
        else
            for (size_t i = 0; i < sizeof(digest); ++i)
                snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    EVP_MD_CTX_free(context);
    return status;
}

int main(int argc, char **argv)
{
    const char *target = NULL, *image = NULL, *expected_hash = NULL;
    bool wipe = false, dry = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--target-disk") && i + 1 < argc && !target)
            target = argv[++i];
        else if (!strcmp(argv[i], "--image") && i + 1 < argc && !image)
            image = argv[++i];
        else if (!strcmp(argv[i], "--image-sha256") && i + 1 < argc && !expected_hash)
            expected_hash = argv[++i];
        else if (!strcmp(argv[i], "--yes-wipe-target-disk") && !wipe)
            wipe = true;
        else if (!strcmp(argv[i], "--dry-run") && !dry)
            dry = true;
        else
            return 2;
    }
    if (!target || (wipe && (dry || !image || !expected_hash || strlen(expected_hash) != 64))) {
        fputs("Kullanım\n  nopen-install --target-disk /dev/disk/by-id/KİMLİK [--dry-run]\n"
              "  nopen-install --target-disk /dev/disk/by-id/KİMLİK --image DOSYA "
              "--image-sha256 ÖZET --yes-wipe-target-disk\n", stderr);
        return 2;
    }
    uint64_t size = 0;
    struct stat target_info;
    int target_fd = disk_open(target, false, NULL, &size, &target_info);
    if (target_fd < 0) {
        fprintf(stderr, "Hedef disk reddedildi (%d).\n", -target_fd);
        return 1;
    }
    close(target_fd);
    printf("Hedef disk %s · %" PRIu64 " bayt\n", target, size);
    if (!wipe)
        return 0;
    int source = open(image, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat info;
    char hash[65];
    if (source < 0 || fstat(source, &info) < 0 || !S_ISREG(info.st_mode) ||
        (uint64_t)info.st_size != size || digest_image(source, -1, size, hash) ||
        strcmp(hash, expected_hash)) {
        fputs("Disk imajı veya SHA-256 özeti geçersiz.\n", stderr);
        if (source >= 0)
            close(source);
        return 1;
    }
    struct stat exclusive;
    uint64_t actual_size = 0;
    int status = 0;
    target_fd = disk_open(target, true, &target_info, &actual_size, &exclusive);
    if (target_fd < 0)
        status = target_fd;
    else if (actual_size != size)
        status = -EPERM;
    if (!status)
        status = digest_image(source, target_fd, size, hash);
    if (!status && strcmp(hash, expected_hash))
        status = -EIO;
    if (!status && fsync(target_fd) < 0)
        status = -errno;
    if (!status)
        status = digest_image(target_fd, -1, size, hash);
    if (!status && strcmp(hash, expected_hash))
        status = -EIO;
    if (target_fd >= 0)
        close(target_fd);
    close(source);
    if (status) {
        fprintf(stderr, "Kurulum doğrulanamadı (%d).\n", -status);
        return 1;
    }
    puts("İkinci disk imajı yazıldı ve geri okunarak doğrulandı.");
    return 0;
}
