#define _GNU_SOURCE
#include "ota.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <openssl/crypto.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static npa_status transfer(nopen_api_ctx_t *ctx, int source, int destination, uint64_t bytes,
                            EVP_MD_CTX *digest, ota_progress progress, void *user)
{
    uint8_t buffer[64u * 1024u];
    uint64_t offset = 0;
    while (offset < bytes) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        uint64_t left = bytes - offset;
        size_t wanted = left < sizeof(buffer) ? (size_t)left : sizeof(buffer);
        ssize_t read = pread(source, buffer, wanted, (off_t)offset);
        if (read < 0 && errno == EINTR)
            continue;
        if (read <= 0)
            return NPA_IO;
        if (digest && EVP_DigestUpdate(digest, buffer, (size_t)read) != 1)
            return NPA_IO;
        if (destination >= 0) {
            size_t done = 0;
            while (done < (size_t)read) {
                if (npa_cancelled(ctx))
                    return NPA_CANCELLED;
                ssize_t count = pwrite(destination, buffer + done, (size_t)read - done, (off_t)(offset + done));
                if (count < 0 && errno == EINTR)
                    continue;
                if (count <= 0)
                    return NPA_IO;
                done += (size_t)count;
            }
        }
        offset += (uint64_t)read;
        if (progress)
            progress(user, offset, bytes);
    }
    return NPA_OK;
}

npa_status ota_verify_image(nopen_api_ctx_t *ctx, int fd, const ota_manifest *manifest)
{
    if (!ctx || !manifest || !manifest->size || manifest->size > OTA_IMAGE_LIMIT)
        return NPA_INVALID;
    struct stat info;
    if (fstat(fd, &info) < 0)
        return NPA_IO;
    if (!S_ISBLK(info.st_mode) && (!S_ISREG(info.st_mode) || (uint64_t)info.st_size != manifest->size))
        return NPA_INVALID;
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    if (!hash)
        return NPA_NOMEM;
    npa_status status = EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1 ? NPA_OK : NPA_IO;
    if (status == NPA_OK)
        status = transfer(ctx, fd, -1, manifest->size, hash, NULL, NULL);
    if (status == NPA_OK) {
        uint8_t actual[32];
        unsigned count = 0;
        if (EVP_DigestFinal_ex(hash, actual, &count) != 1 || count != sizeof(actual))
            status = NPA_IO;
        else if (CRYPTO_memcmp(manifest->digest, actual, sizeof(actual)))
            status = NPA_DENIED;
    }
    EVP_MD_CTX_free(hash);
    return status;
}

npa_status ota_stage_progress(nopen_api_ctx_t *ctx, EVP_PKEY *trusted_key,
                              const ota_manifest *manifest, int verified_fd, int active_fd,
                              int passive_fd, ota_progress progress, void *user)
{
    npa_status status = ota_manifest_verify(manifest, trusted_key);
    if (status == NPA_OK)
        status = ota_verify_image(ctx, verified_fd, manifest);
    if (status != NPA_OK)
        return status;
    struct stat source, active, passive;
    if (fstat(verified_fd, &source) < 0 || fstat(active_fd, &active) < 0 || fstat(passive_fd, &passive) < 0)
        return NPA_IO;
    if (!S_ISREG(source.st_mode) || (source.st_dev == passive.st_dev && source.st_ino == passive.st_ino))
        return NPA_DENIED;
    if (S_ISBLK(active.st_mode) && S_ISBLK(passive.st_mode)) {
        if (active.st_rdev == passive.st_rdev)
            return NPA_DENIED;
        uint64_t capacity;
        if (ioctl(passive_fd, BLKGETSIZE64, &capacity) < 0)
            return NPA_IO;
        if (capacity < manifest->size)
            return NPA_LIMIT;
#ifdef NOPEN_OTA_TEST
    } else if (S_ISREG(active.st_mode) && S_ISREG(passive.st_mode)) {
        if (active.st_dev == passive.st_dev && active.st_ino == passive.st_ino)
            return NPA_DENIED;
        if ((uint64_t)passive.st_size != manifest->size)
            return NPA_LIMIT;
#endif
    } else {
        return NPA_DENIED;
    }
    if ((fcntl(active_fd, F_GETFL) & O_ACCMODE) != O_RDONLY)
        return NPA_DENIED;
    status = transfer(ctx, verified_fd, passive_fd, manifest->size, NULL, progress, user);
    if (status == NPA_OK && fsync(passive_fd) < 0)
        status = NPA_IO;
    if (status == NPA_OK)
        status = ota_verify_image(ctx, passive_fd, manifest);
    return status;
}

npa_status ota_stage(nopen_api_ctx_t *ctx, EVP_PKEY *trusted_key,
                     const ota_manifest *manifest, int verified_fd, int active_fd, int passive_fd)
{
    return ota_stage_progress(ctx, trusted_key, manifest, verified_fd, active_fd, passive_fd, NULL, NULL);
}
