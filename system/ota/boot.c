#define _GNU_SOURCE
#include "boot.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    char slot;
    bool trial;
    char name[64];
    char version[32];
    uint64_t order;
} boot_entry;

static bool slot_valid(char slot)
{
    return slot == 'A' || slot == 'B';
}

static char low(char slot)
{
    return (char)(slot - 'A' + 'a');
}

static int sync_dir(int dir)
{
    if (fsync(dir) < 0 || syncfs(dir) < 0)
        return -errno;
    return 0;
}

static int write_all(int fd, const void *data, size_t count)
{
    const unsigned char *bytes = data;
    while (count) {
        ssize_t sent = write(fd, bytes, count);
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent <= 0)
            return -EIO;
        bytes += sent;
        count -= (size_t)sent;
    }
    return 0;
}

static int start_temp(int dir, const char *name)
{
    /* All temporary files live on a root-owned ESP and are inaccessible to SDK callers. */
    if (unlinkat(dir, name, 0) < 0 && errno != ENOENT)
        return -errno;
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    return fd >= 0 ? fd : -errno;
}

static int publish(int fd, int dir, const char *temp, const char *final, int status)
{
    if (!status && fsync(fd) < 0)
        status = -errno;
    if (close(fd) < 0 && !status)
        status = -errno;
    if (!status && renameat(dir, temp, dir, final) < 0)
        status = -errno;
    if (!status)
        status = sync_dir(dir);
    if (status)
        unlinkat(dir, temp, 0);
    return status;
}

static int copy_asset(nopen_api_ctx_t *ctx, int image, uint64_t at, uint64_t size,
                      int directory, const char *temp, const char *name)
{
    int fd = start_temp(directory, temp);
    if (fd < 0)
        return fd;
    int status = 0;
    while (!status && size) {
        if (npa_cancelled(ctx)) {
            status = -ECANCELED;
            break;
        }
        unsigned char bytes[65536];
        size_t next = size < sizeof(bytes) ? (size_t)size : sizeof(bytes);
        ssize_t got = pread(image, bytes, next, (off_t)at);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            status = -EIO;
            break;
        }
        status = write_all(fd, bytes, (size_t)got);
        size -= (uint64_t)got;
        at += (uint64_t)got;
    }
    return publish(fd, directory, temp, name, status);
}

static uint64_t little_endian(const unsigned char *bytes)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)bytes[i] << (i * 8);
    return value;
}

static bool components(int image, uint64_t total, uint64_t *kernel, uint64_t *initrd)
{
    unsigned char header[26];
    if (pread(image, header, sizeof(header), 0) != (ssize_t)sizeof(header) ||
        memcmp(header, "NOPENIM1", 8) || memcmp(header + 24, "MZ", 2))
        return false;
    *kernel = little_endian(header + 8);
    *initrd = little_endian(header + 16);
    return *kernel >= 2 && *initrd > 0 && *kernel < total && *initrd < total &&
           *kernel + *initrd + 24 == total;
}

static bool entry_name(const char *name, boot_entry *result)
{
    size_t size = strlen(name);
    if (size < 12 || size > 20 || strncmp(name, "nopen-", 6) ||
        (name[6] != 'a' && name[6] != 'b') || strcmp(name + size - 5, ".conf"))
        return false;
    result->slot = name[6] == 'a' ? 'A' : 'B';
    const char *tail = name + 7;
    if (size == 12)
        result->trial = false;
    else {
        if (*tail++ != '+' || *tail < '0' || *tail > '2')
            return false;
        ++tail;
        if (*tail == '-') {
            ++tail;
            if (*tail < '0' || *tail > '2')
                return false;
            ++tail;
        }
        if (strcmp(tail, ".conf"))
            return false;
        result->trial = true;
    }
    memcpy(result->name, name, size + 1);
    return true;
}

static int entry_read(int dir, boot_entry *entry)
{
    int fd = openat(dir, entry->name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    char contents[1024];
    ssize_t count = read(fd, contents, sizeof(contents) - 1);
    close(fd);
    if (count <= 0 || (size_t)count >= sizeof(contents) - 1 || memchr(contents, 0, (size_t)count))
        return -EINVAL;
    contents[count] = 0;
    const char *order = strstr(contents, "\nversion ");
    const char *product = strstr(contents, " nopen.version=");
    const char *slot = strstr(contents, " nopen.slot=");
    if (!order || !product || !slot || slot[12] != entry->slot || slot[13] != ' ')
        return -EINVAL;
    errno = 0;
    char *end;
    entry->order = strtoull(order + 9, &end, 10);
    if (errno || *end != '\n' || !entry->order || entry->order > 9999999999999999)
        return -EINVAL;
    product += 15;
    size_t size = strcspn(product, " \r\n");
    if (!size || size >= sizeof(entry->version))
        return -EINVAL;
    memcpy(entry->version, product, size);
    entry->version[size] = 0;
    return 0;
}

static int get_entries(int dir, boot_entry entries[4], size_t *count)
{
    int scan = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan < 0)
        return -errno;
    DIR *directory = fdopendir(scan);
    if (!directory) {
        close(scan);
        return -errno;
    }
    int result = 0;
    *count = 0;
    for (;;) {
        errno = 0;
        struct dirent *next = readdir(directory);
        if (!next) {
            result = -errno;
            break;
        }
        boot_entry current = {0};
        if (!entry_name(next->d_name, &current))
            continue;
        if (*count == 4) {
            result = -EINVAL;
            break;
        }
        result = entry_read(dir, &current);
        if (result)
            break;
        entries[(*count)++] = current;
    }
    closedir(directory);
    return result;
}

static int entry_write_kind(int dir, char slot, uint64_t order, const char *version, bool trial)
{
    char filename[32], data[640];
    if (trial)
        snprintf(filename, sizeof(filename), "nopen-%c+2.conf", low(slot));
    else
        snprintf(filename, sizeof(filename), "nopen-%c.conf", low(slot));
    int length = snprintf(data, sizeof(data),
        "title NopenOS %s · Yuva %c\nsort-key nopenos\nversion %016" PRIu64 "\n"
        "linux /nopen/%c/vmlinuz-zen\ninitrd /nopen/%c/initramfs\n"
        "options console=tty0 console=ttyS0,115200 panic=3 oops=panic "
        "nopen.ota=1 nopen.slot=%c nopen.version=%s nopenium=orbit\n",
        version, slot, order, low(slot), low(slot), slot, version);
    if (length < 0 || (size_t)length >= sizeof(data))
        return -EINVAL;
    int fd = start_temp(dir, ".nopen-entry-new");
    if (fd < 0)
        return fd;
    return publish(fd, dir, ".nopen-entry-new", filename, write_all(fd, data, (size_t)length));
}

static npa_status prepare(nopen_api_ctx_t *ctx, EVP_PKEY *key, const ota_manifest *m,
                          int image, int active, int passive, int entries_dir, int slot_dir,
                          char slot, const char *running, ota_progress progress, void *user)
{
    boot_entry entries[4];
    size_t count = 0;
    if (get_entries(entries_dir, entries, &count))
        return NPA_IO;
    bool confirmed = false;
    uint64_t order = 0, kernel, initrd;
    for (size_t i = 0; i < count; ++i) {
        boot_entry *entry = &entries[i];
        if (entry->order > order)
            order = entry->order;
        if (entry->slot == slot)
            confirmed |= !entry->trial && !strcmp(entry->version, running);
    }
    if (!confirmed || ota_version_compare(running, m->version) != 1)
        return NPA_DENIED;
    if (!components(image, m->size, &kernel, &initrd))
        return NPA_INVALID;
    npa_status status = ota_manifest_verify(m, key);
    if (status == NPA_OK)
        status = ota_verify_image(ctx, image, m);
    if (status != NPA_OK || order == 9999999999999999)
        return status != NPA_OK ? status : NPA_LIMIT;
    /* Clear the passive boot entries before overwriting either of their assets. */
    for (size_t i = 0; i < count; ++i)
        if (entries[i].slot != slot && unlinkat(entries_dir, entries[i].name, 0) < 0)
            return NPA_IO;
    if (sync_dir(entries_dir))
        return NPA_IO;

    status = ota_stage_progress(ctx, key, m, image, active, passive, progress, user);
    if (status != NPA_OK)
        return status;
    int rc = copy_asset(ctx, passive, 24, kernel, slot_dir, ".kernel-new", "vmlinuz-zen");
    if (!rc)
        rc = copy_asset(ctx, passive, 24 + kernel, initrd, slot_dir, ".initramfs-new", "initramfs");
    if (rc == -ECANCELED || (!rc && npa_cancelled(ctx)))
        return NPA_CANCELLED;
    if (rc)
        return NPA_IO;
    if (entry_write_kind(entries_dir, slot == 'A' ? 'B' : 'A', order + 1, m->version, true))
        return NPA_IO;
    return NPA_OK;
}

npa_status ota_publish_trial_progress(nopen_api_ctx_t *ctx, EVP_PKEY *key, const ota_manifest *m,
                                      int image, int active, int passive, int esp,
                                      char slot, const char *running,
                                      ota_progress progress, void *user)
{
    if (!ctx || !m || !running || !slot_valid(slot))
        return NPA_INVALID;
    int entries = openat(esp, "loader/entries", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int directory = openat(esp, slot == 'A' ? "nopen/b" : "nopen/a",
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    npa_status status = entries >= 0 && directory >= 0 ?
        prepare(ctx, key, m, image, active, passive, entries, directory, slot, running, progress, user) : NPA_IO;
    if (entries >= 0)
        close(entries);
    if (directory >= 0)
        close(directory);
    return status;
}

npa_status ota_publish_trial(nopen_api_ctx_t *ctx, EVP_PKEY *key, const ota_manifest *m,
                             int image, int active, int passive, int esp,
                             char slot, const char *running)
{
    return ota_publish_trial_progress(ctx, key, m, image, active, passive, esp, slot, running, NULL, NULL);
}

static int confirm_entry(int dir, const boot_entry *trial)
{
    char stable[32], data[1024];
    snprintf(stable, sizeof(stable), "nopen-%c.conf", low(trial->slot));
    int source = openat(dir, trial->name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (source < 0)
        return -errno;
    ssize_t bytes = read(source, data, sizeof(data));
    close(source);
    if (bytes <= 0 || (size_t)bytes == sizeof(data))
        return -EIO;

    /* The boot loader renamed this file on FAT before Linux mounted it.
       Create a fresh durable confirmed entry before removing the trial. */
    const char *temporary = ".nopen-confirm-new";
    int fd = start_temp(dir, temporary);
    if (fd < 0)
        return fd;
    int rc = publish(fd, dir, temporary, stable, write_all(fd, data, (size_t)bytes));
    if (rc)
        return rc;
    if (unlinkat(dir, trial->name, 0) < 0)
        return -errno;
    return sync_dir(dir);
}

npa_status ota_commit_trial(int esp, char running_slot, const char *running_version)
{
    if (!slot_valid(running_slot) || !running_version)
        return NPA_INVALID;
    int dir = openat(esp, "loader/entries", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return NPA_IO;
    boot_entry entries[4], *stable = NULL, *trial = NULL;
    size_t count = 0;
    npa_status status = get_entries(dir, entries, &count) ? NPA_IO : NPA_OK;
    for (size_t i = 0; status == NPA_OK && i < count; ++i) {
        boot_entry *entry = &entries[i];
        if (entry->slot != running_slot || strcmp(entry->version, running_version))
            continue;
        boot_entry **match = entry->trial ? &trial : &stable;
        if (*match)
            status = NPA_INVALID;
        else
            *match = entry;
    }
    if (status == NPA_OK) {
        if (stable && trial) {
            /* A power loss after publishing the durable entry may leave the trial beside it. */
            if (unlinkat(dir, trial->name, 0) < 0 || sync_dir(dir))
                status = NPA_IO;
        } else if (trial) {
            if (confirm_entry(dir, trial))
                status = NPA_IO;
        } else if (!stable) {
            status = NPA_NOT_FOUND;
        }
    }
    close(dir);
    return status;
}

static bool slot_assets_exist(int esp, char slot)
{
    char kernel[32], initrd[32];
    snprintf(kernel, sizeof(kernel), "nopen/%c/vmlinuz-zen", low(slot));
    snprintf(initrd, sizeof(initrd), "nopen/%c/initramfs", low(slot));
    return faccessat(esp, kernel, R_OK, 0) == 0 && faccessat(esp, initrd, R_OK, 0) == 0;
}

npa_status ota_inspect_slots(int esp, char running_slot, const char *running_version,
                             ota_slot_state *out)
{
    if (!slot_valid(running_slot) || !running_version || !out)
        return NPA_INVALID;
    memset(out, 0, sizeof(*out));
    out->active_slot = running_slot;
    out->passive_slot = running_slot == 'A' ? 'B' : 'A';
    int dir = openat(esp, "loader/entries", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return NPA_IO;
    boot_entry entries[4];
    size_t count = 0;
    npa_status status = get_entries(dir, entries, &count) ? NPA_IO : NPA_OK;
    close(dir);
    if (status != NPA_OK)
        return status;
    bool passive_assets = slot_assets_exist(esp, out->passive_slot);
    for (size_t i = 0; i < count; ++i) {
        const boot_entry *entry = &entries[i];
        if (entry->slot == running_slot) {
            if (!entry->trial && !strcmp(entry->version, running_version))
                out->active_healthy = true;
        } else {
            if (!entry->trial && passive_assets) {
                out->passive_has_rollback = true;
                snprintf(out->passive_version, sizeof(out->passive_version), "%s", entry->version);
            } else if (entry->trial) {
                out->passive_has_trial = true;
                if (!out->passive_version[0])
                    snprintf(out->passive_version, sizeof(out->passive_version), "%s", entry->version);
            }
        }
    }
    return NPA_OK;
}

npa_status ota_rollback_slot(int esp, char running_slot, const char *running_version)
{
    if (!slot_valid(running_slot) || !running_version)
        return NPA_INVALID;
    char passive = running_slot == 'A' ? 'B' : 'A';
    if (!slot_assets_exist(esp, passive))
        return NPA_NOT_FOUND;
    int dir = openat(esp, "loader/entries", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return NPA_IO;
    boot_entry entries[4];
    const boot_entry *target = NULL;
    size_t count = 0;
    uint64_t max_order = 0;
    npa_status status = get_entries(dir, entries, &count) ? NPA_IO : NPA_OK;
    for (size_t i = 0; status == NPA_OK && i < count; ++i) {
        if (entries[i].order > max_order)
            max_order = entries[i].order;
        if (entries[i].slot == passive && !entries[i].trial)
            target = &entries[i];
    }
    if (status == NPA_OK) {
        if (!target)
            status = NPA_NOT_FOUND;
        else if (max_order == 9999999999999999)
            status = NPA_LIMIT;
        else if (entry_write_kind(dir, passive, max_order + 1, target->version, false))
            status = NPA_IO;
    }
    close(dir);
    return status;
}
