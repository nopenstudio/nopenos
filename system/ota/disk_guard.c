#define _GNU_SOURCE
#include "disk_guard.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static int resolve(const char *sys, dev_t device, char result[PATH_MAX])
{
    char lookup[PATH_MAX];
    int length = snprintf(lookup, sizeof(lookup), "%s/%u:%u", sys, major(device), minor(device));
    if (length < 0 || length >= PATH_MAX)
        return -ENAMETOOLONG;
    return realpath(lookup, result) ? 0 : -errno;
}

static bool is_child(const char *disk, const char *device)
{
    size_t len = strlen(disk);
    return !strncmp(disk, device, len) && (!device[len] || device[len] == '/');
}

static int holders(const char *device)
{
    char name[PATH_MAX];
    int n = snprintf(name, sizeof(name), "%s/holders", device);
    if (n < 0 || (size_t)n >= sizeof(name))
        return -ENAMETOOLONG;
    DIR *dir = opendir(name);
    if (!dir)
        return -errno;
    int result = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] != '.') {
            result = -EBUSY;
            break;
        }
    }
    if (!result && errno)
        result = -errno;
    closedir(dir);
    return result;
}

static int check_holders(const char *disk)
{
    int result = holders(disk);
    if (result)
        return result;
    DIR *dir = opendir(disk);
    if (!dir)
        return -errno;
    struct dirent *entry;
    for (;;) {
        errno = 0;
        entry = readdir(dir);
        if (!entry) {
            result = -errno;
            break;
        }
        char part[PATH_MAX], flag[PATH_MAX];
        if (entry->d_name[0] == '.')
            continue;
        int a = snprintf(part, sizeof(part), "%s/%s", disk, entry->d_name);
        int b = snprintf(flag, sizeof(flag), "%s/partition", part);
        if (a < 0 || b < 0 || (size_t)a >= sizeof(part) || (size_t)b >= sizeof(flag)) {
            result = -ENAMETOOLONG;
            break;
        }
        struct stat statbuf;
        if (stat(flag, &statbuf) == 0)
            result = holders(part);
        else if (errno != ENOENT && errno != ENOTDIR)
            result = -errno;
        if (result)
            break;
    }
    closedir(dir);
    return result;
}

static bool device_source(const char *source, dev_t *device)
{
    struct stat info;
    if (strncmp(source, "/dev/", 5) || stat(source, &info) < 0 || !S_ISBLK(info.st_mode))
        return false;
    *device = info.st_rdev;
    return true;
}

static int mounts(const char *disk, const char *sys, const char *filename)
{
    FILE *table = fopen(filename, "re");
    if (!table)
        return -errno;
    char *line = NULL;
    size_t capacity = 0;
    bool has_root = false;
    int result = 0;
    while (getline(&line, &capacity, table) >= 0) {
        unsigned maj, min;
        char mountpoint[PATH_MAX], device[PATH_MAX], source[PATH_MAX];
        if (sscanf(line, "%*u %*u %u:%u %*s %4095s", &maj, &min, mountpoint) != 3) {
            result = -EINVAL;
            break;
        }
        dev_t number = makedev(maj, min);
        bool root = !strcmp(mountpoint, "/");
        bool efi = !strcmp(mountpoint, "/boot/efi");
        const char *separator = strstr(line, " - ");
        if (!separator || sscanf(separator + 3, "%*s %4095s", source) != 1) {
            result = -EINVAL;
            break;
        }
        if (!maj && !device_source(source, &number)) {
            if (root || efi || !strncmp(source, "/dev/", 5)) {
                result = -ENODEV;
                break;
            }
            continue;
        }
        result = resolve(sys, number, device);
        if (result)
            break;
        if (is_child(disk, device)) {
            result = -EBUSY;
            break;
        }
        has_root |= root;
    }
    if ((!feof(table) || !has_root) && !result)
        result = -ENODEV;
    free(line);
    fclose(table);
    return result;
}

static int check_swaps(const char *disk, const char *sys, const char *filename)
{
    FILE *table = fopen(filename, "re");
    if (!table)
        return -errno;
    char *line = NULL;
    size_t capacity = 0;
    int result = getline(&line, &capacity, table) < 0 ? -EIO : 0;
    while (!result && getline(&line, &capacity, table) >= 0) {
        char path[PATH_MAX], type[16], device[PATH_MAX];
        dev_t number;
        if (sscanf(line, "%4095s %15s", path, type) != 2) {
            result = -EINVAL;
            break;
        }
        if (!strcmp(type, "file"))
            continue; /* Its hosting filesystem was checked above. */
        if (!device_source(path, &number)) {
            result = -ENODEV;
            break;
        }
        result = resolve(sys, number, device);
        if (!result && is_child(disk, device))
            result = -EBUSY;
    }
    if (ferror(table) && !result)
        result = -EIO;
    free(line);
    fclose(table);
    return result;
}

int ota_disk_guard(dev_t disk, const char *sys, const char *mountinfo, const char *swaps)
{
    char device[PATH_MAX], partition[PATH_MAX];
    int rc = resolve(sys, disk, device);
    if (rc)
        return rc;
    int len = snprintf(partition, sizeof(partition), "%s/partition", device);
    if (len < 0 || (size_t)len >= sizeof(partition))
        return -ENAMETOOLONG;
    struct stat fs;
    if (stat(partition, &fs) == 0 || errno != ENOENT)
        return -EPERM;
    rc = check_holders(device);
    if (!rc)
        rc = mounts(device, sys, mountinfo);
    if (!rc)
        rc = check_swaps(device, sys, swaps);
    return rc;
}
