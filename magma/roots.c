#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/roots.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int readonly(const char *path, unsigned long flags)
{
    if (mount(path, path, NULL, MS_BIND, NULL) < 0)
        return -errno;
    if (mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | flags, NULL) == 0)
        return 0;
    int error = errno;
    umount(path);
    return -error;
}

int magma_lock_roots(void)
{
    int result = readonly(CEKIRDEK_ROOT, MS_NOSUID | MS_NODEV);
    return result < 0 ? result : readonly(MAGMA_ROOT, MS_NOSUID | MS_NODEV);
}

static int directory(const char *path, uid_t owner, gid_t group, mode_t mode)
{
    if (mkdir(path, mode) < 0 && errno != EEXIST)
        return -errno;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    struct stat info;
    int result = 0;
    if (fstat(fd, &info) < 0)
        result = -errno;
    else if (info.st_uid != 0 && info.st_uid != owner)
        result = -EPERM;
    else if (fchown(fd, owner, group) < 0 || fchmod(fd, mode) < 0)
        result = -errno;
    close(fd);
    return result;
}

/* NOPEN_DATA bağlandığında standart Türkçe klasörler kullanıcının ev klasöründe hazırlanır. */
static int user_folders(void)
{
    static const char *const names[] = {"Belgeler", "Fotoğraflar", "İndirilenler", "Müzik", "Videolar"};
    int home = open(KABUK_ORBIT_HOME, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (home < 0)
        return -errno;
    int result = 0;
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); ++i) {
        if (mkdirat(home, names[i], 0700) < 0 && errno != EEXIST) {
            if (!result)
                result = -errno;
            continue;
        }
        int fd = openat(home, names[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            if (!result)
                result = -errno;
            continue;
        }
        struct stat info;
        if (fstat(fd, &info) < 0) {
            if (!result)
                result = -errno;
        } else if (info.st_uid != 0 && info.st_uid != MAGMA_SHELL_USER) {
            if (!result)
                result = -EPERM;
        } else if (fchown(fd, MAGMA_SHELL_USER, MAGMA_SHELL_USER) < 0 || fchmod(fd, 0700) < 0) {
            if (!result)
                result = -errno;
        }
        close(fd);
    }
    close(home);
    return result;
}

int magma_prepare_kabuk(void)
{
    int result = directory(KABUK_ROOT, 0, MAGMA_GROUP, 0755);
    if (!result)
        result = directory(KABUK_COMMON, 0, MAGMA_GROUP, 0755);
    if (!result)
        result = directory(KABUK_USERS, 0, MAGMA_GROUP, 0755);
    if (!result)
        result = directory(KABUK_BRIDGE, 0, MAGMA_GROUP, 0755);
    if (result)
        return result;

    struct stat legacy;
    const char previous[] = KABUK_ROOT "/user-2100";
    if (lstat(previous, &legacy) == 0 && S_ISDIR(legacy.st_mode) &&
        legacy.st_uid == MAGMA_SHELL_USER && (legacy.st_mode & 0777) == 0700 &&
        renameat2(AT_FDCWD, previous, AT_FDCWD, KABUK_ORBIT_HOME, RENAME_NOREPLACE) < 0 &&
        errno != EEXIST)
        return -errno;
    result = directory(KABUK_ORBIT_HOME, MAGMA_SHELL_USER, MAGMA_SHELL_USER, 0700);
    if (!result)
        (void)user_folders(); /* en iyi çaba: gezgin klasörleri istek üzerine de hazırlar */
    return result < 0 ? result : readonly(KABUK_COMMON, MS_NOSUID | MS_NODEV | MS_NOEXEC);
}


/* Standalone boots do not have an OTA partition map. Accept one labelled
 * ext4 volume, through a device descriptor kept open through mount. */
int magma_mount_data(void)
{
    DIR *block = opendir("/sys/class/block");
    if (!block)
        return -errno;
    int chosen = -1, result = -ENODEV;
    struct dirent *entry;
    while ((entry = readdir(block))) {
        if (entry->d_name[0] == '.' ||
            strspn(entry->d_name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") !=
            strlen(entry->d_name))
            continue;
        char path[272];
        int length = snprintf(path, sizeof(path), "/dev/%s", entry->d_name);
        if (length < 0 || (size_t)length >= sizeof(path))
            continue;
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0)
            continue;
        struct stat st;
        unsigned char super[136];
        static const unsigned char label[16] = "NOPEN_DATA";
        if (fstat(fd, &st) < 0 || !S_ISBLK(st.st_mode) ||
            pread(fd, super, sizeof(super), 1024) != sizeof(super) ||
            super[56] != 0x53 || super[57] != 0xef || memcmp(super + 120, label, sizeof(label))) {
            close(fd);
            continue;
        }
        if (chosen >= 0) {
            close(fd);
            result = -EEXIST;
            break;
        }
        chosen = fd;
        result = 0;
    }
    closedir(block);
    if (!result) {
        char path[48];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", chosen);
        if (mount(path, KABUK_ROOT, "ext4", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
            result = -errno;
        else {
            result = magma_prepare_kabuk();
            if (result)
                umount(KABUK_ROOT);
        }
    }
    if (chosen >= 0)
        close(chosen);
    return result;
}
