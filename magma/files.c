#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/files.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

const char *const magma_files_standard[5] = {"Belgeler", "Fotoğraflar", "İndirilenler", "Müzik", "Videolar"};

#define OPEN_DIR (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)

static size_t utf8_extra(unsigned char c)
{
    return c < 0x80 ? 0 : (c >> 5) == 6 ? 1 : (c >> 4) == 14 ? 2 : (c >> 3) == 30 ? 3 : 9;
}

static int utf8_valid(const unsigned char *text, size_t length, int allow_controls)
{
    for (size_t i = 0; i < length;) {
        unsigned char c = text[i];
        size_t extra = utf8_extra(c);
        if (extra > 3 || i + extra >= length)
            return 0;
        if (c < 0x80 && ((c < 0x20 && (!allow_controls || (c != '\n' && c != '\t' && c != '\r'))) || c == 0x7f))
            return 0;
        for (size_t j = 1; j <= extra; ++j)
            if ((text[i + j] & 0xc0) != 0x80)
                return 0;
        if ((extra == 1 && c < 0xc2) || (c == 0xe0 && text[i + 1] < 0xa0) || (c == 0xf0 && text[i + 1] < 0x90) ||
            (c == 0xed && text[i + 1] > 0x9f) || (c == 0xf4 && text[i + 1] > 0x8f) || c > 0xf4)
            return 0;
        i += extra + 1;
    }
    return 1;
}

int magma_files_name_check(const char *name)
{
    size_t length = name ? strlen(name) : 0;
    if (!length || length >= MAGMA_FILES_NAME || !strcmp(name, ".") || !strcmp(name, ".."))
        return -EINVAL;
    if (strchr(name, '/') || !utf8_valid((const unsigned char *)name, length, 0))
        return -EINVAL;
    return 0;
}

int magma_files_path_check(const char *relative)
{
    if (!relative)
        return -EINVAL;
    size_t length = strlen(relative);
    if (!length)
        return 0;
    if (length >= MAGMA_FILES_PATH || relative[0] == '/' || relative[length - 1] == '/')
        return -EACCES;
    const char *part = relative;
    while (*part) {
        const char *end = strchr(part, '/');
        size_t size = end ? (size_t)(end - part) : strlen(part);
        char name[MAGMA_FILES_NAME];
        if (!size || size >= sizeof(name))
            return -EACCES;
        memcpy(name, part, size);
        name[size] = 0;
        if (magma_files_name_check(name) < 0)
            return -EACCES;
        part = end ? end + 1 : part + size;
    }
    return 0;
}

int magma_files_open_dir(int root_fd, const char *relative)
{
    int check = magma_files_path_check(relative);
    if (check < 0)
        return check;
    int current = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (current < 0)
        return -errno;
    const char *part = relative;
    while (*part) {
        const char *end = strchr(part, '/');
        size_t size = end ? (size_t)(end - part) : strlen(part);
        char name[MAGMA_FILES_NAME];
        memcpy(name, part, size);
        name[size] = 0;
        int next = openat(current, name, OPEN_DIR);
        int saved = errno;
        close(current);
        if (next < 0)
            return -saved;
        current = next;
        part = end ? end + 1 : part + size;
    }
    return current;
}

int magma_files_prepare_home(int home_fd, uid_t owner, gid_t group)
{
    for (unsigned i = 0; i < sizeof(magma_files_standard) / sizeof(*magma_files_standard); ++i) {
        const char *name = magma_files_standard[i];
        if (mkdirat(home_fd, name, 0700) < 0 && errno != EEXIST)
            return -errno;
        int fd = openat(home_fd, name, OPEN_DIR);
        if (fd < 0)
            return -errno;
        struct stat info;
        int result = fstat(fd, &info) < 0 ? -errno : 0;
        if (!result && owner != (uid_t)-1 && info.st_uid != owner && fchown(fd, owner, group) < 0)
            result = -errno;
        close(fd);
        if (result)
            return result;
    }
    return 0;
}

static int has_suffix(const char *name, const char *suffix)
{
    size_t a = strlen(name), b = strlen(suffix);
    return a > b && !strcasecmp(name + a - b, suffix);
}

static int in_list(const char *name, const char *const *suffixes)
{
    for (; *suffixes; ++suffixes)
        if (has_suffix(name, *suffixes))
            return 1;
    return 0;
}

static void classify(magma_file_entry *entry)
{
    static const char *const script[] = {".ns", ".nbl", ".nst", NULL};
    static const char *const image[] = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg", NULL};
    static const char *const audio[] = {".mp3", ".wav", ".ogg", ".flac", ".m4a", ".opus", NULL};
    static const char *const video[] = {".mp4", ".mkv", ".webm", ".avi", ".mov", NULL};
    static const char *const document[] = {".txt", ".md", ".json", ".pdf", ".doc", ".docx", ".odt", ".rtf", ".csv", NULL};
    static const char *const plain[] = {".ns", ".nst", ".txt", ".md", ".json", NULL};
    entry->kind = entry->folder ? MAGMA_FILE_FOLDER : in_list(entry->name, script) ? MAGMA_FILE_SCRIPT :
                  in_list(entry->name, image) ? MAGMA_FILE_IMAGE : in_list(entry->name, audio) ? MAGMA_FILE_AUDIO :
                  in_list(entry->name, video) ? MAGMA_FILE_VIDEO : in_list(entry->name, document) ? MAGMA_FILE_DOCUMENT :
                  MAGMA_FILE_OTHER;
    entry->text = !entry->folder && in_list(entry->name, plain);
}

const char *magma_files_kind_name(unsigned kind)
{
    static const char *const names[] = {"Dosya", "Klasör", "NopenScript", "Belge", "Görsel", "Ses", "Video"};
    return kind < sizeof(names) / sizeof(*names) ? names[kind] : names[0];
}

static void size_label(magma_file_entry *entry)
{
    if (entry->folder) {
        snprintf(entry->size_text, sizeof(entry->size_text), "—");
        return;
    }
    static const char *const units[] = {"B", "KB", "MB", "GB", "TB"};
    uint64_t whole = entry->size, tenth = 0;
    unsigned unit = 0;
    while (whole >= 1024 && unit < 4) {
        tenth = (whole % 1024) * 10 / 1024;
        whole /= 1024;
        ++unit;
    }
    if (unit)
        snprintf(entry->size_text, sizeof(entry->size_text), "%u,%u %s", (unsigned)whole, (unsigned)tenth, units[unit]);
    else
        snprintf(entry->size_text, sizeof(entry->size_text), "%u B", (unsigned)whole);
}

static void date_label(magma_file_entry *entry)
{
    static const char *const months[] = {"Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran",
                                         "Temmuz", "Ağustos", "Eylül", "Ekim", "Kasım", "Aralık"};
    time_t when = (time_t)entry->modified;
    struct tm local;
    if (!localtime_r(&when, &local)) {
        snprintf(entry->date_text, sizeof(entry->date_text), "—");
        return;
    }
    snprintf(entry->date_text, sizeof(entry->date_text), "%d %s %d  %02d:%02d", local.tm_mday % 100,
             months[(unsigned)local.tm_mon % 12], (local.tm_year + 1900) % 10000, local.tm_hour % 100,
             local.tm_min % 100);
}

static int compare(const void *left, const void *right)
{
    const magma_file_entry *a = left, *b = right;
    if (a->folder != b->folder)
        return b->folder - a->folder;
    int result = strcasecmp(a->name, b->name);
    return result ? result : strcmp(a->name, b->name);
}

int magma_files_list(int root_fd, const char *relative, magma_file_entry *entries, size_t capacity, size_t *count)
{
    if (!entries || !count)
        return -EINVAL;
    *count = 0;
    int fd = magma_files_open_dir(root_fd, relative);
    if (fd < 0)
        return fd;
    DIR *folder = fdopendir(fd);
    if (!folder) {
        int saved = errno;
        close(fd);
        return -saved;
    }
    struct dirent *item;
    while (*count < capacity && (item = readdir(folder))) {
        struct stat info;
        if (item->d_name[0] == '.' || !strcmp(item->d_name, "lost+found") ||
            magma_files_name_check(item->d_name) < 0 ||
            fstatat(dirfd(folder), item->d_name, &info, AT_SYMLINK_NOFOLLOW) < 0 ||
            (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode)))
            continue;
        magma_file_entry *entry = &entries[(*count)++];
        memset(entry, 0, sizeof(*entry));
        memcpy(entry->name, item->d_name, strlen(item->d_name) + 1); /* uzunluk name_check ile sınırlı */
        entry->folder = S_ISDIR(info.st_mode);
        entry->size = entry->folder ? 0 : (uint64_t)info.st_size;
        entry->modified = (int64_t)info.st_mtime;
        classify(entry);
        size_label(entry);
        date_label(entry);
    }
    closedir(folder);
    qsort(entries, *count, sizeof(*entries), compare);
    return 0;
}

static int parent_open(int root_fd, const char *relative, const char *name)
{
    int check = magma_files_name_check(name);
    if (check < 0)
        return check;
    return magma_files_open_dir(root_fd, relative);
}

int magma_files_make_dir(int root_fd, const char *relative, const char *name)
{
    int parent = parent_open(root_fd, relative, name);
    if (parent < 0)
        return parent;
    int result = mkdirat(parent, name, 0700) < 0 ? -errno : 0;
    close(parent);
    return result;
}

int magma_files_remove(int root_fd, const char *relative, const char *name)
{
    int parent = parent_open(root_fd, relative, name);
    if (parent < 0)
        return parent;
    struct stat info;
    int result = 0;
    if (fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) < 0)
        result = -errno;
    else if (S_ISDIR(info.st_mode))
        result = unlinkat(parent, name, AT_REMOVEDIR) < 0 ? -errno : 0;
    else if (S_ISREG(info.st_mode))
        result = unlinkat(parent, name, 0) < 0 ? -errno : 0;
    else
        result = -EPERM;
    close(parent);
    return result;
}

int magma_files_rename(int root_fd, const char *relative, const char *name, const char *replacement)
{
    int parent = parent_open(root_fd, relative, name);
    if (parent < 0)
        return parent;
    struct stat info;
    int result = magma_files_name_check(replacement);
    if (!result && fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) < 0)
        result = -errno;
    else if (!result && !S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode))
        result = -EPERM;
    if (!result)
        result = renameat2(parent, name, parent, replacement, RENAME_NOREPLACE) < 0 ? -errno : 0;
    close(parent);
    return result;
}

int magma_files_preview(int root_fd, const char *relative, const char *name, char *out, size_t capacity)
{
    if (!out || capacity < 2)
        return -EINVAL;
    out[0] = 0;
    int parent = parent_open(root_fd, relative, name);
    if (parent < 0)
        return parent;
    int fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int saved = errno;
    close(parent);
    if (fd < 0)
        return -saved;
    struct stat info;
    ssize_t got = -1;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode)) {
        got = read(fd, out, capacity - 1);
        saved = errno;
    } else {
        saved = EPERM;
    }
    close(fd);
    if (got < 0)
        return -saved;
    size_t length = (size_t)got;
    /* Kesilmiş son UTF-8 dizisini at, böylece önizleme her zaman geçerlidir. */
    if ((size_t)got == capacity - 1) {
        size_t start = length;
        while (start && ((unsigned char)out[start - 1] & 0xc0) == 0x80)
            --start;
        if (start && utf8_extra((unsigned char)out[start - 1]) > length - start)
            length = start - 1;
    }
    out[length] = 0;
    if (!utf8_valid((const unsigned char *)out, length, 1) || memchr(out, 0, length))
        return out[0] = 0, -EILSEQ;
    return (int)length;
}
