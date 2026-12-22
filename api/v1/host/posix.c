#define _POSIX_C_SOURCE 200809L
#include "nopen_host_api1.h"
#include "internal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct npa_system_host {
    int assets, save;
    bool console;
    uint64_t serial;
    char input[4096];
    size_t pos, len;
};

static npa_status from_errno(int error)
{
    switch (error) {
    case ENOENT: return NPA_NOT_FOUND;
    case ELOOP:
    case EACCES:
    case ENOTDIR:
    case EPERM: return NPA_DENIED;
    case ENOMEM: return NPA_NOMEM;
    default: return NPA_IO;
    }
}

static npa_status authorize(void *user, npa_service service)
{
    npa_system_host *host = user;
    switch (service) {
    case NPA_CONSOLE: return host->console ? NPA_OK : NPA_DENIED;
    case NPA_ASSETS: return host->assets >= 0 ? NPA_OK : NPA_DENIED;
    case NPA_SAVE: return host->save >= 0 ? NPA_OK : NPA_DENIED;
    default: return NPA_DENIED;
    }
}

static npa_status write_fd(int fd, nopen_api_ctx_t *ctx, npa_span data, bool terminal)
{
    size_t at = 0;
    while (at < data.len) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t size = data.len - at;
        if (terminal) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT};
            int ready = poll(&pfd, 1, 1);
            if (ready < 0 && errno != EINTR)
                return from_errno(errno);
            if (ready <= 0)
                continue;
            if (!(pfd.revents & POLLOUT))
                return NPA_IO;
            /* A portable minimum atomic pipe write fits in a ready pipe. */
            if (size > 512)
                size = 512;
        } else if (size > 65536) {
            size = 65536;
        }
        ssize_t n = write(fd, data.data + at, size);
        if (n < 0 && (errno == EINTR || (terminal && errno == EAGAIN)))
            continue;
        if (n <= 0)
            return NPA_IO;
        at += (size_t)n;
    }
    return NPA_OK;
}

static npa_status console_write(void *user, nopen_api_ctx_t *ctx, npa_span bytes)
{
    (void)user;
    return write_fd(STDOUT_FILENO, ctx, bytes, true);
}

static npa_status console_read(void *user, nopen_api_ctx_t *ctx, size_t limit, npa_buf *out)
{
    npa_system_host *host = user;
    npa_builder line = {0};
    npa_status status = NPA_OK;
    bool too_long = false;
    for (;;) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        if (host->pos == host->len) {
            struct pollfd pfd = {.fd = STDIN_FILENO, .events = POLLIN};
            int ready = poll(&pfd, 1, 1);
            if (ready < 0 && errno != EINTR) {
                status = from_errno(errno);
                break;
            }
            if (ready <= 0)
                continue;
            ssize_t n = read(STDIN_FILENO, host->input, sizeof(host->input));
            if (n < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (n < 0) {
                status = from_errno(errno);
                break;
            }
            if (!n) {
                if (!line.len && !too_long)
                    status = NPA_EMPTY;
                break;
            }
            host->pos = 0;
            host->len = (size_t)n;
        }
        char *start = host->input + host->pos;
        const char *end = memchr(start, '\n', host->len - host->pos);
        size_t len = end ? (size_t)(end - start) : host->len - host->pos;
        if (!too_long) {
            status = npa_add(&line, start, len, limit);
            if (status == NPA_LIMIT) {
                too_long = true;
                status = NPA_OK;
            }
            if (status != NPA_OK)
                break;
        }
        host->pos += len + (end != NULL);
        if (end)
            break;
    }
    if (status == NPA_OK && too_long)
        status = NPA_LIMIT;
    if (status == NPA_OK) {
        if (line.len && line.data[line.len - 1] == '\r')
            line.data[--line.len] = '\0';
        status = npa_finish(&line, out);
    }
    free(line.data);
    return status;
}

static npa_status console_clear(void *user, nopen_api_ctx_t *ctx)
{
    if (!isatty(STDOUT_FILENO))
        return NPA_IO;
    return console_write(user, ctx, NPA_LITERAL("\x1b[2J\x1b[H"));
}

static npa_status monotonic_us(void *user, uint64_t *out)
{
    (void)user;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) == -1 || now.tv_sec < 0 ||
        (uint64_t)now.tv_sec > (UINT64_MAX - 999999u) / 1000000u)
        return NPA_IO;
    *out = (uint64_t)now.tv_sec * 1000000u + (uint64_t)now.tv_nsec / 1000u;
    return NPA_OK;
}

static npa_status utc_us(void *user, int64_t *out)
{
    (void)user;
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) == -1 ||
        now.tv_sec > (INT64_MAX - 999999) / 1000000 || now.tv_sec < INT64_MIN / 1000000)
        return NPA_IO;
    *out = (int64_t)now.tv_sec * INT64_C(1000000) + now.tv_nsec / 1000;
    return NPA_OK;
}

static npa_status sleep_us(void *user, nopen_api_ctx_t *ctx, uint32_t us)
{
    (void)user;
    struct timespec delay = {.tv_sec = us / 1000000u, .tv_nsec = (long)(us % 1000000u) * 1000};
    while (!npa_cancelled(ctx)) {
        if (nanosleep(&delay, &delay) == 0)
            return NPA_OK;
        if (errno != EINTR)
            return from_errno(errno);
    }
    return NPA_CANCELLED;
}

static npa_status parent_dir(int root, npa_span path, bool full, int *out, char leaf[256])
{
    int dir = openat(root, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir == -1)
        return from_errno(errno);
    for (size_t start = 0; start < path.len;) {
        const char *slash = memchr(path.data + start, '/', path.len - start);
        size_t end = slash ? (size_t)(slash - path.data) : path.len;
        memcpy(leaf, path.data + start, end - start);
        leaf[end - start] = '\0';
        if (!slash && !full)
            break;
        int next = openat(dir, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int error = errno;
        close(dir);
        if (next == -1)
            return from_errno(error);
        dir = next;
        start = end + 1;
    }
    *out = dir;
    return NPA_OK;
}

static bool ordinary_file(const struct stat *st)
{
    return S_ISREG(st->st_mode) && st->st_nlink == 1;
}

static npa_status check_leaf(int dir, const char *leaf)
{
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        struct stat st;
        if (fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW) == -1)
            return from_errno(errno);
        /* A concurrent atomic rename can detach the inode during stat. */
        if (S_ISREG(st.st_mode) && st.st_nlink == 0)
            continue;
        return ordinary_file(&st) ? NPA_OK : NPA_DENIED;
    }
    return NPA_IO;
}

static npa_status read_file(int dir, const char *leaf, nopen_api_ctx_t *ctx, npa_buf *out)
{
    npa_status status = check_leaf(dir, leaf);
    if (status != NPA_OK)
        return status;
    int fd = openat(dir, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1)
        return from_errno(errno);
    struct stat st;
    if (fstat(fd, &st) == -1)
        status = from_errno(errno);
    else if (!ordinary_file(&st))
        status = NPA_DENIED;
    else if (st.st_size < 0 || (uint64_t)st.st_size > NPA_MAX_BYTES)
        status = NPA_LIMIT;

    npa_builder data = {0};
    char chunk[16384];
    while (status == NPA_OK) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n == 0)
            break;
        if (n < 0) {
            if (errno != EINTR)
                status = from_errno(errno);
            continue;
        }
        status = npa_add(&data, chunk, (size_t)n, NPA_MAX_BYTES);
    }
    close(fd);
    if (status == NPA_OK)
        status = npa_finish(&data, out);
    free(data.data);
    return status;
}

static npa_status save_file(npa_system_host *host, int dir, const char *leaf,
                            nopen_api_ctx_t *ctx, npa_span bytes)
{
    npa_status status = check_leaf(dir, leaf);
    if (status != NPA_OK && status != NPA_NOT_FOUND)
        return status;
    char temp[64];
    int fd = -1;
    for (unsigned tries = 0; tries < 256 && fd == -1; ++tries) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        snprintf(temp, sizeof(temp), ".npa-%" PRIxMAX "-%" PRIx64,
                 (uintmax_t)getpid(), ++host->serial);
        fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd == -1 && errno != EEXIST)
            return from_errno(errno);
    }
    if (fd == -1)
        return NPA_IO;

    status = write_fd(fd, ctx, bytes, false);
    if (status == NPA_OK && fsync(fd) == -1)
        status = from_errno(errno);
    if (close(fd) == -1 && status == NPA_OK)
        status = from_errno(errno);
    if (status == NPA_OK && npa_cancelled(ctx))
        status = NPA_CANCELLED;
    if (status == NPA_OK && renameat(dir, temp, dir, leaf) == -1)
        status = from_errno(errno);
    if (status != NPA_OK)
        unlinkat(dir, temp, 0);
    else if (fsync(dir) == -1)
        status = from_errno(errno);
    return status;
}

static npa_status list_dir(int dir, nopen_api_ctx_t *ctx, npa_value *out)
{
    DIR *stream = fdopendir(dir);
    if (!stream) {
        npa_status status = from_errno(errno);
        close(dir);
        return status;
    }

    npa_value *names = NULL;
    size_t count = 0, cap = 0;
    npa_status status = NPA_OK;
    while (status == NPA_OK) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) {
            if (errno)
                status = from_errno(errno);
            break;
        }
        npa_span name = {entry->d_name, strlen(entry->d_name)};
        struct stat st;
        if (npa_path_validate(name) != NPA_OK ||
            fstatat(dir, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1 ||
            (!ordinary_file(&st) && !S_ISDIR(st.st_mode)))
            continue;
        if (count == NPA_MAX_ITEMS) {
            status = NPA_LIMIT;
            break;
        }
        if (count == cap) {
            size_t next_cap = cap ? cap * 2 : 16;
            npa_value *next = realloc(names, next_cap * sizeof(*names));
            if (!next) {
                status = NPA_NOMEM;
                break;
            }
            names = next;
            cap = next_cap;
        }
        status = npa_string(name, &names[count]);
        if (status == NPA_OK)
            ++count;
    }
    closedir(stream);
    if (status == NPA_OK)
        status = npa_adopt(NPA_LIST, names, count, 1, out);
    if (status != NPA_OK) {
        while (count)
            npa_drop(names[--count]);
        free(names);
    }
    return status;
}

static npa_status filesystem(void *user, nopen_api_ctx_t *ctx, npa_service service, npa_file_op op,
                             npa_span path, npa_span bytes, npa_buf *buffer, npa_value *value)
{
    npa_system_host *host = user;
    int root = service == NPA_ASSETS ? host->assets : host->save;
    char leaf[256];
    int dir;
    npa_status status = parent_dir(root, path, op == NPA_FILE_LIST, &dir, leaf);
    if (status != NPA_OK)
        return status;
    switch (op) {
    case NPA_FILE_READ:
        status = read_file(dir, leaf, ctx, buffer);
        break;
    case NPA_FILE_WRITE:
        status = save_file(host, dir, leaf, ctx, bytes);
        break;
    case NPA_FILE_EXISTS:
        status = check_leaf(dir, leaf);
        break;
    case NPA_FILE_DELETE:
        status = check_leaf(dir, leaf);
        if (status == NPA_OK) {
            if (npa_cancelled(ctx))
                status = NPA_CANCELLED;
            else if (unlinkat(dir, leaf, 0) == -1)
                status = from_errno(errno);
        }
        break;
    case NPA_FILE_LIST:
        return list_dir(dir, ctx, value);
    }
    close(dir);
    return status;
}

npa_status npa_system_host_create(const char *assets, const char *save, bool console,
                                  npa_system_host **out, npa_host *callbacks)
{
    if (!out || !callbacks)
        return NPA_INVALID;
    npa_system_host *host = calloc(1, sizeof(*host));
    if (!host)
        return NPA_NOMEM;
    host->assets = host->save = -1;
    if (assets)
        host->assets = open(assets, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if ((!assets || host->assets >= 0) && save)
        host->save = open(save, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if ((assets && host->assets < 0) || (save && host->save < 0)) {
        npa_status status = from_errno(errno);
        npa_system_host_destroy(host);
        return status;
    }
    host->console = console;
    *out = host;
    *callbacks = (npa_host){
        .user = host,
#if defined(__ANDROID__)
        .platform = "Android",
#elif defined(__linux__)
        .platform = "Linux",
#else
        .platform = "POSIX",
#endif
        .authorize = authorize,
        .terminal_write = console_write,
        .terminal_read = console_read,
        .terminal_clear = console_clear,
        .monotonic_us = monotonic_us,
        .unix_us = utc_us,
        .sleep_us = sleep_us,
        .file = filesystem,
    };
    return NPA_OK;
}

void npa_system_host_destroy(npa_system_host *host)
{
    if (!host)
        return;
    if (host->assets >= 0)
        close(host->assets);
    if (host->save >= 0)
        close(host->save);
    free(host);
}
