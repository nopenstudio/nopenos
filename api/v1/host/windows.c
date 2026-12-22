#define _WIN32_WINNT 0x0602
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>

#include "nopen_host_api1.h"
#include "internal.h"

#include <wchar.h>

typedef NTSTATUS (NTAPI *create_file_fn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                         PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *set_file_fn)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
typedef ULONG (NTAPI *status_error_fn)(NTSTATUS);

struct npa_system_host {
    HANDLE assets, save, input, output;
    create_file_fn create;
    set_file_fn set;
    status_error_fn error;
    bool console;
    uint64_t serial;
};

static npa_status status_win(DWORD error)
{
    switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND: return NPA_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
    case ERROR_CANT_ACCESS_FILE:
    case ERROR_DIRECTORY:
    case ERROR_INVALID_NAME:
    case ERROR_SHARING_VIOLATION: return NPA_DENIED;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY: return NPA_NOMEM;
    default: return NPA_IO;
    }
}

static npa_status authorize(void *user, npa_service service)
{
    npa_system_host *host = user;
    switch (service) {
    case NPA_CONSOLE: return host->console ? NPA_OK : NPA_DENIED;
    case NPA_ASSETS: return host->assets != INVALID_HANDLE_VALUE ? NPA_OK : NPA_DENIED;
    case NPA_SAVE: return host->save != INVALID_HANDLE_VALUE ? NPA_OK : NPA_DENIED;
    default: return NPA_DENIED;
    }
}

static npa_status wide_to_utf8(const WCHAR *text, size_t len, npa_buf *out)
{
    if (!len)
        return npa_alloc_buf(0, out);
    if (len > INT_MAX)
        return NPA_LIMIT;
    int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, (int)len,
                                    NULL, 0, NULL, NULL);
    if (!bytes)
        return NPA_INVALID;
    npa_buf result;
    npa_status status = npa_alloc_buf((size_t)bytes, &result);
    if (status != NPA_OK)
        return status;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, (int)len,
                            result.data, bytes, NULL, NULL) != bytes) {
        npa_buf_free(&result);
        return NPA_INVALID;
    }
    *out = result;
    return NPA_OK;
}

static int utf8_to_wide(npa_span text, WCHAR *wide, int capacity)
{
    if (!text.len)
        return 0;
    if (text.len > INT_MAX)
        return -1;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data, (int)text.len, wide, capacity);
    return n ? n : -1;
}

static npa_status write_raw(HANDLE handle, nopen_api_ctx_t *ctx, npa_span bytes)
{
    size_t at = 0;
    while (at < bytes.len) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        DWORD requested = bytes.len - at > 16384 ? 16384 : (DWORD)(bytes.len - at), written;
        if (!WriteFile(handle, bytes.data + at, requested, &written, NULL))
            return status_win(GetLastError());
        if (!written)
            return NPA_IO;
        at += written;
    }
    return NPA_OK;
}

static npa_status console_write(void *user, nopen_api_ctx_t *ctx, npa_span text)
{
    npa_system_host *host = user;
    DWORD mode;
    if (!GetConsoleMode(host->output, &mode))
        return write_raw(host->output, ctx, text);
    for (size_t at = 0; at < text.len;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t end = text.len - at > 2048 ? at + 2048 : text.len;
        while (end < text.len && ((unsigned char)text.data[end] & 0xc0) == 0x80)
            --end;
        WCHAR wide[2048];
        int len = utf8_to_wide((npa_span){text.data + at, end - at}, wide, 2048);
        if (len <= 0)
            return NPA_INVALID;
        for (DWORD done = 0, written; done < (DWORD)len; done += written) {
            if (npa_cancelled(ctx))
                return NPA_CANCELLED;
            if (!WriteConsoleW(host->output, wide + done, (DWORD)len - done, &written, NULL) || !written)
                return NPA_IO;
        }
        at = end;
    }
    return NPA_OK;
}

static npa_status read_console_key(HANDLE handle, nopen_api_ctx_t *ctx, WCHAR *out)
{
    while (!npa_cancelled(ctx)) {
        DWORD ready = WaitForSingleObject(handle, 1);
        if (ready == WAIT_TIMEOUT)
            continue;
        if (ready != WAIT_OBJECT_0)
            return NPA_IO;
        INPUT_RECORD record;
        DWORD count;
        if (!ReadConsoleInputW(handle, &record, 1, &count))
            return status_win(GetLastError());
        if (count && record.EventType == KEY_EVENT && record.Event.KeyEvent.bKeyDown &&
            record.Event.KeyEvent.uChar.UnicodeChar) {
            *out = record.Event.KeyEvent.uChar.UnicodeChar;
            return NPA_OK;
        }
    }
    return NPA_CANCELLED;
}

static npa_status read_redirected(HANDLE handle, nopen_api_ctx_t *ctx, size_t limit, npa_buf *out)
{
    DWORD type = GetFileType(handle);
    if (type != FILE_TYPE_DISK && type != FILE_TYPE_PIPE)
        return NPA_IO;
    npa_builder line = {0};
    npa_status status = NPA_OK;
    bool too_long = false;
    for (;;) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        if (type == FILE_TYPE_PIPE) {
            DWORD available;
            if (!PeekNamedPipe(handle, NULL, 0, NULL, &available, NULL)) {
                DWORD error = GetLastError();
                if (error == ERROR_BROKEN_PIPE)
                    break;
                status = status_win(error);
                break;
            }
            if (!available) {
                Sleep(1);
                continue;
            }
        }
        DWORD count;
        char ch;
        if (!ReadFile(handle, &ch, 1, &count, NULL)) {
            status = status_win(GetLastError());
            break;
        }
        if (!count || ch == '\n') {
            if (!count && !line.len && !too_long)
                status = NPA_EMPTY;
            break;
        }
        if (!too_long) {
            status = npa_add(&line, &ch, 1, limit);
            if (status == NPA_LIMIT) {
                too_long = true;
                status = NPA_OK;
            }
            if (status != NPA_OK)
                break;
        }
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

static npa_status console_read(void *user, nopen_api_ctx_t *ctx, size_t limit, npa_buf *out)
{
    npa_system_host *host = user;
    DWORD mode;
    if (!GetConsoleMode(host->input, &mode))
        return read_redirected(host->input, ctx, limit, out);
    npa_builder line = {0};
    npa_status status;
    bool too_long = false;
    for (;;) {
        WCHAR key;
        status = read_console_key(host->input, ctx, &key);
        if (status != NPA_OK || key == '\r' || key == '\n')
            break;
        if (key == 0x1a && !line.len) {
            status = NPA_EMPTY;
            break;
        }
        if (too_long)
            continue;
        if (key == '\b') {
            if (line.len) {
                WCHAR previous;
                memcpy(&previous, line.data + line.len - sizeof(previous), sizeof(previous));
                line.len -= sizeof(previous);
                if (previous >= 0xdc00 && previous <= 0xdfff && line.len) {
                    memcpy(&previous, line.data + line.len - sizeof(previous), sizeof(previous));
                    if (previous >= 0xd800 && previous <= 0xdbff)
                        line.len -= sizeof(previous);
                }
            }
        } else {
            status = npa_add(&line, (const char *)&key, sizeof(key), limit * sizeof(key));
            if (status == NPA_LIMIT) {
                too_long = true;
                status = NPA_OK;
            }
            if (status != NPA_OK)
                break;
        }
    }
    if (status == NPA_OK && too_long)
        status = NPA_LIMIT;
    if (status == NPA_OK) {
        npa_buf utf8 = {0};
        status = wide_to_utf8((const WCHAR *)line.data, line.len / sizeof(WCHAR), &utf8);
        if (status == NPA_OK && utf8.len > limit)
            status = NPA_LIMIT;
        if (status == NPA_OK)
            *out = utf8;
        else
            npa_buf_free(&utf8);
    }
    free(line.data);
    return status;
}

static npa_status console_clear(void *user, nopen_api_ctx_t *ctx)
{
    (void)ctx;
    npa_system_host *host = user;
    CONSOLE_SCREEN_BUFFER_INFO info;
    COORD start = {0};
    DWORD written;
    if (!GetConsoleScreenBufferInfo(host->output, &info))
        return NPA_IO;
    DWORD cells = (DWORD)info.dwSize.X * (DWORD)info.dwSize.Y;
    if (!FillConsoleOutputCharacterW(host->output, L' ', cells, start, &written) ||
        !FillConsoleOutputAttribute(host->output, info.wAttributes, cells, start, &written) ||
        !SetConsoleCursorPosition(host->output, start))
        return NPA_IO;
    return NPA_OK;
}

static npa_status monotonic_us(void *user, uint64_t *out)
{
    (void)user;
    LARGE_INTEGER counter, frequency;
    if (!QueryPerformanceCounter(&counter) || !QueryPerformanceFrequency(&frequency) ||
        counter.QuadPart < 0 || frequency.QuadPart <= 0)
        return NPA_IO;
    uint64_t whole = (uint64_t)(counter.QuadPart / frequency.QuadPart);
    if (whole > (UINT64_MAX - 999999) / 1000000)
        return NPA_RANGE;
    double part = (double)(counter.QuadPart % frequency.QuadPart) / (double)frequency.QuadPart;
    *out = whole * 1000000 + (uint64_t)(part * 1000000);
    return NPA_OK;
}

static npa_status utc_us(void *user, int64_t *out)
{
    (void)user;
    FILETIME now;
    GetSystemTimePreciseAsFileTime(&now);
    uint64_t us = (((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime) / 10;
    *out = (int64_t)us - INT64_C(11644473600000000);
    return NPA_OK;
}

static npa_status sleep_us(void *user, nopen_api_ctx_t *ctx, uint32_t us)
{
    (void)user;
    if (!npa_cancelled(ctx))
        Sleep(us / 1000 + (us % 1000 != 0));
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

static npa_status check_handle(HANDLE handle, bool directory)
{
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(handle, &info))
        return status_win(GetLastError());
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory ||
        (!directory && info.nNumberOfLinks != 1))
        return NPA_DENIED;
    return NPA_OK;
}

/* NT relative handles resolve one validated component without traversing reparse points. */
static npa_status open_relative(npa_system_host *host, HANDLE root, const WCHAR *name,
                                ACCESS_MASK access, ULONG disposition, bool directory, HANDLE *out)
{
    size_t length = wcslen(name) * sizeof(*name);
    UNICODE_STRING component = {(USHORT)length, (USHORT)length, (PWSTR)name};
    OBJECT_ATTRIBUTES attrs = {
        .Length = sizeof(attrs), .RootDirectory = root, .ObjectName = &component,
        .Attributes = OBJ_CASE_INSENSITIVE,
    };
    IO_STATUS_BLOCK io;
    HANDLE handle;
    const ULONG synchronous = 0x20u, open_reparse = 0x00200000u;
    ULONG options = synchronous | open_reparse | (directory ? 1u : 0x40u);
    NTSTATUS status = host->create(&handle, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &attrs, &io,
                                   NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   disposition, options, NULL, 0);
    if (status < 0)
        return status_win(host->error(status));
    npa_status checked = check_handle(handle, directory);
    if (checked != NPA_OK)
        CloseHandle(handle);
    else
        *out = handle;
    return checked;
}

static npa_status parent_dir(npa_system_host *host, HANDLE root, npa_span path, bool full,
                             HANDLE *out, WCHAR leaf[256])
{
    HANDLE dir;
    if (!DuplicateHandle(GetCurrentProcess(), root, GetCurrentProcess(), &dir,
                         0, FALSE, DUPLICATE_SAME_ACCESS))
        return status_win(GetLastError());
    for (size_t start = 0; start < path.len;) {
        const char *slash = memchr(path.data + start, '/', path.len - start);
        size_t end = slash ? (size_t)(slash - path.data) : path.len;
        int len = utf8_to_wide((npa_span){path.data + start, end - start}, leaf, 255);
        if (len <= 0) {
            CloseHandle(dir);
            return NPA_INVALID;
        }
        leaf[len] = L'\0';
        if (!slash && !full)
            break;
        HANDLE next;
        npa_status status = open_relative(host, dir, leaf, FILE_LIST_DIRECTORY | FILE_TRAVERSE,
                                          1u, true, &next);
        CloseHandle(dir);
        if (status != NPA_OK)
            return status;
        dir = next;
        start = end + 1;
    }
    *out = dir;
    return NPA_OK;
}

static npa_status read_file(HANDLE file, nopen_api_ctx_t *ctx, npa_buf *out)
{
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file, &size))
        return status_win(GetLastError());
    if (size.QuadPart < 0 || size.QuadPart > NPA_MAX_BYTES)
        return NPA_LIMIT;
    npa_builder data = {0};
    npa_status status = NPA_OK;
    char chunk[16384];
    while (status == NPA_OK) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        DWORD n;
        if (!ReadFile(file, chunk, sizeof(chunk), &n, NULL)) {
            status = status_win(GetLastError());
            break;
        }
        if (!n)
            break;
        status = npa_add(&data, chunk, n, NPA_MAX_BYTES);
    }
    if (status == NPA_OK)
        status = npa_finish(&data, out);
    free(data.data);
    return status;
}

static bool mark_delete(HANDLE file)
{
    FILE_DISPOSITION_INFO disposition = {TRUE};
    return SetFileInformationByHandle(file, FileDispositionInfo, &disposition, sizeof(disposition)) != FALSE;
}

/* FileRenameInformation uses a directory handle and does not traverse the destination leaf. */
typedef struct {
    BOOLEAN replace;
    HANDLE root;
    ULONG length;
    WCHAR name[256];
} rename_info;

static npa_status save_file(npa_system_host *host, HANDLE dir, const WCHAR *leaf,
                            nopen_api_ctx_t *ctx, npa_span bytes)
{
    HANDLE existing;
    npa_status status = open_relative(host, dir, leaf, 0, 1u, false, &existing);
    if (status == NPA_OK)
        CloseHandle(existing);
    else if (status != NPA_NOT_FOUND)
        return status;

    HANDLE file;
    WCHAR temp[64];
    for (unsigned attempt = 0; attempt < 256; ++attempt) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        if (swprintf(temp, 64, L".npa-%lx-%llx", (unsigned long)GetCurrentProcessId(),
                     (unsigned long long)++host->serial) < 0)
            return NPA_IO;
        status = open_relative(host, dir, temp, FILE_WRITE_DATA | DELETE, 2u, false, &file);
        if (status != NPA_IO)
            break;
    }
    if (status != NPA_OK)
        return status;
    status = write_raw(file, ctx, bytes);
    if (status == NPA_OK && !FlushFileBuffers(file))
        status = status_win(GetLastError());
    if (status == NPA_OK && npa_cancelled(ctx))
        status = NPA_CANCELLED;
    if (status == NPA_OK) {
        size_t length = wcslen(leaf) * sizeof(*leaf);
        rename_info info = {.replace = TRUE, .root = dir, .length = (ULONG)length};
        memcpy(info.name, leaf, length);
        IO_STATUS_BLOCK io;
        ULONG wire_size = (ULONG)(offsetof(rename_info, name) + length);
        NTSTATUS renamed = host->set(file, &io, &info, wire_size, (FILE_INFORMATION_CLASS)10);
        if (renamed < 0)
            status = status_win(host->error(renamed));
    }
    if (status != NPA_OK)
        mark_delete(file);
    CloseHandle(file);
    return status;
}

static npa_status list_dir(HANDLE dir, nopen_api_ctx_t *ctx, npa_value *out)
{
    union { max_align_t align; unsigned char bytes[32768]; } batch;
    npa_value *names = NULL;
    size_t count = 0, cap = 0;
    FILE_INFO_BY_HANDLE_CLASS query = FileIdBothDirectoryRestartInfo;
    npa_status status = NPA_OK;
    while (status == NPA_OK) {
        if (npa_cancelled(ctx)) {
            status = NPA_CANCELLED;
            break;
        }
        if (!GetFileInformationByHandleEx(dir, query, batch.bytes, sizeof(batch.bytes))) {
            DWORD error = GetLastError();
            if (error != ERROR_NO_MORE_FILES && error != ERROR_FILE_NOT_FOUND)
                status = status_win(error);
            break;
        }
        query = FileIdBothDirectoryInfo;
        size_t offset = 0;
        for (;;) {
            const FILE_ID_BOTH_DIR_INFO *item = (const void *)(batch.bytes + offset);
            size_t header = offsetof(FILE_ID_BOTH_DIR_INFO, FileName);
            if (offset > sizeof(batch.bytes) - header ||
                item->FileNameLength > sizeof(batch.bytes) - offset - header ||
                item->FileNameLength % sizeof(WCHAR)) {
                status = NPA_IO;
                break;
            }
            if (!(item->FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE))) {
                npa_buf utf8 = {0};
                status = wide_to_utf8(item->FileName, item->FileNameLength / sizeof(WCHAR), &utf8);
                if (status == NPA_OK && npa_path_validate((npa_span){utf8.data, utf8.len}) == NPA_OK) {
                    if (count == NPA_MAX_ITEMS)
                        status = NPA_LIMIT;
                    if (status == NPA_OK && count == cap) {
                        size_t next_cap = cap ? cap * 2 : 16;
                        npa_value *next = realloc(names, next_cap * sizeof(*names));
                        if (!next)
                            status = NPA_NOMEM;
                        else {
                            cap = next_cap;
                            names = next;
                        }
                    }
                    if (status == NPA_OK) {
                        status = npa_adopt(NPA_TEXT, utf8.data, utf8.len, 0, &names[count]);
                        if (status == NPA_OK) {
                            utf8.data = NULL;
                            ++count;
                        }
                    }
                }
                npa_buf_free(&utf8);
            }
            if (status != NPA_OK || !item->NextEntryOffset)
                break;
            if (item->NextEntryOffset < header || item->NextEntryOffset > sizeof(batch.bytes) - offset) {
                status = NPA_IO;
                break;
            }
            offset += item->NextEntryOffset;
        }
    }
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
    HANDLE root = service == NPA_ASSETS ? host->assets : host->save;
    WCHAR leaf[256];
    HANDLE dir;
    npa_status status = parent_dir(host, root, path, op == NPA_FILE_LIST, &dir, leaf);
    if (status != NPA_OK)
        return status;
    if (op == NPA_FILE_LIST) {
        status = list_dir(dir, ctx, value);
    } else if (op == NPA_FILE_WRITE) {
        status = save_file(host, dir, leaf, ctx, bytes);
    } else {
        ACCESS_MASK access = op == NPA_FILE_READ ? FILE_READ_DATA : op == NPA_FILE_DELETE ? DELETE : 0;
        HANDLE file;
        status = open_relative(host, dir, leaf, access, 1u, false, &file);
        if (status == NPA_OK) {
            if (op == NPA_FILE_READ)
                status = read_file(file, ctx, buffer);
            else if (op == NPA_FILE_DELETE) {
                if (npa_cancelled(ctx))
                    status = NPA_CANCELLED;
                else if (!mark_delete(file))
                    status = status_win(GetLastError());
            }
            CloseHandle(file);
        }
    }
    CloseHandle(dir);
    return status;
}

static npa_status open_root(const char *path, HANDLE *out)
{
    if (!path)
        return NPA_OK;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (!needed)
        return NPA_INVALID;
    WCHAR *wide = malloc((size_t)needed * sizeof(*wide));
    if (!wide)
        return NPA_NOMEM;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, needed)) {
        free(wide);
        return NPA_INVALID;
    }
    HANDLE dir = CreateFileW(wide, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD error = GetLastError();
    free(wide);
    if (dir == INVALID_HANDLE_VALUE)
        return status_win(error);
    npa_status status = check_handle(dir, true);
    if (status == NPA_OK)
        *out = dir;
    else
        CloseHandle(dir);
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
    host->assets = host->save = INVALID_HANDLE_VALUE;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC create = GetProcAddress(ntdll, "NtCreateFile");
    FARPROC set = GetProcAddress(ntdll, "NtSetInformationFile");
    FARPROC error = GetProcAddress(ntdll, "RtlNtStatusToDosError");
    _Static_assert(sizeof(create_file_fn) == sizeof(FARPROC), "Windows function pointer ABI");
    _Static_assert(sizeof(set_file_fn) == sizeof(FARPROC), "Windows function pointer ABI");
    _Static_assert(sizeof(status_error_fn) == sizeof(FARPROC), "Windows function pointer ABI");
    memcpy(&host->create, &create, sizeof(create));
    memcpy(&host->set, &set, sizeof(set));
    memcpy(&host->error, &error, sizeof(error));
    npa_status status = create && set && error ? open_root(assets, &host->assets) : NPA_IO;
    if (status == NPA_OK)
        status = open_root(save, &host->save);
    if (status != NPA_OK) {
        npa_system_host_destroy(host);
        return status;
    }
    host->console = console;
    host->input = GetStdHandle(STD_INPUT_HANDLE);
    host->output = GetStdHandle(STD_OUTPUT_HANDLE);
    *out = host;
    *callbacks = (npa_host){
        .user = host, .platform = "Windows", .authorize = authorize, .terminal_write = console_write,
        .terminal_read = console_read, .terminal_clear = console_clear, .monotonic_us = monotonic_us,
        .unix_us = utc_us, .sleep_us = sleep_us, .file = filesystem,
    };
    return NPA_OK;
}

void npa_system_host_destroy(npa_system_host *host)
{
    if (!host)
        return;
    if (host->assets != INVALID_HANDLE_VALUE)
        CloseHandle(host->assets);
    if (host->save != INVALID_HANDLE_VALUE)
        CloseHandle(host->save);
    free(host);
}
