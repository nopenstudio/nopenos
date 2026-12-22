#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#else
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__) && !defined(__ANDROID__)
#include <sys/random.h>
#endif
#endif
#include "nopen_host_api2.h"

static bool allow_random(void *permission) { return permission != NULL; }

static npa_status entropy(void *user, nopen_api_ctx_t *ctx, unsigned char *out, size_t len)
{
    (void)user;
#ifdef _WIN32
    while (len) {
        ULONG take = len > 65536u ? 65536u : (ULONG)len;
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        if (BCryptGenRandom(NULL, out, take, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            return NPA_IO;
        out += take;
        len -= take;
    }
#else
#if defined(__linux__) && !defined(__ANDROID__)
    while (len) {
        size_t take = len > 65536u ? 65536u : len;
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        ssize_t got = getrandom(out, take, GRND_NONBLOCK);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0 && errno == EAGAIN)
            return NPA_IO;
        if (got < 0 && errno == ENOSYS)
            break;
        if (got <= 0)
            return NPA_IO;
        out += got;
        len -= (size_t)got;
    }
#endif
    if (len) {
        int fd = open("/dev/urandom", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return NPA_IO;
        npa_status status = NPA_OK;
        while (len) {
            if (npa_cancelled(ctx)) {
                status = NPA_CANCELLED;
                break;
            }
            size_t take = len > 65536u ? 65536u : len;
            ssize_t got = read(fd, out, take);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                status = NPA_IO;
                break;
            }
            out += got;
            len -= (size_t)got;
        }
        close(fd);
        return status;
    }
#endif
    return NPA_OK;
}

static npa_status ticks(void *user, uint64_t *out)
{
    (void)user;
#ifdef _WIN32
    LARGE_INTEGER clock, frequency;
    if (!QueryPerformanceCounter(&clock) || !QueryPerformanceFrequency(&frequency) ||
        clock.QuadPart < 0 || frequency.QuadPart <= 0)
        return NPA_IO;
    uint64_t whole = (uint64_t)(clock.QuadPart / frequency.QuadPart);
    uint64_t rest = (uint64_t)(clock.QuadPart % frequency.QuadPart);
    uint64_t hz = (uint64_t)frequency.QuadPart;
    uint64_t nanos = rest > UINT64_MAX / 1000000000u ?
        (uint64_t)((long double)rest * 1000000000.0L / (long double)hz) : rest * 1000000000u / hz;
#else
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock) || clock.tv_sec < 0)
        return NPA_IO;
    uint64_t whole = (uint64_t)clock.tv_sec, nanos = (uint64_t)clock.tv_nsec;
#endif
    if (whole > (UINT64_MAX - nanos) / 1000000000u)
        return NPA_RANGE;
    *out = whole * 1000000000u + nanos;
    return NPA_OK;
}

npa_status npa2_configure_system(nopen_api_ctx_t *ctx, bool enable)
{
    npa2_host host = {enable ? (void *)ctx : NULL, allow_random, entropy, ticks};
    return npa2_configure(ctx, &host);
}
