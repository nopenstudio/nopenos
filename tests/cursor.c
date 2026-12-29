#define _POSIX_C_SOURCE 200809L
#include "cursor.h"
#include "cursor_theme.h"
#include "ncp.h"

#include <assert.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static _Thread_local bool measure;
static _Thread_local unsigned allocations, frees;

void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);
void *__real_realloc(void *, size_t);
void __real_free(void *);

void *__wrap_malloc(size_t size)
{
    allocations += measure;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    allocations += measure;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *pointer, size_t size)
{
    allocations += measure;
    frees += measure && pointer != NULL;
    return __real_realloc(pointer, size);
}

void __wrap_free(void *pointer)
{
    frees += measure && pointer != NULL;
    __real_free(pointer);
}

static uint64_t cpu_ns(void)
{
    struct timespec value;
    assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value));
    return (uint64_t)value.tv_sec * 1000000000 + (uint64_t)value.tv_nsec;
}

static void check_policy(void)
{
    struct npi_cursor_policy policy;
    npi_cursor_policy_init(&policy, 1000);
    assert(npi_cursor_sample(&policy, 1000, 1250, 0).size == 40);
    assert(!npi_cursor_sample(&policy, 1000, 1250, 0).deadline);
    for (unsigned i = 1; i <= 6; ++i) {
        npi_cursor_motion(&policy, 1000 + 34 * i, 50, 0);
        assert(npi_cursor_sample(&policy, 1000 + 34 * i, 1000, 15).quality <= NPI_CURSOR_FAST);
    }
    assert(policy.quality == NPI_CURSOR_FAST);
    npi_cursor_policy_init(&policy, 1000);
    for (unsigned i = 0; i < 6; ++i) {
        uint64_t now = 1010 + 65 * i;
        npi_cursor_motion(&policy, now, i % 2 ? -60 : 60, 1);
        struct npi_cursor_sample frame = npi_cursor_sample(&policy, now, 1000, 30);
        if (i == 3)
            assert(frame.quality == NPI_CURSOR_SHAKE && frame.size < 64);
        if (i == 5)
            assert(frame.quality == NPI_CURSOR_STRONG);
    }
    assert(npi_cursor_sample(&policy, 1530, 1250, 30).size == 120);
    assert(npi_cursor_sample(&policy, 2034, 1000, 15).size == 96);
    assert(npi_cursor_sample(&policy, 2036, 1000, 15).quality == NPI_CURSOR_IDLE);
    assert(npi_cursor_sample(&policy, 2297, 1000, 15).size == 32);
    assert(!npi_cursor_sample(&policy, 2297, 1000, 15).deadline);
    policy.accessible = policy.reduced = true;
    assert(npi_cursor_sample(&policy, 2297, 1500, 60).quality == NPI_CURSOR_ACCESSIBLE);
    assert(npi_cursor_sample(&policy, 2490, 1500, 60).size == 192);
    assert(!npi_cursor_sample(&policy, 2490, 1500, 60).deadline);
    const unsigned rates[] = {15, 20, 30, 60};
    for (unsigned i = 0; i < sizeof(rates) / sizeof(*rates); ++i) {
        unsigned fps = rates[i];
        assert(npi_cursor_frame_index(0, fps) == 0);
        assert(npi_cursor_frame_index(1000 / fps - 1, fps) == 0);
        assert(npi_cursor_frame_index(1000 / fps, fps) == 1);
        assert(npi_cursor_frame_index(1987, fps) == 2 * fps - 1);
        assert(npi_cursor_frame_index(3987, fps) == 4 * fps - 1);
        assert(npi_cursor_frame_index(4000, fps) == 0);
    }
    puts("PASS normal/fast/shake/strong, 180/700/260 ms, 125/150% DPI, reduced motion and 15/20/30/60 FPS phase");
}

static void check_hotspot(void)
{
    const uint8_t rgba[] = {255,0,0,0, 200,200,200,255, 200,0,0,200, 0,0,0,0};
    const struct npi_cursor_image source = {rgba, 2, 2, 1, 0};
    struct npi_cursor_view view = {0};
    const unsigned sizes[] = {16, 32, 48, 64, 96, 128, 192};
    uint32_t target[200 * 200];
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i) {
        memset(target, 0, sizeof(target));
        npi_cursor_scale(&view, source, sizes[i]);
        struct npi_damage rect = npi_cursor_area(&view, 100, 10, 200, 200);
        assert(rect.x + view.hot_x == 100 && rect.y + view.hot_y == 10);
        npi_cursor_blend(&view, target, 200, 200, 200, 100, 10);
        assert(!target[10 * 200 + 99] && target[10 * 200 + 100] == 0x00c8c8c8u);
        assert(npi_cursor_area(&view, 0, 0, 200, 200).width == sizes[i] - view.hot_x);
    }
    npi_cursor_static(&view);
    assert(view.size == 16 && !view.hot_x && !view.hot_y && (view.pixels[0] >> 24) == 255);
    puts("PASS hotspot, clipping, transparent RGB and 16 px fallback");
}

static void receive(struct npi_cursor_theme *theme, struct npi_cursor_view *view)
{
    struct pollfd fd = {npi_cursor_theme_fd(theme), POLLIN, 0};
    assert(poll(&fd, 1, 1000) == 1);
    npi_cursor_theme_receive(theme, view);
}

static void check_theme(const char *root)
{
    struct npi_cursor_theme *theme = npi_cursor_theme_open(root);
    assert(theme);
    struct npi_cursor_policy policy;
    struct npi_cursor_view view = {0};
    npi_cursor_policy_init(&policy, 1000);
    assert(!npi_cursor_theme_tick(theme, &policy, 1000, 1000, 60));
    receive(theme, &view);
    assert(view.size == 32 && view.hot_x == 1 && view.hot_y == 3);
    uint32_t serial = view.serial;
    struct pollfd fd = {npi_cursor_theme_fd(theme), POLLIN, 0};
    assert(!npi_cursor_theme_tick(theme, &policy, 1100, 1000, 60));
    assert(poll(&fd, 1, 0) == 0 && view.serial == serial);

    npi_cursor_motion(&policy, 1201, 14, 0);
    assert(npi_cursor_theme_tick(theme, &policy, 1201, 1000, 60) == 1267);
    receive(theme, &view);
    assert(npi_cursor_theme_tick(theme, &policy, 1266, 1000, 60) == 1267);
    assert(poll(&fd, 1, 0) == 0);
    assert(npi_cursor_theme_tick(theme, &policy, 1267, 1500, 60) == 1321);
    receive(theme, &view);
    assert(view.size == 48 && view.hot_x == 2 && view.hot_y == 3);

    for (unsigned i = 0; i < 7; ++i) {
        uint64_t now = 1401 + i * 75;
        npi_cursor_motion(&policy, now, i % 2 ? -94 : 94, 0);
        assert(npi_cursor_theme_tick(theme, &policy, now, 1000, 60) > now);
        receive(theme, &view);
    }
    assert(npi_cursor_theme_tick(theme, &policy, 2051, 1000, 60) == 2066);
    receive(theme, &view);
    assert(view.size == 96 && view.hot_x == 3 && view.hot_y == 7);
    assert(npi_cursor_theme_tick(theme, &policy, 2552, 1000, 60) > 2552);
    receive(theme, &view);
    assert(npi_cursor_theme_tick(theme, &policy, 2640, 1000, 60) > 2640);
    receive(theme, &view);
    assert(view.size > 32 && view.size < 96);
    assert(!npi_cursor_theme_tick(theme, &policy, 2813, 1000, 60));
    receive(theme, &view);
    assert(view.size == 32 && !npi_cursor_theme_tick(theme, &policy, 2900, 1000, 60));
    assert(poll(&fd, 1, 0) == 0);
    npi_cursor_theme_close(theme);
    puts("PASS NCP2 64/15, 128/15, 256/30, hotspot, easing and 64/0 with no idle timer");
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        check_policy();
        check_hotspot();
        return 0;
    }
    if (argc != 3)
        return 2;
    if (!strcmp(argv[1], "--theme")) {
        check_theme(argv[2]);
        return 0;
    }
    struct ncp_decoder *decoder = ncp_open(argv[1], argv[2]);
    if (!decoder)
        return 3;
    uint32_t width = ncp_width(decoder), height = ncp_height(decoder), frames = ncp_frames(decoder);
    uint64_t total = 0, peak = 0, scale_total = 0, scale_peak = 0;
    struct npi_cursor_view view = {0};
    unsigned target = width == 256 ? 96 : width == 128 ? 48 : 32;
    int result = 0;
    for (uint32_t i = 0; i < frames; ++i) {
        struct npi_damage damage;
        uint64_t start = cpu_ns();
        measure = true;
        const uint8_t *rgba = ncp_frame(decoder, i, &damage);
        measure = false;
        uint64_t elapsed = cpu_ns() - start;
        if (!rgba) {
            result = 4;
            break;
        }
        uint8_t hash[32];
        unsigned length = 0;
        assert(EVP_Digest(rgba, (size_t)width * height * 4, hash, &length, EVP_sha256(), NULL));
        assert(length == sizeof(hash));
        printf("%u ", i);
        for (unsigned j = 0; j < length; ++j)
            printf("%02x", hash[j]);
        putchar('\n');
        total += elapsed;
        if (elapsed > peak)
            peak = elapsed;
        start = cpu_ns();
        measure = true;
        npi_cursor_scale(&view, (struct npi_cursor_image){rgba, width, height, 0, 0}, target);
        measure = false;
        elapsed = cpu_ns() - start;
        scale_total += elapsed;
        if (elapsed > scale_peak)
            scale_peak = elapsed;
    }
    if (!result) {
        struct npi_damage damage;
        assert(ncp_frame(decoder, 0, &damage));
        assert(damage.width == width && damage.height == height);
        assert(!memcmp(ncp_idle(decoder), ncp_frame(decoder, 0, &damage), (size_t)width * height * 4));
        assert(!allocations && !frees);
        fprintf(stderr, "%ux%u frames=%u decode_mean_us=%.1f decode_peak_us=%.1f scale_mean_us=%.1f scale_peak_us=%.1f working_bytes=%zu output_bytes=%u alloc_count=%u free_count=%u\n",
                width, height, frames, total / (1000. * frames), peak / 1000.,
                scale_total / (1000. * frames), scale_peak / 1000.,
                ncp_working_bytes(decoder), target * target * 4, allocations, frees);
    }
    ncp_close(decoder);
    return result;
}
