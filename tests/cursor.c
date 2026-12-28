#define _POSIX_C_SOURCE 200809L
#include "cursor.h"
#include "ncp.h"

#include <assert.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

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

int main(int argc, char **argv)
{
    if (argc == 1) {
        check_policy();
        check_hotspot();
        return 0;
    }
    if (argc != 3)
        return 2;
    struct ncp_decoder *decoder = ncp_open(argv[1], argv[2]);
    if (!decoder)
        return 3;
    uint32_t width = ncp_width(decoder), height = ncp_height(decoder), frames = ncp_frames(decoder);
    uint64_t total = 0, peak = 0, scale_total = 0, scale_peak = 0;
    struct npi_cursor_view view = {0};
    unsigned target = width >= 1024 ? 128 : width >= 512 ? 96 : width >= 128 ? 64 : width >= 64 ? 48 : 32;
    int result = 0;
    for (uint32_t i = 0; i < frames; ++i) {
        struct npi_damage damage;
        uint64_t start = cpu_ns();
        const uint8_t *rgba = ncp_frame(decoder, i, &damage);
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
        npi_cursor_scale(&view, (struct npi_cursor_image){rgba, width, height, 0, 0}, target);
        elapsed = cpu_ns() - start;
        scale_total += elapsed;
        if (elapsed > scale_peak)
            scale_peak = elapsed;
    }
    if (!result)
        fprintf(stderr, "%ux%u frames=%u decode_mean_us=%.1f decode_peak_us=%.1f scale_mean_us=%.1f scale_peak_us=%.1f working_bytes=%zu output_bytes=%u\n",
                width, height, frames, total / (1000. * frames), peak / 1000.,
                scale_total / (1000. * frames), scale_peak / 1000.,
                ncp_working_bytes(decoder), target * target * 4);
    ncp_close(decoder);
    return result;
}
