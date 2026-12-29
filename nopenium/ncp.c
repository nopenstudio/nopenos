#define _POSIX_C_SOURCE 200809L
#define ZSTD_STATIC_LINKING_ONLY
#include "ncp.h"

#include <fcntl.h>
#include <png.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zstd.h>

enum { NCP2_HEADER = 24, NCP2_RECORD = 40, NCP2_MAX_EDGE = 256, NCP2_MAX_FRAMES = 120 };

struct ncp_patch {
    struct npi_damage box;
    uint32_t packed, raw, duration, changed;
    uint64_t offset;
};

struct ncp_decoder {
    const uint8_t *file;
    size_t file_bytes, image_bytes, scratch_bytes, workspace_bytes;
    uint32_t width, height, count, next;
    uint16_t end_ms[NCP2_MAX_FRAMES];
    uint8_t *base, *image, *scratch;
    void *workspace;
    ZSTD_DCtx *zstd;
};

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static struct ncp_patch record(const struct ncp_decoder *d, uint32_t index)
{
    const uint8_t *p = d->file + NCP2_HEADER + (size_t)index * NCP2_RECORD;
    return (struct ncp_patch){
        .box = {read32(p), read32(p + 4), read32(p + 8), read32(p + 12)},
        .packed = read32(p + 16), .raw = read32(p + 20), .duration = read32(p + 32),
        .changed = read32(p + 36), .offset = (uint64_t)read32(p + 28) << 32 | read32(p + 24)
    };
}

static int open_regular(const char *path, size_t limit, size_t *bytes)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > limit) {
        close(fd);
        return -1;
    }
    *bytes = (size_t)st.st_size;
    return fd;
}

static int validate_table(struct ncp_decoder *d)
{
    if (d->file_bytes < NCP2_HEADER || memcmp(d->file, "NCP2", 4) ||
        read32(d->file + 4) != 2 || read32(d->file + 20))
        return 0;
    d->width = read32(d->file + 8);
    d->height = read32(d->file + 12);
    d->count = read32(d->file + 16);
    if (!d->width || !d->height || d->width > NCP2_MAX_EDGE || d->height > NCP2_MAX_EDGE ||
        !d->count || d->count > NCP2_MAX_FRAMES || d->count > (d->file_bytes - NCP2_HEADER) / NCP2_RECORD)
        return 0;
    d->image_bytes = (size_t)d->width * d->height * 4;
    uint64_t minimum = NCP2_HEADER + (uint64_t)d->count * NCP2_RECORD;
    unsigned elapsed = 0;
    for (uint32_t i = 0; i < d->count; ++i) {
        struct ncp_patch p = record(d, i);
        if (!p.duration || p.duration > NCP_LOOP_MS - elapsed)
            return 0;
        elapsed += p.duration;
        d->end_ms[i] = (uint16_t)elapsed;
        if (!p.packed) {
            if (p.raw || p.offset || p.changed || p.box.x || p.box.y || p.box.width || p.box.height)
                return 0;
            continue;
        }
        if (!i || p.box.x >= d->width || p.box.y >= d->height || !p.box.width || !p.box.height ||
            p.box.width > d->width - p.box.x || p.box.height > d->height - p.box.y ||
            p.raw != p.box.width * p.box.height * 4u || !p.changed || p.changed > p.raw / 4u ||
            p.offset < minimum || p.offset > d->file_bytes || p.packed > d->file_bytes - p.offset)
            return 0;
        minimum = p.offset + p.packed;
        if (p.raw > d->scratch_bytes)
            d->scratch_bytes = p.raw;
    }
    return elapsed == NCP_LOOP_MS && minimum == d->file_bytes;
}

static int read_png(const char *path, uint8_t *rgba, uint32_t width, uint32_t height)
{
    size_t bytes;
    int fd = open_regular(path, 1024u * 1024u, &bytes);
    if (fd < 0)
        return 0;
    FILE *file = fdopen(fd, "rb");
    if (!file) {
        close(fd);
        return 0;
    }
    png_image png = {.version = PNG_IMAGE_VERSION};
    int ok = png_image_begin_read_from_stdio(&png, file) && png.width == width && png.height == height;
    png.format = PNG_FORMAT_RGBA;
    if (ok)
        ok = png_image_finish_read(&png, NULL, rgba, 0, NULL);
    png_image_free(&png);
    fclose(file);
    return ok;
}

struct ncp_decoder *ncp_open(const char *idle_png, const char *patches)
{
    struct ncp_decoder *d = calloc(1, sizeof(*d));
    if (!d)
        return NULL;
    int fd = open_regular(patches, 8u * 1024u * 1024u, &d->file_bytes);
    if (fd >= 0) {
        void *mapped = mmap(NULL, d->file_bytes, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (mapped != MAP_FAILED)
            d->file = mapped;
    }
    if (!d->file || !validate_table(d))
        goto fail;
    d->workspace_bytes = ZSTD_estimateDCtxSize();
    if (ZSTD_isError(d->workspace_bytes))
        goto fail;
    d->workspace = malloc(d->workspace_bytes);
    d->base = malloc(2 * d->image_bytes + d->scratch_bytes);
    if (!d->workspace || !d->base || !read_png(idle_png, d->base, d->width, d->height))
        goto fail;
    d->zstd = ZSTD_initStaticDCtx(d->workspace, d->workspace_bytes);
    if (!d->zstd)
        goto fail;
    d->image = d->base + d->image_bytes;
    d->scratch = d->image + d->image_bytes;
    memcpy(d->image, d->base, d->image_bytes);
    return d;
fail:
    ncp_close(d);
    return NULL;
}

void ncp_close(struct ncp_decoder *d)
{
    if (d) {
        if (d->file)
            munmap((void *)d->file, d->file_bytes);
        free(d->workspace);
        free(d->base);
        free(d);
    }
}

uint32_t ncp_width(const struct ncp_decoder *d) { return d->width; }
uint32_t ncp_height(const struct ncp_decoder *d) { return d->height; }
uint32_t ncp_frames(const struct ncp_decoder *d) { return d->count; }
const uint8_t *ncp_idle(const struct ncp_decoder *d) { return d->base; }

size_t ncp_working_bytes(const struct ncp_decoder *d)
{
    return sizeof(*d) + 2 * d->image_bytes + d->scratch_bytes + d->workspace_bytes;
}

unsigned ncp_at(const struct ncp_decoder *d, unsigned phase_ms, unsigned *end_ms)
{
    phase_ms %= NCP_LOOP_MS;
    unsigned low = 0, high = d->count - 1;
    while (low < high) {
        unsigned mid = low + (high - low) / 2;
        if (phase_ms < d->end_ms[mid])
            high = mid;
        else
            low = mid + 1;
    }
    *end_ms = d->end_ms[low];
    return low;
}

const uint8_t *ncp_frame(struct ncp_decoder *d, uint32_t index, struct npi_damage *damage)
{
    *damage = (struct npi_damage){0};
    if (index >= d->count)
        return NULL;
    if (index + 1 < d->next) {
        memcpy(d->image, d->base, d->image_bytes);
        d->next = 0;
        *damage = (struct npi_damage){0, 0, d->width, d->height};
    }
    while (d->next <= index) {
        struct ncp_patch p = record(d, d->next);
        if (p.packed) {
            const uint8_t *compressed = d->file + p.offset;
            if (ZSTD_findFrameCompressedSize(compressed, p.packed) != p.packed ||
                ZSTD_getFrameContentSize(compressed, p.packed) != p.raw ||
                ZSTD_decompressDCtx(d->zstd, d->scratch, p.raw, compressed, p.packed) != p.raw)
                return NULL;
            for (uint32_t row = 0; row < p.box.height; ++row) {
                uint8_t *dst = d->image + ((size_t)(p.box.y + row) * d->width + p.box.x) * 4u;
                const uint8_t *src = d->scratch + (size_t)row * p.box.width * 4u;
                for (uint32_t i = 0; i < p.box.width * 4u; ++i)
                    dst[i] ^= src[i];
            }
            *damage = npi_damage_join(*damage, p.box);
        }
        ++d->next;
    }
    return d->image;
}
