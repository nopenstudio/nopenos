#define _POSIX_C_SOURCE 200809L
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

enum { NCP_HEADER = 20, NCP_RECORD = 32, NCP_MAX_EDGE = 1024, NCP_MAX_FRAMES = 240 };
#define NCP_NO_FRAME UINT32_MAX

struct ncp_patch {
    struct npi_damage box;
    uint32_t packed, raw;
    uint64_t offset;
};
struct ncp_decoder {
    const uint8_t *file;
    size_t file_bytes, image_bytes, scratch_bytes;
    uint32_t width, height, count, current;
    uint8_t *base, *image, *scratch;
    ZSTD_DCtx *zstd;
};

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static struct ncp_patch record(const struct ncp_decoder *d, uint32_t index)
{
    const uint8_t *p = d->file + NCP_HEADER + (size_t)index * NCP_RECORD;
    return (struct ncp_patch){{read32(p), read32(p + 4), read32(p + 8), read32(p + 12)},
        read32(p + 16), read32(p + 20), (uint64_t)read32(p + 28) << 32 | read32(p + 24)};
}

static int open_regular(const char *path, size_t limit, size_t *bytes)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > limit) {
        close(fd);
        return -1;
    }
    *bytes = (size_t)st.st_size;
    return fd;
}

static int validate_table(struct ncp_decoder *d)
{
    if (d->file_bytes < NCP_HEADER || memcmp(d->file, "NCP1", 4) || read32(d->file + 4) != 1)
        return 0;
    d->width = read32(d->file + 8);
    d->height = read32(d->file + 12);
    d->count = read32(d->file + 16);
    if (!d->width || !d->height || d->width > NCP_MAX_EDGE || d->height > NCP_MAX_EDGE ||
        !d->count || d->count > NCP_MAX_FRAMES || d->count > (d->file_bytes - NCP_HEADER) / NCP_RECORD)
        return 0;
    d->image_bytes = (size_t)d->width * d->height * 4;
    uint64_t minimum = NCP_HEADER + (uint64_t)d->count * NCP_RECORD;
    for (uint32_t i = 0; i < d->count; ++i) {
        struct ncp_patch p = record(d, i);
        if (!p.packed) {
            if (p.raw || p.offset || p.box.x || p.box.y || p.box.width || p.box.height)
                return 0;
            continue;
        }
        if (!i || p.box.x >= d->width || p.box.y >= d->height || !p.box.width || !p.box.height ||
            p.box.width > d->width - p.box.x || p.box.height > d->height - p.box.y ||
            p.raw != p.box.width * p.box.height * 4u || p.offset < minimum ||
            p.offset > d->file_bytes || p.packed > d->file_bytes - p.offset)
            return 0;
        minimum = p.offset + p.packed;
        if (p.raw > d->scratch_bytes)
            d->scratch_bytes = p.raw;
    }
    return 1;
}

int ncp_read_png(const char *path, uint8_t *rgba, uint32_t width, uint32_t height)
{
    size_t bytes;
    int fd = open_regular(path, 8u * 1024u * 1024u, &bytes);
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

struct ncp_decoder *ncp_open(const char *base_png, const char *patches)
{
    struct ncp_decoder *d = calloc(1, sizeof(*d));
    if (!d)
        return NULL;
    int fd = open_regular(patches, 96u * 1024u * 1024u, &d->file_bytes);
    if (fd >= 0) {
        void *mapping = mmap(NULL, d->file_bytes, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (mapping != MAP_FAILED)
            d->file = mapping;
    }
    if (d->file && validate_table(d)) {
        d->base = malloc(d->image_bytes);
        d->image = malloc(d->image_bytes);
        d->scratch = malloc(d->scratch_bytes ? d->scratch_bytes : 1);
        d->zstd = ZSTD_createDCtx();
        if (d->base && d->image && d->scratch && d->zstd &&
            !ZSTD_isError(ZSTD_DCtx_setParameter(d->zstd, ZSTD_d_windowLogMax, 23)) && ncp_read_png(base_png, d->base, d->width, d->height)) {
            memcpy(d->image, d->base, d->image_bytes);
            d->current = NCP_NO_FRAME;
            return d;
        }
    }
    ncp_close(d);
    return NULL;
}

void ncp_close(struct ncp_decoder *d)
{
    if (!d)
        return;
    if (d->file)
        munmap((void *)d->file, d->file_bytes);
    ZSTD_freeDCtx(d->zstd);
    free(d->scratch);
    free(d->image);
    free(d->base);
    free(d);
}

uint32_t ncp_width(const struct ncp_decoder *d) { return d->width; }
uint32_t ncp_height(const struct ncp_decoder *d) { return d->height; }
uint32_t ncp_frames(const struct ncp_decoder *d) { return d->count; }

size_t ncp_working_bytes(const struct ncp_decoder *d)
{
    return sizeof(*d) + 2 * d->image_bytes + d->scratch_bytes + ZSTD_sizeof_DCtx(d->zstd);
}

const uint8_t *ncp_frame(struct ncp_decoder *d, uint32_t index, struct npi_damage *damage)
{
    if (!d || !damage || index >= d->count)
        return NULL;
    *damage = (struct npi_damage){0};
    if (index == d->current)
        return d->image;

    struct ncp_patch p = record(d, index);
    if (p.packed) {
        const uint8_t *source = d->file + p.offset;
        if (ZSTD_getFrameContentSize(source, p.packed) != p.raw ||
            ZSTD_findFrameCompressedSize(source, p.packed) != p.packed ||
            ZSTD_decompressDCtx(d->zstd, d->scratch, p.raw, source, p.packed) != p.raw)
            return NULL;
    }
    const size_t pitch = (size_t)d->width * 4;
    if (d->current != NCP_NO_FRAME) {
        struct npi_damage previous = record(d, d->current).box;
        for (uint32_t row = previous.y; row < previous.y + previous.height; ++row) {
            size_t offset = row * pitch + previous.x * 4;
            memcpy(d->image + offset, d->base + offset, previous.width * 4u);
        }
        *damage = previous;
    } else {
        *damage = (struct npi_damage){0, 0, d->width, d->height};
    }
    for (uint32_t row = 0; row < p.box.height; ++row)
        memcpy(d->image + (p.box.y + row) * pitch + p.box.x * 4,
               d->scratch + (size_t)row * p.box.width * 4, p.box.width * 4u);
    *damage = npi_damage_join(*damage, p.box);
    d->current = index;
    return d->image;
}
