#ifndef NOPENIUM_CURSOR_H
#define NOPENIUM_CURSOR_H

#include "cursor_policy.h"
#include "nopenos/nopenium.h"

#define NPI_CURSOR_VIEW_MAX 192u

struct npi_cursor_image {
    const uint8_t *rgba;
    uint32_t width, height, hot_x, hot_y;
};

struct npi_cursor_view {
    uint32_t size, hot_x, hot_y, serial;
    uint32_t pixels[NPI_CURSOR_VIEW_MAX * NPI_CURSOR_VIEW_MAX];
};

void npi_cursor_static(struct npi_cursor_view *);
void npi_cursor_scale(struct npi_cursor_view *, struct npi_cursor_image, uint32_t size);
struct npi_damage npi_cursor_area(const struct npi_cursor_view *, uint32_t x, uint32_t y, uint32_t width, uint32_t height);
void npi_cursor_blend(const struct npi_cursor_view *, uint32_t *dst, uint32_t stride,
                      uint32_t width, uint32_t height, uint32_t x, uint32_t y);

#endif
