#include "cursor.h"

#include <stddef.h>

void npi_cursor_static(struct npi_cursor_view *view)
{
    static const uint16_t outline[] = {
        0xc000, 0xe000, 0xf000, 0xf800, 0xfc00, 0xfe00, 0xff00, 0xff80,
        0xffc0, 0xffe0, 0xfff0, 0xff00, 0xcf80, 0x87c0, 0x03e0, 0x01c0
    };
    view->size = 16;
    view->hot_x = view->hot_y = 0;
    ++view->serial;
    for (unsigned y = 0; y < 16; ++y)
        for (unsigned x = 0; x < 16; ++x) {
            unsigned bit = 0x8000u >> x;
            bool opaque = (outline[y] & bit) != 0;
            bool fill = y && y < 15 && (outline[y - 1] & outline[y + 1] &
                (outline[y] << 1) & (outline[y] >> 1) & bit);
            view->pixels[y * 16 + x] = opaque ? fill ? 0xfff2f4f8u : 0xff151923u : 0;
        }
}

struct sample_span { uint32_t first, limit, begin_weight, end_weight; };

static struct sample_span span(uint32_t index, uint32_t source, uint32_t target)
{
    uint32_t begin = index * source, end = (index + 1) * source;
    uint32_t first = begin / target, limit = (end + target - 1) / target;
    return (struct sample_span){first, limit, limit == first + 1 ? end - begin : (first + 1) * target - begin,
                                end - (limit - 1) * target};
}

static uint32_t to_argb(uint64_t red, uint64_t green, uint64_t blue, uint64_t alpha, uint32_t weight)
{
    uint64_t color_weight = (uint64_t)weight * 255;
    return (uint32_t)((alpha + weight / 2) / weight) << 24 |
           (uint32_t)((red + color_weight / 2) / color_weight) << 16 |
           (uint32_t)((green + color_weight / 2) / color_weight) << 8 |
           (uint32_t)((blue + color_weight / 2) / color_weight);
}

static uint32_t regular_sample(struct npi_cursor_image image, uint32_t left, uint32_t top,
                               uint32_t step_x, uint32_t step_y)
{
    uint64_t red = 0, green = 0, blue = 0, alpha = 0;
    for (uint32_t y = top; y < top + step_y; ++y) {
        const uint8_t *p = image.rgba + 4 * ((size_t)y * image.width + left);
        for (uint32_t x = 0; x < step_x; ++x, p += 4) {
            uint32_t a = p[3];
            alpha += a;
            red += p[0] * a;
            green += p[1] * a;
            blue += p[2] * a;
        }
    }
    return to_argb(red, green, blue, alpha, step_x * step_y);
}

static uint32_t weighted_sample(struct npi_cursor_image image, struct sample_span xs, struct sample_span ys,
                                uint32_t size)
{
    /* Integrate coverage using exact pixel areas. Premultiply before combining colors. */
    uint64_t red = 0, green = 0, blue = 0, alpha = 0;
    for (uint32_t y = ys.first; y < ys.limit; ++y) {
        uint32_t wy = y == ys.first ? ys.begin_weight : y + 1 == ys.limit ? ys.end_weight : size;
        const uint8_t *p = image.rgba + 4 * ((size_t)y * image.width + xs.first);
        for (uint32_t x = xs.first; x < xs.limit; ++x, p += 4) {
            uint32_t wx = x == xs.first ? xs.begin_weight : x + 1 == xs.limit ? xs.end_weight : size;
            uint32_t a = p[3] * wx * wy;
            alpha += a;
            red += (uint64_t)p[0] * a;
            green += (uint64_t)p[1] * a;
            blue += (uint64_t)p[2] * a;
        }
    }
    return to_argb(red, green, blue, alpha, image.width * image.height);
}

void npi_cursor_scale(struct npi_cursor_view *view, struct npi_cursor_image image, uint32_t size)
{
    if (!image.rgba || !image.width || !image.height || image.hot_x >= image.width || image.hot_y >= image.height ||
        !size || size > NPI_CURSOR_VIEW_MAX) {
        npi_cursor_static(view);
        return;
    }
    view->size = size;
    view->hot_x = (image.hot_x * size + image.width / 2) / image.width;
    view->hot_y = (image.hot_y * size + image.height / 2) / image.height;
    if (view->hot_x >= size)
        view->hot_x = size - 1;
    if (view->hot_y >= size)
        view->hot_y = size - 1;
    ++view->serial;
    if (image.width % size == 0 && image.height % size == 0) {
        uint32_t sx = image.width / size, sy = image.height / size;
        for (uint32_t y = 0; y < size; ++y)
            for (uint32_t x = 0; x < size; ++x)
                view->pixels[(size_t)y * size + x] = regular_sample(image, x * sx, y * sy, sx, sy);
    } else {
        struct sample_span xs[NPI_CURSOR_VIEW_MAX];
        for (uint32_t x = 0; x < size; ++x)
            xs[x] = span(x, image.width, size);
        for (uint32_t y = 0; y < size; ++y) {
            struct sample_span ys = span(y, image.height, size);
            for (uint32_t x = 0; x < size; ++x)
                view->pixels[(size_t)y * size + x] = weighted_sample(image, xs[x], ys, size);
        }
    }
}

struct npi_damage npi_cursor_area(const struct npi_cursor_view *view, uint32_t x, uint32_t y,
                                  uint32_t width, uint32_t height)
{
    int left = (int)x - (int)view->hot_x, top = (int)y - (int)view->hot_y;
    int right = left + (int)view->size, bottom = top + (int)view->size;
    if (left < 0)
        left = 0;
    if (top < 0)
        top = 0;
    if (right > (int)width)
        right = (int)width;
    if (bottom > (int)height)
        bottom = (int)height;
    if (left >= right || top >= bottom)
        return (struct npi_damage){0};
    return (struct npi_damage){left, top, right - left, bottom - top};
}

void npi_cursor_blend(const struct npi_cursor_view *view, uint32_t *dst, uint32_t stride,
                      uint32_t width, uint32_t height, uint32_t x, uint32_t y)
{
    struct npi_damage area = npi_cursor_area(view, x, y, width, height);
    int ox = (int)x - (int)view->hot_x, oy = (int)y - (int)view->hot_y;
    for (uint32_t row = area.y; row < area.y + area.height; ++row)
        for (uint32_t col = area.x; col < area.x + area.width; ++col) {
            uint32_t source = view->pixels[(size_t)((int)row - oy) * view->size + (int)col - ox];
            unsigned inverse = 255 - (source >> 24);
            uint32_t *pixel = dst + (size_t)row * stride + col;
            uint32_t base = *pixel, mixed = 0;
            for (unsigned shift = 0; shift <= 16; shift += 8)
                mixed |= (((source >> shift) & 255u) + (((base >> shift) & 255u) * inverse + 127u) / 255u) << shift;
            *pixel = mixed;
        }
}
