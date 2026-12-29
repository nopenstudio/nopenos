#ifndef NOPENIUM_KMS_H
#define NOPENIUM_KMS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <xf86drmMode.h>
#include "nopenos/nopenium.h"
#include "cursor.h"

struct npi_scanout {
    uint32_t handle, framebuffer, pitch;
    size_t bytes;
    uint32_t *pixels;
    bool rendered;
    struct npi_damage cursor;
    uint32_t cursor_serial, cursor_x, cursor_y;
};

struct npi_kms {
    int fd;
    uint32_t connector, crtc;
    drmModeModeInfo mode;
    drmModeCrtcPtr saved;
    struct npi_scanout buffers[2];
    struct npi_scanout cursor_buffers[2];
    uint32_t cursor_width, cursor_height, cursor_serial;
    unsigned cursor_front;
    int32_t cursor_x, cursor_y;
    bool cursor_visible;
    unsigned front;
    struct npi_damage last_damage;
    uint32_t plane, plane_fb, plane_damage;
    bool active, pending;
};

int npi_kms_open(struct npi_kms *);
void npi_kms_close(struct npi_kms *);
int npi_kms_present(struct npi_kms *, struct npi_damage);
/* Returns 1 for hardware, 0 for software, -1 if a previously visible plane could not be removed. */
int npi_kms_cursor(struct npi_kms *, const struct npi_cursor_view *, uint32_t x, uint32_t y);
int npi_kms_events(struct npi_kms *);
#endif
