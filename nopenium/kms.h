#ifndef NOPENIUM_KMS_H
#define NOPENIUM_KMS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <xf86drmMode.h>
#include "nopenos/nopenium.h"

struct npi_scanout {
    uint32_t handle, framebuffer, pitch;
    size_t bytes;
    uint32_t *pixels;
    bool rendered;
};

struct npi_kms {
    int fd;
    uint32_t connector, crtc;
    drmModeModeInfo mode;
    drmModeCrtcPtr saved;
    struct npi_scanout buffers[2];
    unsigned front;
    struct npi_damage last_damage;
    uint32_t plane, plane_fb, plane_damage;
    bool active, pending;
};

int npi_kms_open(struct npi_kms *);
void npi_kms_close(struct npi_kms *);
int npi_kms_present(struct npi_kms *, struct npi_damage);
int npi_kms_events(struct npi_kms *);
#endif
