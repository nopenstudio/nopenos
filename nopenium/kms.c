#include "kms.h"
#include "nopenos/nopenium.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <xf86drm.h>
#include <drm_mode.h>

static int create_buffer(struct npi_kms *kms, struct npi_scanout *buffer)
{
    struct drm_mode_create_dumb create = {
        .width = kms->mode.hdisplay, .height = kms->mode.vdisplay, .bpp = 32
    };
    if (drmIoctl(kms->fd, DRM_IOCTL_MODE_CREATE_DUMB, &create) < 0)
        return -1;
    buffer->handle = create.handle;
    buffer->bytes = create.size;
    buffer->pitch = create.pitch;
    if (drmModeAddFB(kms->fd, create.width, create.height, 24, 32, create.pitch,
                     create.handle, &buffer->framebuffer) < 0)
        return -1;
    struct drm_mode_map_dumb map = {.handle = create.handle};
    if (drmIoctl(kms->fd, DRM_IOCTL_MODE_MAP_DUMB, &map) < 0)
        return -1;
    void *pixels = mmap(NULL, buffer->bytes, PROT_READ | PROT_WRITE, MAP_SHARED, kms->fd, map.offset);
    if (pixels == MAP_FAILED)
        return -1;
    buffer->pixels = pixels;
    return 0;
}

void npi_kms_close(struct npi_kms *kms)
{
    if (kms->fd < 0)
        return;
    if (kms->active) {
        drmModeCrtcPtr saved = kms->saved;
        if (saved && saved->mode_valid)
            drmModeSetCrtc(kms->fd, saved->crtc_id, saved->buffer_id,
                           saved->x, saved->y, &kms->connector, 1, &saved->mode);
        else
            drmModeSetCrtc(kms->fd, kms->crtc, 0, 0, 0, NULL, 0, NULL);
    }
    if (kms->saved)
        drmModeFreeCrtc(kms->saved);
    for (unsigned i = 0; i < 2; ++i) {
        struct npi_scanout *buffer = &kms->buffers[i];
        if (buffer->pixels)
            munmap(buffer->pixels, buffer->bytes);
        if (buffer->framebuffer)
            drmModeRmFB(kms->fd, buffer->framebuffer);
        if (buffer->handle) {
            struct drm_mode_destroy_dumb destroy = {.handle = buffer->handle};
            drmIoctl(kms->fd, DRM_IOCTL_MODE_DESTROY_DUMB, &destroy);
        }
    }
    close(kms->fd);
    *kms = (struct npi_kms){.fd = -1};
}

static bool find_output(struct npi_kms *kms, const drmModeRes *resources)
{
    for (int i = 0; i < resources->count_connectors && !kms->crtc; ++i) {
        drmModeConnectorPtr connector = drmModeGetConnector(kms->fd, resources->connectors[i]);
        if (!connector)
            continue;
        if (connector->connection == DRM_MODE_CONNECTED) {
            int chosen = -1, priority = -1;
            for (int j = 0; j < connector->count_modes; ++j) {
                drmModeModeInfo mode = connector->modes[j];
                if (mode.hdisplay < 640 || mode.vdisplay < 480 || mode.hdisplay > NPI_MAX_W ||
                    mode.vdisplay > NPI_MAX_H)
                    continue;
                int rank = (mode.type & DRM_MODE_TYPE_PREFERRED) != 0;
                if (mode.hdisplay * 9u == mode.vdisplay * 16u)
                    rank += 2;
                if (mode.hdisplay == 1280 && mode.vdisplay == 720)
                    rank += 4;
                if (rank > priority) {
                    priority = rank;
                    chosen = j;
                }
            }
            if (chosen >= 0) {
                for (int j = 0; j < connector->count_encoders && !kms->crtc; ++j) {
                    drmModeEncoderPtr encoder = drmModeGetEncoder(kms->fd, connector->encoders[j]);
                    if (!encoder)
                        continue;
                    if (encoder->crtc_id)
                        kms->crtc = encoder->crtc_id;
                    else for (int k = 0; k < resources->count_crtcs && k < 32; ++k) {
                        if (encoder->possible_crtcs & (1u << k)) {
                            kms->crtc = resources->crtcs[k];
                            break;
                        }
                    }
                    drmModeFreeEncoder(encoder);
                }
                if (kms->crtc) {
                    kms->connector = connector->connector_id;
                    kms->mode = connector->modes[chosen];
                }
            }
        }
        drmModeFreeConnector(connector);
    }
    return kms->crtc != 0;
}

static void enable_damage(struct npi_kms *kms)
{
    if (drmSetClientCap(kms->fd, DRM_CLIENT_CAP_ATOMIC, 1) != 0)
        return;
    drmModePlaneResPtr planes = drmModeGetPlaneResources(kms->fd);
    if (!planes)
        return;
    for (uint32_t i = 0; i < planes->count_planes && !kms->plane; ++i) {
        drmModePlanePtr plane = drmModeGetPlane(kms->fd, planes->planes[i]);
        if (!plane)
            continue;
        if (plane->crtc_id == kms->crtc) {
            drmModeObjectPropertiesPtr values = drmModeObjectGetProperties(kms->fd, plane->plane_id, DRM_MODE_OBJECT_PLANE);
            uint32_t fb = 0, damage = 0;
            bool primary = false;
            if (values) {
                for (uint32_t j = 0; j < values->count_props; ++j) {
                    drmModePropertyPtr property = drmModeGetProperty(kms->fd, values->props[j]);
                    if (!property)
                        continue;
                    if (!strcmp(property->name, "type"))
                        primary = values->prop_values[j] == DRM_PLANE_TYPE_PRIMARY;
                    else if (!strcmp(property->name, "FB_ID"))
                        fb = property->prop_id;
                    else if (!strcmp(property->name, "FB_DAMAGE_CLIPS"))
                        damage = property->prop_id;
                    drmModeFreeProperty(property);
                }
                drmModeFreeObjectProperties(values);
            }
            if (primary && fb && damage) {
                kms->plane = plane->plane_id;
                kms->plane_fb = fb;
                kms->plane_damage = damage;
            }
        }
        drmModeFreePlane(plane);
    }
    drmModeFreePlaneResources(planes);
}

int npi_kms_open(struct npi_kms *kms)
{
    *kms = (struct npi_kms){.fd = -1};
    for (unsigned card = 0; card < 16; ++card) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/dri/card%u", card);
        kms->fd = open(path, O_RDWR | O_CLOEXEC);
        if (kms->fd < 0)
            continue;
        uint64_t dumb = 0;
        drmModeResPtr resources = drmModeGetResources(kms->fd);
        bool found = resources && drmGetCap(kms->fd, DRM_CAP_DUMB_BUFFER, &dumb) == 0 &&
                     dumb && find_output(kms, resources);
        if (resources)
            drmModeFreeResources(resources);
        if (found && drmSetMaster(kms->fd) == 0) {
            kms->saved = drmModeGetCrtc(kms->fd, kms->crtc);
            if (create_buffer(kms, &kms->buffers[0]) == 0 && create_buffer(kms, &kms->buffers[1]) == 0 &&
                drmModeSetCrtc(kms->fd, kms->crtc, kms->buffers[0].framebuffer,
                              0, 0, &kms->connector, 1, &kms->mode) == 0) {
                kms->active = true;
                enable_damage(kms);
                fprintf(stderr, "nopenium: KMS %s %ux%u\n", path, kms->mode.hdisplay, kms->mode.vdisplay);
                return 0;
            }
        }
        npi_kms_close(kms);
    }
    return -1;
}

static void flipped(int fd, unsigned sequence, unsigned sec, unsigned usec, void *user)
{
    (void)fd;
    (void)sequence;
    (void)sec;
    (void)usec;
    struct npi_kms *kms = user;
    kms->front ^= 1u;
    kms->pending = false;
}

int npi_kms_present(struct npi_kms *kms, struct npi_damage damage)
{
    if (kms->pending)
        return -1;
    uint32_t framebuffer = kms->buffers[kms->front ^ 1u].framebuffer;
    int status = -1;
    if (kms->plane && damage.width && damage.height) {
        struct drm_mode_rect area = {damage.x, damage.y, damage.x + damage.width, damage.y + damage.height};
        drmModeAtomicReqPtr request = drmModeAtomicAlloc();
        uint32_t blob = 0;
        if (request && drmModeCreatePropertyBlob(kms->fd, &area, sizeof(area), &blob) == 0 &&
            drmModeAtomicAddProperty(request, kms->plane, kms->plane_fb, framebuffer) >= 0 &&
            drmModeAtomicAddProperty(request, kms->plane, kms->plane_damage, blob) >= 0)
            status = drmModeAtomicCommit(kms->fd, request, DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT, kms);
        if (blob)
            drmModeDestroyPropertyBlob(kms->fd, blob);
        if (request)
            drmModeAtomicFree(request);
        if (status < 0) {
            kms->plane = 0;
            fprintf(stderr, "nopenium: FB_DAMAGE_CLIPS unavailable, using page flip\n");
        }
    }
    if (status < 0)
        status = drmModePageFlip(kms->fd, kms->crtc, framebuffer, DRM_MODE_PAGE_FLIP_EVENT, kms);
    if (status == 0)
        kms->pending = true;
    return status;
}

int npi_kms_events(struct npi_kms *kms)
{
    drmEventContext callbacks = {.version = DRM_EVENT_CONTEXT_VERSION, .page_flip_handler = flipped};
    return drmHandleEvent(kms->fd, &callbacks);
}
