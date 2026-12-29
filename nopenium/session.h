#ifndef NOPENIUM_SESSION_H
#define NOPENIUM_SESSION_H
#include "nopenos/nopenium.h"
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

enum { NPI_SHELL, NPI_APP, NPI_CLIENTS };
enum {
    NPI_MESSAGES_PER_SECOND = 240,
    NPI_CLIENT_SHM_BYTES = NPI_MAX_W * NPI_MAX_H * 4
};

struct npi_client {
    int socket;
    pid_t pid;
    uint32_t id, serial, retired, retired_serial, x, y, width, height, dpi;
    bool invited;
    const uint32_t *pixels;
    size_t bytes;
    uint64_t rate_window;
    unsigned messages;
};

struct npi_session {
    struct npi_client clients[NPI_CLIENTS];
    uint32_t width, height, next_id, orbit_frame, shell_dpi;
    struct npi_damage damage;
    int focus, capture;
    bool dirty, compact, orbit, cursor_available, cursor_delegated;
};

void npi_disconnect(struct npi_session *, int index);
void npi_client_message(struct npi_session *, int index);
void npi_keyboard(struct npi_session *, uint32_t key, uint32_t modifiers, const char *text);
void npi_pointer(struct npi_session *, uint32_t x, uint32_t y, uint32_t action);
void npi_scroll_input(struct npi_session *, int32_t delta);
void npi_orbit_presented(struct npi_session *, uint32_t serial);
void npi_close_app(struct npi_session *);
void npi_toggle_size(struct npi_session *);
void npi_paint_region(const struct npi_session *, uint32_t *target, uint32_t stride, struct npi_damage);
void npi_paint(const struct npi_session *, uint32_t *target, uint32_t stride, uint32_t x, uint32_t y);
#endif
