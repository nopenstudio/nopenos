#ifndef NOPENOS_NOPENIUM_H
#define NOPENOS_NOPENIUM_H

#include <stdint.h>

#define NPI_VERSION 1u
#define NPI_WIRE_BYTES 64u
#define NPI_DEFAULT_W 1920u
#define NPI_DEFAULT_H 1080u
#define NPI_MAX_W 1920u
#define NPI_MAX_H 1200u

enum npi_opcode {
    NPI_CREATE = 1, NPI_FRAME, NPI_CLOSE, NPI_LAUNCH, NPI_FRAME_DAMAGE, NPI_CURSOR_DELEGATE = 7,
    NPI_CONFIGURE = 16, NPI_FRAME_DONE, NPI_CLOSED, NPI_ACTIVATE,
    NPI_FOCUS, NPI_POINTER, NPI_KEY, NPI_TEXT, NPI_WHEEL
};
/* Feature string after the NUL of damage-v1, negotiated only by the Orbit shell. */
#define NPI_CURSOR_FEATURE "seat-cursor-v1"

enum npi_pointer { NPI_MOVE = 1, NPI_DOWN, NPI_UP, NPI_MIDDLE };
enum npi_key {
    NPI_TAB = 1, NPI_ENTER, NPI_SPACE, NPI_BACKSPACE, NPI_DELETE,
    NPI_LEFT, NPI_RIGHT, NPI_HOME, NPI_END, NPI_SELECT_ALL,
    NPI_SUPER_DOWN, NPI_SUPER_UP, NPI_Q, NPI_E, NPI_F1, NPI_ESCAPE, NPI_F12
};
enum npi_mod { NPI_SHIFT = 1, NPI_REPEAT = 2, NPI_MOD_SUPER = 4 };

/* v1 packets have eight little-endian words followed by 32 zero-padded bytes.
 * The kernel grants the fd through the launch supervisor, one connection per client.
 * A successful receive transfers ownership of any received descriptor. */
struct npi_message {
    uint32_t op, id, serial, a, b, c;
    char text[32];
};

/* NPI_FRAME_DAMAGE accompanies a full sealed buffer. In a and b, low/high
 * 16 bits represent x/y and width/height. c is reserved. A CONFIGURE with
 * the text damage-v1 advertises support. Bounds describe changes relative
 * to the previous acknowledged frame. */
struct npi_damage { uint32_t x, y, width, height; };
struct npi_damage npi_damage_join(struct npi_damage, struct npi_damage);

int npi_send(int socket, const struct npi_message *, int fd);
int npi_receive(int socket, struct npi_message *, int *fd);
/* Sealed, read-only XRGB8888 frame. The native host owns the returned fd. */
int npi_frame_file(const void *pixels, uint32_t width, uint32_t height);

#endif
