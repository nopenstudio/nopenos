#ifndef NOPENIUM_NCP_H
#define NOPENIUM_NCP_H

#include <stddef.h>
#include <stdint.h>
#include "nopenos/nopenium.h"

struct ncp_decoder;
/* Decode one bounded PNG into an existing RGBA buffer. */
int ncp_read_png(const char *path, uint8_t *rgba, uint32_t width, uint32_t height);
struct ncp_decoder *ncp_open(const char *base_png, const char *patches);
void ncp_close(struct ncp_decoder *);
uint32_t ncp_width(const struct ncp_decoder *);
uint32_t ncp_height(const struct ncp_decoder *);
uint32_t ncp_frames(const struct ncp_decoder *);
size_t ncp_working_bytes(const struct ncp_decoder *);

/* The returned straight-alpha RGBA frame belongs to the decoder until its next use.
 * damage describes writes since the last successful call to this decoder. */
const uint8_t *ncp_frame(struct ncp_decoder *, uint32_t index, struct npi_damage *damage);

#endif
