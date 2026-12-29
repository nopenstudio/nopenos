#ifndef NOPENIUM_NCP_H
#define NOPENIUM_NCP_H

#include <stddef.h>
#include <stdint.h>

#include "nopenos/nopenium.h"

#define NCP_LOOP_MS 4000u

struct ncp_decoder;
struct ncp_decoder *ncp_open(const char *idle_png, const char *patches);
void ncp_close(struct ncp_decoder *);
uint32_t ncp_width(const struct ncp_decoder *);
uint32_t ncp_height(const struct ncp_decoder *);
uint32_t ncp_frames(const struct ncp_decoder *);
size_t ncp_working_bytes(const struct ncp_decoder *);
const uint8_t *ncp_idle(const struct ncp_decoder *);
/* Returns the frame at phase_ms and its exclusive end time in the loop. */
unsigned ncp_at(const struct ncp_decoder *, unsigned phase_ms, unsigned *end_ms);
/* Sequential XOR composition. Rewinds to the base on wrap or backwards seek. */
const uint8_t *ncp_frame(struct ncp_decoder *, uint32_t index, struct npi_damage *);

#endif
