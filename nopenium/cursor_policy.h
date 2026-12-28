#ifndef NOPENIUM_CURSOR_POLICY_H
#define NOPENIUM_CURSOR_POLICY_H

#include <stdbool.h>
#include <stdint.h>

enum npi_cursor_quality {
    NPI_CURSOR_IDLE, NPI_CURSOR_MOVING, NPI_CURSOR_FAST, NPI_CURSOR_SHAKE,
    NPI_CURSOR_STRONG, NPI_CURSOR_ACCESSIBLE, NPI_CURSOR_QUALITIES
};

struct npi_cursor_policy {
    uint64_t epoch, moved, turned, turns[5], held_until, changed;
    float run_x, run_y, run_length, speed, from, target;
    unsigned turn_count;
    enum npi_cursor_quality quality;
    bool accessible, reduced;
};

struct npi_cursor_sample {
    enum npi_cursor_quality quality;
    uint32_t size, phase_ms;
    uint64_t deadline;
};

uint64_t npi_cursor_now_ms(void);
void npi_cursor_policy_init(struct npi_cursor_policy *, uint64_t);
void npi_cursor_motion(struct npi_cursor_policy *, uint64_t, float dx_dip, float dy_dip);
unsigned npi_cursor_frame_index(unsigned phase_ms, unsigned fps);
struct npi_cursor_sample npi_cursor_sample(struct npi_cursor_policy *, uint64_t, unsigned dpi, unsigned fps);

#endif
