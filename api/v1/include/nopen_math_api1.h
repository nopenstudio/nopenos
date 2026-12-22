#ifndef NOPEN_MATH_API1_H
#define NOPEN_MATH_API1_H
#include "nopen_os_api1.h"

typedef enum {
    NPA_ABS, NPA_SQRT, NPA_POW, NPA_ROUND, NPA_FLOOR, NPA_CEIL,
    NPA_MIN, NPA_MAX, NPA_CLAMP, NPA_SIN, NPA_COS
} npa_math_op;
double npa_pi(void);
npa_status npa_math(npa_math_op op, double x, double y, double z, double *out);
/* Both bounds are inclusive. This generator is for simulation and games. */
npa_status npa_random_int(nopen_api_ctx_t *ctx, int64_t min, int64_t max, int64_t *out);
double npa_random_real(nopen_api_ctx_t *ctx);

#endif
