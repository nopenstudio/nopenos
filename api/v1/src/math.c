#include "internal.h"

#include <math.h>

double npa_pi(void) { return 0x1.921fb54442d18p1; }

npa_status npa_math(npa_math_op op, double x, double y, double z, double *out)
{
    if (!out || !isfinite(x) ||
        ((op == NPA_POW || op == NPA_MIN || op == NPA_MAX || op == NPA_CLAMP) && !isfinite(y)) ||
        (op == NPA_CLAMP && (!isfinite(z) || y > z)))
        return NPA_INVALID;
    double value;
    switch (op) {
    case NPA_ABS: value = fabs(x); break;
    case NPA_SQRT: value = sqrt(x); break;
    case NPA_POW: value = pow(x, y); break;
    case NPA_ROUND: value = round(x); break;
    case NPA_FLOOR: value = floor(x); break;
    case NPA_CEIL: value = ceil(x); break;
    case NPA_MIN: value = fmin(x, y); break;
    case NPA_MAX: value = fmax(x, y); break;
    case NPA_CLAMP: value = fmin(z, fmax(x, y)); break;
    case NPA_SIN: value = sin(x); break;
    case NPA_COS: value = cos(x); break;
    default: return NPA_INVALID;
    }
    if (!isfinite(value))
        return NPA_RANGE;
    *out = value;
    return NPA_OK;
}

static uint64_t rotate(uint64_t x, unsigned n) { return (x << n) | (x >> (64 - n)); }

/* xoshiro256** by David Blackman and Sebastiano Vigna (public domain). */
static uint64_t random_word(nopen_api_ctx_t *ctx)
{
    uint64_t *s = ctx->rng;
    uint64_t result = rotate(s[1] * 5, 7) * 9;
    uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotate(s[3], 45);
    return result;
}

npa_status npa_random_int(nopen_api_ctx_t *ctx, int64_t min, int64_t max, int64_t *out)
{
    if (!ctx || !out || min > max)
        return NPA_INVALID;
    uint64_t span = (uint64_t)max - (uint64_t)min + 1;
    uint64_t word = random_word(ctx);
    if (span) {
        uint64_t threshold = (UINT64_C(0) - span) % span;
        while (word < threshold)
            word = random_word(ctx);
        word %= span;
    }
    uint64_t raw = (uint64_t)min + word;
    *out = raw <= INT64_MAX ? (int64_t)raw : -1 - (int64_t)(UINT64_MAX - raw);
    return NPA_OK;
}

double npa_random_real(nopen_api_ctx_t *ctx)
{
    return ctx ? (double)(random_word(ctx) >> 11) * 0x1p-53 : NAN;
}
