#include "internal.h"

npa_status npa_elapsed_us(nopen_api_ctx_t *ctx, uint64_t *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    if (!ctx->host.monotonic_us)
        return NPA_IO;
    uint64_t now;
    npa_status status = ctx->host.monotonic_us(ctx->host.user, &now);
    if (status != NPA_OK)
        return status;
    if (!ctx->origin_set) {
        ctx->origin = now;
        ctx->origin_set = true;
    }
    if (now < ctx->origin)
        return NPA_IO;
    *out = now - ctx->origin;
    return NPA_OK;
}

npa_status npa_elapsed_ms(nopen_api_ctx_t *ctx, uint64_t *out)
{
    uint64_t us;
    if (!out)
        return NPA_INVALID;
    npa_status status = npa_elapsed_us(ctx, &us);
    if (status == NPA_OK)
        *out = us / 1000;
    return status;
}

npa_status npa_utc_us(nopen_api_ctx_t *ctx, int64_t *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    return ctx->host.unix_us ? ctx->host.unix_us(ctx->host.user, out) : NPA_IO;
}

npa_status npa_wait_ms(nopen_api_ctx_t *ctx, uint64_t ms)
{
    if (!ctx || ms > UINT64_MAX / 1000)
        return NPA_INVALID;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    if (!ms)
        return NPA_OK;
    if (!ctx->host.sleep_us)
        return NPA_IO;
    uint64_t start;
    npa_status status = npa_elapsed_us(ctx, &start);
    if (status != NPA_OK || UINT64_MAX - start < ms * 1000)
        return status == NPA_OK ? NPA_RANGE : status;
    uint64_t end = start + ms * 1000;
    uint64_t now = start;
    while (now < end) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        uint32_t interval = end - now > 1000 ? 1000 : (uint32_t)(end - now);
        status = ctx->host.sleep_us(ctx->host.user, ctx, interval);
        if (status != NPA_OK)
            return status;
        status = npa_elapsed_us(ctx, &now);
        if (status != NPA_OK)
            return status;
    }
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}
