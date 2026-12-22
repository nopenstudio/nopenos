#include "internal2.h"

npa_status npa2_configure(nopen_api_ctx_t *ctx, const npa2_host *host)
{
    if (!ctx || !host || ctx->extension.configured)
        return NPA_INVALID;
    ctx->extension.user = host->user;
    ctx->extension.allow_random = host->allow_random;
    ctx->extension.random = host->random;
    ctx->extension.monotonic_ns = host->monotonic_ns;
    ctx->extension.configured = true;
    return NPA_OK;
}

const char *npa2_version(void)
{
    return "NopenOS API 2A (API 1 compatible)";
}

npa_status npa2_now(nopen_api_ctx_t *ctx, uint64_t *out)
{
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    if (ctx->extension.monotonic_ns)
        return ctx->extension.monotonic_ns(ctx->extension.user, out);
    if (!ctx->host.monotonic_us)
        return NPA_IO;
    uint64_t micros;
    status = ctx->host.monotonic_us(ctx->host.user, &micros);
    if (status != NPA_OK)
        return status;
    if (micros > UINT64_MAX / 1000u)
        return NPA_RANGE;
    *out = micros * 1000u;
    return NPA_OK;
}

npa_status npa2_append(nopen_api_ctx_t *ctx, npa_builder *out, npa_span input, size_t max)
{
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    for (size_t at = 0; at < input.len;) {
        if (npa_cancelled(ctx))
            return NPA_CANCELLED;
        size_t len = input.len - at;
        if (len > 65536)
            len = 65536;
        status = npa_add(out, input.data + at, len, max);
        if (status != NPA_OK)
            return status;
        at += len;
    }
    return NPA_OK;
}

npa_status npa2_crc32(nopen_api_ctx_t *ctx, npa_span input, uint32_t *out)
{
    static const uint32_t table[16] = {
        0x00000000,0x1db71064,0x3b6e20c8,0x26d930ac,0x76dc4190,0x6b6b51f4,0x4db26158,0x5005713c,
        0xedb88320,0xf00f9344,0xd6d6a3e8,0xcb61b38c,0x9b64c2b0,0x86d3d2d4,0xa00ae278,0xbdbdf21c
    };
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < input.len; ++i) {
        if (!(i & 4095u) && npa_cancelled(ctx))
            return NPA_CANCELLED;
        crc ^= (unsigned char)input.data[i];
        crc = (crc >> 4) ^ table[crc & 15u];
        crc = (crc >> 4) ^ table[crc & 15u];
    }
    *out = ~crc;
    return NPA_OK;
}
