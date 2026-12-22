#include "internal.h"

const char *npa_version(void) { return "NopenOS API 1"; }

const char *npa_platform(const nopen_api_ctx_t *ctx)
{
    return ctx && ctx->host.platform ? ctx->host.platform : "unknown";
}

size_t npa_argc(const nopen_api_ctx_t *ctx) { return ctx ? ctx->argc : 0; }

npa_status npa_arg(const nopen_api_ctx_t *ctx, size_t index, npa_span *out)
{
    if (!ctx || !out)
        return NPA_INVALID;
    if (index >= ctx->argc || !ctx->argv[index])
        return NPA_NOT_FOUND;
    const char *text = ctx->argv[index];
    npa_span arg = {text, strlen(text)};
    size_t count;
    npa_status status = npa_text_length(arg, &count);
    if (status == NPA_OK)
        *out = arg;
    return status;
}

static npa_status console(nopen_api_ctx_t *ctx, npa_handle handle)
{
    npa_slot *slot = npa_slot_for(ctx, handle);
    if (!slot || slot->kind != NPA_CONSOLE)
        return NPA_DENIED;
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

npa_status npa_print(nopen_api_ctx_t *ctx, npa_handle handle, npa_span text)
{
    npa_status status = console(ctx, handle);
    size_t count;
    if (status != NPA_OK)
        return status;
    if (npa_text_length(text, &count) != NPA_OK)
        return NPA_INVALID;
    if (!ctx->host.terminal_write)
        return NPA_IO;

    ctx->output.len = 0;
    status = npa_add(&ctx->output, text.data, text.len, NPA_MAX_BYTES);
    if (status == NPA_OK)
        status = npa_add(&ctx->output, "\n", 1, NPA_MAX_BYTES);
    if (status == NPA_OK) {
        npa_span output = {ctx->output.data, ctx->output.len};
        status = ctx->host.terminal_write(ctx->host.user, ctx, output);
    }
    return status;
}

npa_status npa_print_number(nopen_api_ctx_t *ctx, npa_handle handle, npa_value number)
{
    npa_buf text = {0};
    npa_status status = npa_format_number(number, &text);
    if (status == NPA_OK)
        status = npa_print(ctx, handle, (npa_span){text.data, text.len});
    npa_buf_free(&text);
    return status;
}

npa_status npa_read_line(nopen_api_ctx_t *ctx, npa_handle handle, npa_buf *out)
{
    npa_status status = console(ctx, handle);
    if (status != NPA_OK || !out)
        return status != NPA_OK ? status : NPA_INVALID;
    if (!ctx->host.terminal_read)
        return NPA_IO;
    npa_buf line = {0};
    status = ctx->host.terminal_read(ctx->host.user, ctx, NPA_MAX_BYTES, &line);
    if (status == NPA_OK) {
        size_t count;
        status = npa_text_length((npa_span){line.data, line.len}, &count);
        if (status == NPA_OK) {
            *out = line;
            return status;
        }
    }
    npa_buf_free(&line);
    return status;
}

npa_status npa_clear(nopen_api_ctx_t *ctx, npa_handle handle)
{
    npa_status status = console(ctx, handle);
    if (status != NPA_OK)
        return status;
    return ctx->host.terminal_clear ? ctx->host.terminal_clear(ctx->host.user, ctx) : NPA_IO;
}
