#include "internal.h"
void npa3_bind_cancel(nopen_api_ctx_t *ctx, bool (*probe)(void *), void *user) {
    ctx->cancel_probe = probe;
    ctx->cancel_user = user;
}
