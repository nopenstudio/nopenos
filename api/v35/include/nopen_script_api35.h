#ifndef NOPEN_SCRIPT_API35_H
#define NOPEN_SCRIPT_API35_H

#include "nopen_embed.h"
#include "nopen_net_api35.h"

#ifdef __cplusplus
extern "C" {
#endif

struct np_module_v1;

/* Registers the os.ag ABI 1.1 native provider into an isolated runtime instance. */
bool npa35_script_register(nopen_api_ctx_t *ctx, nopen_runtime_t *runtime);
const struct np_module_v1 *npa35_script_module(const char *provider_name);

#ifdef __cplusplus
}
#endif

#endif
