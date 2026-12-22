#ifndef NOPEN_SCRIPT_API1_H
#define NOPEN_SCRIPT_API1_H
#include "nopen_os_api1.h"

struct nopen_runtime;
struct np_module_v1;

/* Context must be dedicated to one runtime session and outlive it. */
bool npa_script_register(nopen_api_ctx_t *ctx, struct nopen_runtime *runtime);
bool npa_script_load(nopen_api_ctx_t *ctx, struct nopen_runtime *runtime,
                     const char *provider, const char *path, const char *sha256);
const struct np_module_v1 *npa_script_module(const char *provider);

#endif
