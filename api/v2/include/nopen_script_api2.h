#ifndef NOPEN_SCRIPT_API2_H
#define NOPEN_SCRIPT_API2_H

#include "nopen_os_api2.h"
struct nopen_runtime;
struct np_module_v1;

/* Register alongside npa_script_register, using the same context. */
bool npa2_script_register(nopen_api_ctx_t *, struct nopen_runtime *);
const struct np_module_v1 *npa2_script_module(const char *);

#endif
