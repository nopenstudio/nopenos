#ifndef NOPEN_HOST_API1_H
#define NOPEN_HOST_API1_H
#include "nopen_os_api1.h"

typedef struct npa_system_host npa_system_host;

/* Trusted private root paths, in UTF-8. NULL leaves that service disabled. */
npa_status npa_system_host_create(const char *assets, const char *save, bool console,
                                  npa_system_host **out, npa_host *callbacks);
void npa_system_host_destroy(npa_system_host *host);

#endif
