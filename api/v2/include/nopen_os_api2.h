#ifndef NOPEN_OS_API2_H
#define NOPEN_OS_API2_H

#include "nopen_os_api1.h"

#define NOPEN_OS_API2_VERSION 2u
#define NPA2_BUFFER_BUDGET (64u * 1024u * 1024u)
#define NPA2_INFLATE_RATIO 256u
#define NPA2_INFLATE_GRACE (32u * 1024u)

typedef struct {
    void *user;
    bool (*allow_random)(void *);
    npa_status (*random)(void *, nopen_api_ctx_t *, unsigned char *, size_t);
    npa_status (*monotonic_ns)(void *, uint64_t *);
} npa2_host;

/* Host configuration is copied. It can be installed once, prior to use. */
npa_status npa2_configure(nopen_api_ctx_t *, const npa2_host *);
const char *npa2_version(void);

#include "nopen_bytes_api2.h"
#include "nopen_compression_api2.h"
#include "nopen_crypto_api2.h"
#include "nopen_regex_api2.h"
#include "nopen_log_api2.h"
#include "nopen_store_api2.h"

#endif
