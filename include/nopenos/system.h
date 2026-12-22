#ifndef NOPENOS_SYSTEM_H
#define NOPENOS_SYSTEM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NOPENOS_API_VERSION 1u
#define NOPENOS_SYSTEM_NAME_SIZE 65u

struct nopenos_system_info {
    char kernel_release[NOPENOS_SYSTEM_NAME_SIZE];
    char architecture[NOPENOS_SYSTEM_NAME_SIZE];
    uint32_t online_cpus;
    uint64_t memory_bytes;
};

enum nopenos_device_class {
    NOPENOS_DEVICE_BLOCK = 1,
    NOPENOS_DEVICE_NETWORK = 2,
    NOPENOS_DEVICE_INPUT = 3,
};

/* The name is owned by the library and valid only during the callback. */
typedef void (*nopenos_device_visitor)(const char *name, void *context);

uint32_t nopenos_api_version(void);

/* Returns 0 or a negative errno value. On error, *info is unchanged. */
int nopenos_get_system_info(struct nopenos_system_info *info);

/*
 * Visits device names in unspecified order. The listing may change with hotplug.
 * Returns 0 or a negative errno value (possibly after delivering some names).
 */
int nopenos_list_devices(enum nopenos_device_class device_class,
                         nopenos_device_visitor visit, void *context);

#ifdef __cplusplus
}
#endif

#endif
