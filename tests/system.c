#include "nopenos/system.h"

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <sys/utsname.h>

static void find_loopback(const char *name, void *context)
{
    bool *found = context;
    if (strcmp(name, "lo") == 0)
        *found = true;
    /* A callback is free to modify errno. */
    errno = EIO;
}

int main(void)
{
    struct nopenos_system_info info;
    struct utsname host;

    assert(nopenos_api_version() == NOPENOS_API_VERSION);
    assert(nopenos_get_system_info(NULL) == -EINVAL);
    assert(nopenos_get_system_info(&info) == 0);
    assert(uname(&host) == 0);
    assert(strcmp(info.kernel_release, host.release) == 0);
    assert(strcmp(info.architecture, host.machine) == 0);
    assert(info.memory_bytes > 0);
    assert(info.online_cpus > 0);

    assert(nopenos_list_devices(NOPENOS_DEVICE_BLOCK, NULL, NULL) == -EINVAL);
    bool found = false;
    assert(nopenos_list_devices(0, find_loopback, &found) == -EINVAL);
    assert(nopenos_list_devices(NOPENOS_DEVICE_NETWORK, find_loopback, &found) == 0);
    assert(found);
    return 0;
}
