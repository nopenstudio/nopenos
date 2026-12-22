#include "nopenos/system.h"

#include <dirent.h>
#include <errno.h>
#include <net/if.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>

uint32_t nopenos_api_version(void)
{
    return NOPENOS_API_VERSION;
}

int nopenos_get_system_info(struct nopenos_system_info *info)
{
    struct nopenos_system_info result = {0};
    struct utsname kernel;
    struct sysinfo memory;

    if (!info)
        return -EINVAL;
    if (uname(&kernel) == -1 || sysinfo(&memory) == -1)
        return -errno;

    int online_cpus = get_nprocs();
    if (online_cpus <= 0 || memory.mem_unit == 0)
        return -EIO;
    if (strlen(kernel.release) >= sizeof(result.kernel_release) ||
        strlen(kernel.machine) >= sizeof(result.architecture) ||
        memory.totalram > UINT64_MAX / memory.mem_unit)
        return -EOVERFLOW;

    strcpy(result.kernel_release, kernel.release);
    strcpy(result.architecture, kernel.machine);
    result.online_cpus = (uint32_t)online_cpus;
    result.memory_bytes = (uint64_t)memory.totalram * memory.mem_unit;
    *info = result;
    return 0;
}

static int is_input_event(const char *name)
{
    return strncmp(name, "event", 5) == 0 && name[5] != '\0' &&
           name[5 + strspn(name + 5, "0123456789")] == '\0';
}

static int list_sysfs_devices(const char *path, int input_only,
                              nopenos_device_visitor visit, void *context)
{
    DIR *directory = opendir(path);
    if (!directory)
        return -errno;

    int error;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (!entry) {
            error = errno;
            break;
        }
        if (entry->d_name[0] != '.' && (!input_only || is_input_event(entry->d_name)))
            visit(entry->d_name, context);
    }

    if (closedir(directory) == -1 && error == 0)
        error = errno;
    return -error;
}

int nopenos_list_devices(enum nopenos_device_class device_class,
                         nopenos_device_visitor visit, void *context)
{
    if (!visit)
        return -EINVAL;

    switch (device_class) {
    case NOPENOS_DEVICE_BLOCK:
        return list_sysfs_devices("/sys/class/block", 0, visit, context);
    case NOPENOS_DEVICE_INPUT:
        return list_sysfs_devices("/sys/class/input", 1, visit, context);
    case NOPENOS_DEVICE_NETWORK: {
        struct if_nameindex *interfaces = if_nameindex();
        if (!interfaces)
            return -errno;
        for (const struct if_nameindex *entry = interfaces; entry->if_index; ++entry)
            visit(entry->if_name, context);
        if_freenameindex(interfaces);
        return 0;
    }
    default:
        return -EINVAL;
    }
}
