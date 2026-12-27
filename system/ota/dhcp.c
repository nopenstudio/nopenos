#define _GNU_SOURCE
#include "dhcp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if_arp.h>
#include <net/route.h>
#include <stdio.h>
#include <stdbool.h>
#include <net/if.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static bool interface_name(const char *name)
{
    if (!name || !*name || strlen(name) >= IFNAMSIZ)
        return false;
    return strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") == strlen(name);
}

static int configure(int fd, const char *name, unsigned long op, struct in_addr source)
{
    struct ifreq change = {0};
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr = source};
    strcpy(change.ifr_name, name);
    memcpy(&change.ifr_addr, &address, sizeof(address));
    return ioctl(fd, op, &change);
}

static bool address_at(const char **words, struct in_addr *out)
{
    if (!*words)
        return false;
    const char *start = *words + strspn(*words, " \t");
    size_t length = strcspn(start, " \t");
    char number[INET_ADDRSTRLEN];
    if (!length || length >= sizeof(number))
        return false;
    memcpy(number, start, length);
    number[length] = 0;
    *words = start + length;
    return inet_pton(AF_INET, number, out) == 1;
}

static int resolver(int directory, const char *words)
{
    const char *temp = ".nopen-dhcp-dns";
    unlinkat(directory, temp, 0);
    int fd = openat(directory, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    FILE *file = fdopen(fd, "w");
    if (!file) {
        close(fd);
        unlinkat(directory, temp, 0);
        return -1;
    }
    int status = 0;
    for (unsigned i = 0; i < 3; ++i) {
        struct in_addr address;
        if (!address_at(&words, &address))
            break;
        char number[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &address, number, sizeof(number)) ||
            fprintf(file, "nameserver %s\n", number) < 0) {
            status = -1;
            break;
        }
    }
    if (fflush(file) == EOF || fsync(fd) < 0)
        status = -1;
    if (fclose(file) == EOF)
        status = -1;
    if (!status)
        status = renameat(directory, temp, directory, "resolv.conf");
    if (status)
        unlinkat(directory, temp, 0);
    return status;
}

int ota_dhcp_lease(const char *event)
{
    const char *name = getenv("interface");
    if (!interface_name(name))
        return 1;
    bool deconfigure = !strcmp(event, "deconfig");
    if (!deconfigure && strcmp(event, "bound") && strcmp(event, "renew"))
        return 0;
    struct in_addr address = {0}, mask = {0};
    const char *ip = getenv("ip"), *subnet = getenv("subnet"), *router = getenv("router");
    if (!deconfigure &&
        (!ip || inet_pton(AF_INET, ip, &address) != 1 || !subnet || inet_pton(AF_INET, subnet, &mask) != 1))
        return 1;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 1;
    int status = configure(fd, name, SIOCSIFADDR, address);
    if (!status && !deconfigure)
        status = configure(fd, name, SIOCSIFNETMASK, mask);
    struct in_addr gateway;
    if (!status && !deconfigure && address_at(&router, &gateway)) {
        const struct sockaddr_in any = {.sin_family = AF_INET};
        const struct sockaddr_in via = {.sin_family = AF_INET, .sin_addr = gateway};
        struct rtentry route = {.rt_flags = RTF_UP | RTF_GATEWAY, .rt_dev = (char *)name};
        memcpy(&route.rt_dst, &any, sizeof(any));
        memcpy(&route.rt_genmask, &any, sizeof(any));
        memcpy(&route.rt_gateway, &via, sizeof(via));
        if (ioctl(fd, SIOCADDRT, &route) < 0 && errno != EEXIST)
            status = -1;
    }
    close(fd);
    int etc = open("/etc", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (!status)
        status = etc < 0 ? -1 : resolver(etc, deconfigure ? NULL : getenv("dns"));
    if (etc >= 0)
        close(etc);
    if (!status && !deconfigure)
        fprintf(stderr, "nopen-ota: DHCP lease configured on %s\n", name);
    return status != 0;
}

int ota_dhcp_start(void)
{
    if (access("/bin/busybox", X_OK) < 0)
        return -errno;
    struct if_nameindex *names = if_nameindex();
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (!names || fd < 0) {
        if (names)
            if_freenameindex(names);
        if (fd >= 0)
            close(fd);
        return -ENODEV;
    }
    char selected[IFNAMSIZ] = {0};
    for (struct if_nameindex *it = names; it->if_index; ++it) {
        if (!interface_name(it->if_name) || !strcmp(it->if_name, "lo"))
            continue;
        struct ifreq info = {0};
        strcpy(info.ifr_name, it->if_name);
        char wireless[128], device[128];
        snprintf(wireless, sizeof(wireless), "/sys/class/net/%s/wireless", info.ifr_name);
        snprintf(device, sizeof(device), "/sys/class/net/%s/device", info.ifr_name);
        if (access(wireless, F_OK) == 0 || access(device, F_OK) != 0 ||
            ioctl(fd, SIOCGIFHWADDR, &info) < 0 || info.ifr_hwaddr.sa_family != ARPHRD_ETHER ||
            ioctl(fd, SIOCGIFFLAGS, &info) < 0)
            continue;
        info.ifr_flags |= IFF_UP;
        if (ioctl(fd, SIOCSIFFLAGS, &info) == 0) {
            strcpy(selected, info.ifr_name);
            break;
        }
    }
    if_freenameindex(names);
    close(fd);
    if (!*selected)
        return -ENODEV;
    pid_t child = fork();
    if (child == 0) {
        execl("/bin/busybox", "busybox", "udhcpc", "-f", "-i", selected, "-s",
              "/sbin/nopen-ota-dhcp", "-p", "/run/nopen-ota/udhcpc.pid", (char *)NULL);
        _exit(126);
    }
    return child < 0 ? -errno : 0;
}
