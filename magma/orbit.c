#include "nopenos/orbit.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

int magma_orbit_storage_read(const char *path, magma_orbit_storage *out)
{
    struct statvfs fs;
    if (!path || !out || statvfs(path, &fs) < 0 || !fs.f_frsize ||
        fs.f_blocks > UINT64_MAX / fs.f_frsize || fs.f_bfree > fs.f_blocks)
        return 0;
    *out = (magma_orbit_storage){
        .used = (uint64_t)(fs.f_blocks - fs.f_bfree) * fs.f_frsize,
        .total = (uint64_t)fs.f_blocks * fs.f_frsize
    };
    return 1;
}

static int number(const char *path)
{
    FILE *f=fopen(path,"r");
    if (!f)
        return MAGMA_ORBIT_UNKNOWN;
    int value=MAGMA_ORBIT_UNKNOWN;
    if (fscanf(f,"%d",&value)!=1)
        value=MAGMA_ORBIT_UNKNOWN;
    fclose(f);
    return value;
}

static int property_equals(int device, const char *name, const char *expected)
{
    int fd = openat(device, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    char value[24];
    ssize_t bytes = read(fd, value, sizeof(value));
    close(fd);
    return bytes == (ssize_t)strlen(expected) && memcmp(value, expected, (size_t)bytes) == 0;
}

int magma_orbit_battery_percent(void)
{
    DIR *power = opendir("/sys/class/power_supply");
    if (!power)
        return MAGMA_ORBIT_UNKNOWN;
    unsigned count = 0, sum = 0;
    struct dirent *entry;
    while ((entry = readdir(power))) {
        if (entry->d_name[0] == '.')
            continue;
        int device = openat(dirfd(power), entry->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (device < 0)
            continue;
        if (property_equals(device, "type", "Battery\n") &&
            !property_equals(device, "scope", "Device\n") &&
            !property_equals(device, "present", "0\n")) {
            int fd = openat(device, "capacity", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                char value[16] = {0};
                ssize_t bytes = read(fd, value, sizeof(value) - 1);
                int percent;
                if (bytes > 0 && sscanf(value, "%d", &percent) == 1 && percent >= 0 && percent <= 100) {
                    sum += (unsigned)percent;
                    ++count;
                }
                close(fd);
            }
        }
        close(device);
    }
    closedir(power);
    return count ? (int)((sum + count / 2) / count) : MAGMA_ORBIT_UNKNOWN;
}

static int iface_is_wifi(const char *name)
{
    char path[128];
    struct stat st;
    int n = snprintf(path, sizeof(path), "/sys/class/net/%s/wireless", name);
    if (n > 0 && (size_t)n < sizeof(path) && stat(path, &st) == 0)
        return 1;
    n = snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", name);
    return n > 0 && (size_t)n < sizeof(path) && stat(path, &st) == 0;
}

int magma_orbit_network_read(magma_orbit_network *out)
{
    if (!out)
        return 0;
    memset(out, 0, sizeof(*out));
    snprintf(out->kind, sizeof(out->kind), "Bağlantı yok");

    DIR *net = opendir("/sys/class/net");
    if (net) {
        struct dirent *entry;
        while ((entry = readdir(net))) {
            if (entry->d_name[0] == '.' || !strcmp(entry->d_name, "lo"))
                continue;
            int wifi = iface_is_wifi(entry->d_name);
            if (wifi)
                out->has_wifi = 1;
            int dev = openat(dirfd(net), entry->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dev < 0)
                continue;
            int up = property_equals(dev, "operstate", "up\n") || property_equals(dev, "carrier", "1\n");
            close(dev);
            if (up && (!out->connected || wifi)) {
                out->connected = 1;
                out->is_wifi = wifi;
                snprintf(out->iface, sizeof(out->iface), "%.31s", entry->d_name);
                snprintf(out->kind, sizeof(out->kind), "%s", wifi ? "Wi-Fi" : "Ethernet");
            }
        }
        closedir(net);
    }

    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) == 0) {
        for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_name || !ifa->ifa_addr || !strcmp(ifa->ifa_name, "lo"))
                continue;
            if (ifa->ifa_addr->sa_family != AF_INET)
                continue;
            if (!(ifa->ifa_flags & IFF_UP))
                continue;
            char ipbuf[INET_ADDRSTRLEN] = {0};
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            if (!inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf)))
                continue;
            int wifi = iface_is_wifi(ifa->ifa_name);
            if (!out->ip[0] || !strcmp(ifa->ifa_name, out->iface)) {
                out->connected = 1;
                if (!out->iface[0]) {
                    out->is_wifi = wifi;
                    snprintf(out->iface, sizeof(out->iface), "%.31s", ifa->ifa_name);
                    snprintf(out->kind, sizeof(out->kind), "%s", wifi ? "Wi-Fi" : "Ethernet");
                }
                snprintf(out->ip, sizeof(out->ip), "%s", ipbuf);
            }
        }
        freeifaddrs(ifas);
    }
    return out->connected;
}

int magma_orbit_audio_available(void)
{
    DIR *snd = opendir("/dev/snd");
    if (!snd)
        return 0;
    int found = 0;
    struct dirent *entry;
    while ((entry = readdir(snd))) {
        if (!strncmp(entry->d_name, "pcmC", 4) && strchr(entry->d_name, 'p')) {
            found = 1;
            break;
        }
    }
    closedir(snd);
    return found;
}

static int devices(const char *directory,const char *prefix,const char *attribute)
{
    DIR *dir=opendir(directory);
    if (!dir)
        return MAGMA_ORBIT_UNKNOWN;
    int value=MAGMA_ORBIT_UNKNOWN;
    struct dirent *entry;
    while ((entry=readdir(dir))) {
        if (strncmp(entry->d_name,prefix,strlen(prefix)))
            continue;
        char path[512];
        int size=snprintf(path,sizeof(path),"%s/%s/%s",directory,entry->d_name,attribute);
        if (size>0 && (size_t)size<sizeof(path) && (value=number(path))>=0)
            break;
    }
    closedir(dir);
    return value;
}

static int connected(void)
{
    DIR *dir=opendir("/sys/class/net");
    if (!dir)
        return MAGMA_ORBIT_UNKNOWN;
    int state=0;
    struct dirent *entry;
    while ((entry=readdir(dir))) {
        if (entry->d_name[0]=='.' || !strcmp(entry->d_name,"lo"))
            continue;
        char path[512];
        int size=snprintf(path,sizeof(path),"/sys/class/net/%s/operstate",entry->d_name);
        if (size<1 || (size_t)size>=sizeof(path))
            continue;
        FILE *file=fopen(path,"r");
        if (file) {
            char line[24];
            state=fgets(line,sizeof(line),file) && !strcmp(line,"up\n");
            fclose(file);
        }
        if (state)
            break;
    }
    closedir(dir);
    return state;
}

void magma_orbit_sample(magma_orbit_sampler *state,magma_orbit_telemetry *out)
{
    *out=(magma_orbit_telemetry){.cpu=-1,.gpu=-1,.temperature=-1,.network=-1};
    for (unsigned i=0;i<MAGMA_ORBIT_CORES;++i)
        out->load[i]=-1;
    FILE *cpu=fopen("/proc/stat","r");
    if (cpu) {
        char line[512], name[32];
        for (uint32_t slot=0;slot<=MAGMA_ORBIT_CORES && fgets(line,sizeof(line),cpu);++slot) {
            uint64_t p[8]={0};
            if (sscanf(line,"%31s %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                       " %" SCNu64 " %" SCNu64 " %" SCNu64,
                       name,p,p+1,p+2,p+3,p+4,p+5,p+6,p+7)<5 || strncmp(name,"cpu",3))
                break;
            uint64_t total=0, idle=p[3]+p[4];
            for (unsigned i=0;i<8;++i)
                total+=p[i];
            int percent=-1;
            if (state->initialized && total>state->total[slot] && idle>=state->idle[slot]) {
                uint64_t elapsed=total-state->total[slot], wait=idle-state->idle[slot];
                percent=wait<=elapsed ? (int)(100.0*(elapsed-wait)/elapsed+.5) : 0;
            }
            state->total[slot]=total;
            state->idle[slot]=idle;
            if (slot==0)
                out->cpu=percent;
            else {
                out->load[slot-1]=percent;
                ++out->cores;
            }
        }
        state->initialized=1;
        fclose(cpu);
    }
    FILE *memory=fopen("/proc/meminfo","r");
    if (memory) {
        char name[32], line[128];
        unsigned long total=0, available=0, cached=0, kib;
        while (fgets(line,sizeof(line),memory)) {
            if (sscanf(line,"%31s %lu",name,&kib)!=2) continue;
            if (!strcmp(name,"MemTotal:")) total=kib;
            if (!strcmp(name,"MemAvailable:")) available=kib;
            if (!strcmp(name,"Cached:")) cached=kib;
        }
        out->ram_total_mib=(uint32_t)(total/1024);
        out->ram_cached_mib=(uint32_t)(cached/1024);
        out->ram_used_mib=available<=total?(uint32_t)((total-available)/1024):0;
        fclose(memory);
    }
    out->gpu=devices("/sys/class/drm","card","device/gpu_busy_percent");
    int temp=devices("/sys/class/thermal","thermal_zone","temp");
    out->temperature=temp>=0?temp/1000:MAGMA_ORBIT_UNKNOWN;
    out->network=connected();
}

uint32_t magma_orbit_affinity(pid_t child,int *cpus,uint32_t count)
{
    cpu_set_t set;
    if (child<0 || sched_getaffinity(child,sizeof(set),&set))
        return 0;
    uint32_t used=0;
    for (int i=0;i<CPU_SETSIZE && used<count;++i)
        if (CPU_ISSET(i,&set))
            cpus[used++]=i;
    return used;
}

static int freeze_group(int group,int frozen)
{
    if (group<0)
        return -1;
    int file=openat(group,"cgroup.freeze",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if (file<0)
        return -1;
    ssize_t n=write(file,frozen?"1":"0",1);
    close(file);
    return n==1?0:-1;
}

int magma_orbit_freeze(pid_t child,int group,int frozen)
{
    if (child<=1 || (frozen!=0 && frozen!=1))
        return -EINVAL;
    if (!freeze_group(group,frozen))
        return MAGMA_FREEZE_CGROUP;
    if (!kill(child,frozen?SIGSTOP:SIGCONT))
        return MAGMA_FREEZE_SIGNAL;
    return -errno;
}

int magma_orbit_limit(pid_t child,int cpu)
{
    if (child<=1 || cpu<0 || cpu>=CPU_SETSIZE)
        return -EINVAL;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu,&set);
    return sched_setaffinity(child,sizeof(set),&set)?-errno:0;
}

int magma_orbit_end(pid_t child,int group,int frozen)
{
    if (child<=1)
        return -EINVAL;
    if (frozen)
        magma_orbit_freeze(child,group,0);
    return kill(child,SIGTERM)?-errno:0;
}
