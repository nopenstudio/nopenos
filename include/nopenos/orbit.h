#ifndef NOPENOS_ORBIT_H
#define NOPENOS_ORBIT_H

#include <stdint.h>
#include <sys/types.h>

enum { MAGMA_ORBIT_CORES=32, MAGMA_ORBIT_UNKNOWN=-1 };
enum { MAGMA_FREEZE_SIGNAL=1, MAGMA_FREEZE_CGROUP=2, MAGMA_AFFINITY=4 };
typedef struct {
    uint64_t total[1+MAGMA_ORBIT_CORES], idle[1+MAGMA_ORBIT_CORES];
    uint32_t initialized;
} magma_orbit_sampler;
typedef struct {
    int cpu, gpu, temperature, network;
    uint32_t ram_used_mib, ram_total_mib, ram_cached_mib, cores;
    int load[MAGMA_ORBIT_CORES];
} magma_orbit_telemetry;

typedef struct { uint64_t used, total; } magma_orbit_storage;
int magma_orbit_storage_read(const char *data_path, magma_orbit_storage *);
/* Mean percentage of system batteries, or MAGMA_ORBIT_UNKNOWN. */
int magma_orbit_battery_percent(void);

typedef struct {
    int connected;
    int has_wifi;
    int is_wifi;
    char iface[32];
    char kind[24];
    char ip[48];
} magma_orbit_network;

int magma_orbit_network_read(magma_orbit_network *out);
int magma_orbit_audio_available(void);

void magma_orbit_sample(magma_orbit_sampler *, magma_orbit_telemetry *);
uint32_t magma_orbit_affinity(pid_t own_child, int *cpus, uint32_t count);
/* Caller owns and reaps this child. group is an optional open delegated
 * cgroup v2 directory containing only this child. */
int magma_orbit_freeze(pid_t own_child, int group, int frozen);
int magma_orbit_limit(pid_t own_child, int cpu);
int magma_orbit_end(pid_t own_child, int group, int frozen);

#endif
