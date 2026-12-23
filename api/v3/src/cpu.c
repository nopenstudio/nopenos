#include "internal3.h"
#include <stdio.h>
size_t npa3_cpu_count(void) {
#if defined(_WIN32)
    SYSTEM_INFO info; GetSystemInfo(&info); return info.dwNumberOfProcessors;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN); return n > 0 ? (size_t)n : 1;
#endif
}
static uint64_t capacity(size_t cpu) {
#if defined(__linux__) || defined(__ANDROID__)
    char path[160];
    const char *files[] = {"cpu_capacity", "cpufreq/cpuinfo_max_freq"};
    for (size_t i = 0; i < sizeof(files) / sizeof(*files); ++i) {
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%zu/%s", cpu, files[i]);
        FILE *file = fopen(path, "r");
        if (file) {
            unsigned long long value = 0;
            int read = fscanf(file, "%llu", &value); fclose(file);
            if (read == 1 && value) return (uint64_t)value;
        }
    }
#else
    (void)cpu;
#endif
    return 0;
}
npa_status npa3_topology(npa3_state *s, npa_value *out) {
    size_t n = npa3_cpu_count();
    if (n > 65535) return NPA_LIMIT;
    npa_value *items = calloc(n, sizeof(*items));
    uint64_t *caps = calloc(n, sizeof(*caps));
    if (!items || !caps) { free(items); free(caps); return NPA_NOMEM; }
    uint64_t min = UINT64_MAX, max = 0;
    for (size_t i = 0; i < n; ++i) {
        caps[i] = capacity(i);
        if (caps[i] && caps[i] < min) min = caps[i];
        if (caps[i] > max) max = caps[i];
    }
    npa_status status = NPA_OK;
    for (size_t i = 0; i < n && status == NPA_OK; ++i) {
        if (n3_cancelled(s)) { status = NPA_CANCELLED; break; }
        const char *kind = !caps[i] ? "Bilinmiyor" : min == max ? "Eşit" : caps[i] == max ? "Performans" : "Verimlilik";
        npa_value row[] = {npa_int((int64_t)i), {0}, npa_int((int64_t)caps[i])};
        status = npa_string((npa_span){kind, strlen(kind)}, &row[1]);
        if (status == NPA_OK) status = npa_list(row, 3, &items[i]);
        npa_drop(row[1]);
    }
    if (status == NPA_OK) status = npa_list(items, n, out);
    for (size_t i = 0; i < n; ++i) npa_drop(items[i]);
    free(items); free(caps); return status;
}
npa_status npa3_affinity(npa3_state *s, uint64_t id, uint64_t cpu,
                         bool authorized, bool restore, bool *applied) {
    if (!applied) return NPA_INVALID;
    *applied = false;
    /* Both host policy and the exact POLICY_REQUEST must allow this operation. */
    if (!authorized || !s->policy.allow_affinity) return NPA_OK;
    n3_worker *w = n3_worker_for(s, id);
    if (!w) return NPA_NOT_FOUND;
    n3_lock(&w->mutex);
    while (!w->ready && !n3_cancelled(s)) n3_wait(&w->changed, &w->mutex);
    if (n3_cancelled(s)) { n3_unlock(&w->mutex); return NPA_CANCELLED; }
    if (w->done || w->joined) { n3_unlock(&w->mutex); return NPA_OK; }
#if defined(_WIN32)
    if (restore) {
        if (w->original) *applied = SetThreadAffinityMask(w->thread, w->original) != 0;
    } else if (cpu < 64 && cpu < sizeof(DWORD_PTR) * 8) {
        DWORD_PTR prior = SetThreadAffinityMask(w->thread, (DWORD_PTR)(1ULL << cpu));
        if (prior) { if (!w->original) w->original = prior; *applied = true; }
    }
#elif defined(__linux__) || defined(__ANDROID__)
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (restore && w->has_original) mask = w->original;
    else if (!restore && cpu < CPU_SETSIZE && w->has_original && CPU_ISSET((int)cpu, &w->original)) CPU_SET((int)cpu, &mask);
    else { n3_unlock(&w->mutex); return NPA_OK; }
#if defined(__ANDROID__)
    *applied = sched_setaffinity(w->tid, sizeof(mask), &mask) == 0;
#else
    *applied = pthread_setaffinity_np(w->thread, sizeof(mask), &mask) == 0;
#endif
#else
    (void)cpu; (void)restore;
#endif
    n3_unlock(&w->mutex);
    return NPA_OK;
}
