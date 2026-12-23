#ifndef NPA3_PLATFORM_H
#define NPA3_PLATFORM_H
#if defined(_WIN32)
#include <windows.h>
typedef CRITICAL_SECTION n3_mutex;
typedef CONDITION_VARIABLE n3_cond;
typedef HANDLE n3_thread;
static inline bool n3_mutex_init(n3_mutex *m) { InitializeCriticalSection(m); return true; }
static inline void n3_lock(n3_mutex *m) { EnterCriticalSection(m); }
static inline void n3_unlock(n3_mutex *m) { LeaveCriticalSection(m); }
static inline void n3_mutex_free(n3_mutex *m) { DeleteCriticalSection(m); }
static inline bool n3_cond_init(n3_cond *c) { InitializeConditionVariable(c); return true; }
static inline void n3_signal(n3_cond *c) { WakeAllConditionVariable(c); }
static inline void n3_cond_free(n3_cond *c) { (void)c; }
static inline void n3_wait(n3_cond *c, n3_mutex *m) { SleepConditionVariableCS(c, m, 20); }
static inline uint64_t n3_now(void) { return GetTickCount64(); }
static inline void n3_sleep(uint32_t ms) { Sleep(ms); }
#else
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <sched.h>
#if defined(__ANDROID__)
#include <sys/types.h>
#endif
typedef pthread_mutex_t n3_mutex;
typedef pthread_cond_t n3_cond;
typedef pthread_t n3_thread;
static inline bool n3_mutex_init(n3_mutex *m) { return pthread_mutex_init(m, NULL) == 0; }
static inline void n3_lock(n3_mutex *m) { pthread_mutex_lock(m); }
static inline void n3_unlock(n3_mutex *m) { pthread_mutex_unlock(m); }
static inline void n3_mutex_free(n3_mutex *m) { pthread_mutex_destroy(m); }
#if defined(__linux__) || defined(__ANDROID__)
#define N3_WAIT_CLOCK CLOCK_MONOTONIC
static inline bool n3_cond_init(n3_cond *c) {
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr)) return false;
    int status = pthread_condattr_setclock(&attr, N3_WAIT_CLOCK);
    if (!status) status = pthread_cond_init(c, &attr);
    pthread_condattr_destroy(&attr);
    return status == 0;
}
#else
#define N3_WAIT_CLOCK CLOCK_REALTIME
static inline bool n3_cond_init(n3_cond *c) { return pthread_cond_init(c, NULL) == 0; }
#endif
static inline void n3_signal(n3_cond *c) { pthread_cond_broadcast(c); }
static inline void n3_cond_free(n3_cond *c) { pthread_cond_destroy(c); }
static inline void n3_wait(n3_cond *c, n3_mutex *m) {
    struct timespec t;
    clock_gettime(N3_WAIT_CLOCK, &t);
    t.tv_nsec += 20000000;
    if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; }
    pthread_cond_timedwait(c, m, &t);
}
static inline uint64_t n3_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}
static inline void n3_sleep(uint32_t ms) {
    struct timespec t = {(time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L};
    nanosleep(&t, NULL);
}
#endif
#endif
