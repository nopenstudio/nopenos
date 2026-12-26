#ifndef NPA3_INTERNAL_H
#define NPA3_INTERNAL_H
#include "nopen_os_api3.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include "platform.h"
typedef struct n3_message { struct n3_message *next; npa_buf bytes; } n3_message;
typedef struct { n3_message *head, *tail; size_t count, bytes; } n3_queue;
typedef struct n3_worker {
    n3_thread thread;
    n3_mutex mutex;
    n3_cond changed;
    nopen_runtime_t *runtime;
    nopen_api_ctx_t *ctx;
    npa_buf app, result;
    n3_queue incoming, outgoing;
    atomic_bool stop;
    bool done, joined, ready, capture_failed;
    uint64_t status;
#if defined(_WIN32)
    DWORD_PTR original;
#elif defined(__linux__) || defined(__ANDROID__)
    cpu_set_t original;
    bool has_original;
#if defined(__ANDROID__)
    pid_t tid;
#endif
#endif
} n3_worker;
typedef struct { uint64_t id, due, interval; bool active; } n3_timer;
struct npa3_state {
    nopen_api_ctx_t *ctx;
    nopen_runtime_t *runtime;
    npa3_policy policy;
    n3_worker *self;
    n3_worker *workers[NPA3_MAX_WORKERS];
    uint64_t generations[NPA3_MAX_WORKERS];
    n3_timer timers[NPA3_MAX_TIMERS];
    uint64_t next_timer;
};
n3_worker *n3_worker_for(npa3_state *, uint64_t);
static inline bool n3_cancelled(npa3_state *s) {
    return npa_cancelled(s->ctx) || nopen_embed_cancel_pending(s->runtime) ||
           (s->self && atomic_load_explicit(&s->self->stop, memory_order_acquire));
}
#endif
