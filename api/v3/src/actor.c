#include "internal3.h"
#include "nopen_script_api1.h"
#include "nopen_script_api2.h"
#include "nopen_host_api2.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>

static void queue_free(n3_queue *q) {
    while (q->head) {
        n3_message *m = q->head;
        q->head = m->next;
        npa_buf_free(&m->bytes);
        free(m);
    }
}
static bool worker_cancelled(void *p) {
    n3_worker *w = p;
    return atomic_load_explicit(&w->stop, memory_order_acquire) || nopen_embed_cancel_pending(w->runtime);
}
static void capture(void *data, uint32_t tag, const uint8_t *text, size_t len, uint64_t seq) {
    n3_worker *w = data;
    (void)seq;
    if (tag != 1 || !len || len >= 32) return;
    char number[32];
    memcpy(number, text, len); number[len] = 0;
    char *end;
    errno = 0;
    uint64_t handle = strtoull(number, &end, 10);
    npa_span bytes;
    if (errno || *end || npa2_bytes_view(w->ctx, handle, &bytes) != NPA_OK) return;
    char *copy = bytes.len ? malloc(bytes.len) : NULL;
    if (bytes.len && !copy) { w->capture_failed = true; return; }
    if (bytes.len) memcpy(copy, bytes.data, bytes.len);
    npa_buf_free(&w->result);
    w->result = (npa_buf){copy, bytes.len};
}
#if defined(_WIN32)
static DWORD WINAPI worker_main(void *data)
#else
static void *worker_main(void *data)
#endif
{
    n3_worker *w = data;
    npa_host host = {0};
    w->ctx = npa_create(&host, 0, NULL, n3_now());
    npa3_policy policy = {0};
    npa3_state *s = w->ctx ? npa3_create(w->ctx, w->runtime, &policy) : NULL;
    if (s) s->self = w;
    /* Child contexts own all provider state. No host permissions are inherited. */
    bool ok = s && npa2_configure_system(w->ctx, false) == NPA_OK &&
        npa_script_register(w->ctx, w->runtime) && npa2_script_register(w->ctx, w->runtime) &&
        npa3_script_register(s);
    if (ok) {
        /* API 1/2 cancellation probes also see a pre-run stop request. */
        extern void npa3_bind_cancel(nopen_api_ctx_t *, bool (*)(void *), void *);
        npa3_bind_cancel(w->ctx, worker_cancelled, w);
    }
    n3_lock(&w->mutex);
#if defined(__ANDROID__)
    w->tid = gettid();
    w->has_original = sched_getaffinity(w->tid, sizeof(w->original), &w->original) == 0;
#elif defined(__linux__)
    w->has_original = pthread_getaffinity_np(pthread_self(), sizeof(w->original), &w->original) == 0;
#endif
    w->ready = true;
    n3_signal(&w->changed);
    n3_unlock(&w->mutex);
    if (ok && !worker_cancelled(w))
        ok = nopen_embed_load_app_bytes(w->runtime, (uint8_t *)w->app.data, w->app.len) &&
             nopen_embed_run_pending(w->runtime, NULL);
    npa_buf_free(&w->app);
    npa3_destroy(s);
    npa_destroy(w->ctx);
    w->ctx = NULL;
    n3_lock(&w->mutex);
    w->status = worker_cancelled(w) ? 2 : (!ok || w->capture_failed ? 3 : 1);
    w->done = true;
    n3_signal(&w->changed);
    n3_unlock(&w->mutex);
#if defined(_WIN32)
    return 0;
#else
    return NULL;
#endif
}
n3_worker *n3_worker_for(npa3_state *s, uint64_t id) {
    uint64_t slot = id & 255u;
    return slot && slot <= NPA3_MAX_WORKERS && s->generations[slot - 1] == (id >> 8)
        ? s->workers[slot - 1] : NULL;
}
npa3_state *npa3_create(nopen_api_ctx_t *ctx, nopen_runtime_t *rt, const npa3_policy *policy) {
    if (!ctx || !rt || !policy || policy->max_workers > NPA3_MAX_WORKERS) return NULL;
    npa3_state *s = calloc(1, sizeof(*s));
    if (s) { s->ctx = ctx; s->runtime = rt; s->policy = *policy; }
    return s;
}
static void release_worker(n3_worker *w) {
    nopen_embed_destroy(w->runtime);
    queue_free(&w->incoming); queue_free(&w->outgoing);
    npa_buf_free(&w->result); npa_buf_free(&w->app);
    n3_cond_free(&w->changed); n3_mutex_free(&w->mutex);
    free(w);
}
static void join_worker(n3_worker *w) {
    if (w->joined) return;
#if defined(_WIN32)
    WaitForSingleObject(w->thread, INFINITE); CloseHandle(w->thread);
#else
    pthread_join(w->thread, NULL);
#endif
    w->joined = true;
}
void npa3_destroy(npa3_state *s) {
    if (!s) return;
    /* Signal every worker before joining any: cancellation cannot deadlock on mail. */
    for (size_t i = 0; i < NPA3_MAX_WORKERS; ++i) if (s->workers[i]) {
        n3_worker *w = s->workers[i];
        atomic_store_explicit(&w->stop, true, memory_order_release);
        nopen_embed_request_cancel(w->runtime);
        n3_lock(&w->mutex); n3_signal(&w->changed); n3_unlock(&w->mutex);
    }
    for (size_t i = 0; i < NPA3_MAX_WORKERS; ++i) if (s->workers[i]) {
        join_worker(s->workers[i]); release_worker(s->workers[i]);
    }
    free(s);
}
npa_status npa3_start(npa3_state *s, npa_span name, uint64_t *id) {
    if (!s || !id || !s->policy.resolve || s->self) return NPA_DENIED;
    if (n3_cancelled(s)) return NPA_CANCELLED;
    size_t slot = 0;
    while (slot < s->policy.max_workers && s->workers[slot] && !s->workers[slot]->joined) ++slot;
    if (slot == s->policy.max_workers || s->generations[slot] == (UINT64_MAX >> 8)) return NPA_LIMIT;
    if (s->workers[slot]) { release_worker(s->workers[slot]); s->workers[slot] = NULL; }
    n3_worker *w = calloc(1, sizeof(*w));
    if (!w) return NPA_NOMEM;
    atomic_init(&w->stop, false);
    if (!n3_mutex_init(&w->mutex)) { free(w); return NPA_IO; }
    if (!n3_cond_init(&w->changed)) { n3_mutex_free(&w->mutex); free(w); return NPA_IO; }
    npa_status status = s->policy.resolve(s->policy.user, name, &w->app);
    if (status != NPA_OK) { release_worker(w); return status; }
    if (!w->app.data || !w->app.len || w->app.len > NPA_MAX_BYTES) { release_worker(w); return NPA_LIMIT; }
    nopen_embed_callbacks_t cb = {.on_tut = capture, .user_data = w};
    w->runtime = nopen_embed_create(&cb);
    if (!w->runtime) { release_worker(w); return NPA_NOMEM; }
    nopen_embed_set_limits(w->runtime, UINT64_MAX, NPA3_MAIL_BYTES, 512);
#if defined(_WIN32)
    w->thread = CreateThread(NULL, 0, worker_main, w, 0, NULL);
    if (!w->thread) { release_worker(w); return NPA_IO; }
#else
    if (pthread_create(&w->thread, NULL, worker_main, w)) { release_worker(w); return NPA_IO; }
#endif
    s->workers[slot] = w;
    *id = (++s->generations[slot] << 8) | (slot + 1);
    return NPA_OK;
}
npa_status npa3_send(npa3_state *s, uint64_t id, npa_handle handle) {
    n3_worker *w = id ? n3_worker_for(s, id) : s->self;
    if (!w) return NPA_NOT_FOUND;
    if (n3_cancelled(s)) return NPA_CANCELLED;
    npa_span bytes;
    npa_status status = npa2_bytes_view(s->ctx, handle, &bytes);
    if (status != NPA_OK) return status;
    n3_message *m = calloc(1, sizeof(*m));
    if (!m) return NPA_NOMEM;
    if (bytes.len) {
        m->bytes.data = malloc(bytes.len);
        if (!m->bytes.data) { free(m); return NPA_NOMEM; }
        memcpy(m->bytes.data, bytes.data, bytes.len);
    }
    m->bytes.len = bytes.len;
    n3_lock(&w->mutex);
    n3_queue *q = id ? &w->incoming : &w->outgoing;
    if (w->done || atomic_load_explicit(&w->stop, memory_order_acquire)) status = NPA_CANCELLED;
    else if (q->count >= 16384 || bytes.len > NPA3_MAIL_BYTES - q->bytes) status = NPA_LIMIT;
    else {
        if (q->tail) q->tail->next = m; else q->head = m;
        q->tail = m; q->count++; q->bytes += bytes.len;
        n3_signal(&w->changed);
    }
    n3_unlock(&w->mutex);
    if (status != NPA_OK) { npa_buf_free(&m->bytes); free(m); }
    return status;
}
npa_status npa3_receive(npa3_state *s, uint64_t id, npa_handle *out) {
    n3_worker *w = id ? n3_worker_for(s, id) : s->self;
    if (!w || !out) return NPA_NOT_FOUND;
    n3_lock(&w->mutex);
    n3_queue *q = id ? &w->outgoing : &w->incoming;
    while (!q->head && !w->done && !n3_cancelled(s)) n3_wait(&w->changed, &w->mutex);
    npa_status status = n3_cancelled(s) ? NPA_CANCELLED : (!q->head ? NPA_EMPTY : NPA_OK);
    if (status == NPA_OK) {
        n3_message *m = q->head;
        status = npa2_bytes_from(s->ctx, (npa_span){m->bytes.data, m->bytes.len}, out);
        if (status == NPA_OK) {
            q->head = m->next; if (!q->head) q->tail = NULL;
            q->count--; q->bytes -= m->bytes.len;
            npa_buf_free(&m->bytes); free(m);
        }
    }
    n3_unlock(&w->mutex);
    return status;
}
npa_status npa3_result(npa3_state *s, uint64_t id, npa_handle *out) {
    n3_worker *w = n3_worker_for(s, id);
    if (!w || !out) return NPA_NOT_FOUND;
    n3_lock(&w->mutex);
    while (!w->done && !n3_cancelled(s)) n3_wait(&w->changed, &w->mutex);
    npa_status status = n3_cancelled(s) || w->status == 2 ? NPA_CANCELLED : w->status == 3 ? NPA_IO : NPA_OK;
    if (status == NPA_OK)
        status = npa2_bytes_from(s->ctx, (npa_span){w->result.data, w->result.len}, out);
    n3_unlock(&w->mutex);
    return status;
}
npa_status npa3_stop(npa3_state *s, uint64_t id) {
    n3_worker *w = n3_worker_for(s, id);
    if (!w) return NPA_NOT_FOUND;
    atomic_store_explicit(&w->stop, true, memory_order_release);
    nopen_embed_request_cancel(w->runtime);
    n3_lock(&w->mutex); n3_signal(&w->changed); n3_unlock(&w->mutex);
    join_worker(w);
    return NPA_OK;
}
npa_status npa3_status(npa3_state *s, uint64_t id, uint64_t *out) {
    n3_worker *w = n3_worker_for(s, id);
    if (!w || !out) return NPA_NOT_FOUND;
    n3_lock(&w->mutex); *out = w->status; n3_unlock(&w->mutex);
    return NPA_OK;
}
