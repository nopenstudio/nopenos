#ifndef NOPEN_OS_API3_H
#define NOPEN_OS_API3_H
#include "nopen_os_api2.h"
#include "nopen_embed.h"
#define NOPEN_OS_API3_VERSION 3u
#define NPA3_MAX_WORKERS 64u
#define NPA3_MAX_TIMERS 128u
#define NPA3_MAIL_BYTES (64u * 1024u * 1024u)
typedef struct npa3_state npa3_state;
/* Owner-thread callbacks. resolve returns a malloc-owned, verified-by-VM .app.
 * No source compiler or arbitrary filesystem access is granted to workers.
 * poll shares the owner's event loop with host network readiness; timeout <=20ms. */
typedef struct {
    void *user;
    size_t max_workers;
    npa_status (*resolve)(void *, npa_span, npa_buf *);
    npa_status (*poll)(void *, nopen_api_ctx_t *, uint32_t timeout_ms);
    bool allow_affinity;
} npa3_policy;
npa3_state *npa3_create(nopen_api_ctx_t *, nopen_runtime_t *, const npa3_policy *);
void npa3_destroy(npa3_state *); /* cancel, join all workers, then free */
bool npa3_script_register(npa3_state *);
struct np_module_v1;
const struct np_module_v1 *npa3_script_module(const char *);
npa_status npa3_start(npa3_state *, npa_span app_name, uint64_t *worker);
/* worker=0 addresses the parent from inside a worker. Only copied os.bayt data. */
npa_status npa3_send(npa3_state *, uint64_t worker, npa_handle bytes);
npa_status npa3_receive(npa3_state *, uint64_t worker, npa_handle *bytes);
npa_status npa3_result(npa3_state *, uint64_t worker, npa_handle *bytes);
npa_status npa3_stop(npa3_state *, uint64_t worker);
npa_status npa3_status(npa3_state *, uint64_t worker, uint64_t *status);
/* status: 0 running, 1 completed, 2 cancelled, 3 failed. */
npa_status npa3_timer(npa3_state *, uint64_t milliseconds, bool repeat, uint64_t *timer);
npa_status npa3_timer_cancel(npa3_state *, uint64_t timer);
npa_status npa3_event(npa3_state *, uint64_t *timer);
npa_status npa3_sleep(npa3_state *, uint64_t milliseconds);
size_t npa3_cpu_count(void);
npa_status npa3_topology(npa3_state *, npa_value *);
/* Permission denied => NPA_OK + applied=false. Never changes scheduling then. */
npa_status npa3_affinity(npa3_state *, uint64_t worker, uint64_t cpu,
                         bool authorized, bool restore, bool *applied);
#endif
