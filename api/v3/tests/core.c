#include "nopen_os_api3.h"
#include "nopen_script_api1.h"
#include "nopen_script_api2.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static npa_status resolve(void *user, npa_span name, npa_buf *out) {
    (void)name;
    FILE *f = fopen(user, "rb"); if (!f) return NPA_IO;
    assert(!fseek(f, 0, SEEK_END)); long n = ftell(f); assert(n > 0); rewind(f);
    out->data = malloc((size_t)n); assert(out->data); out->len = (size_t)n;
    assert(fread(out->data, 1, out->len, f) == out->len); fclose(f); return NPA_OK;
}
int main(int argc, char **argv) {
    assert(argc == 2 && *argv[1]);
    npa_host host = {0};
    nopen_api_ctx_t *ctx = npa_create(&host, 0, NULL, 42); assert(ctx);
    nopen_runtime_t *rt = nopen_embed_create(NULL); assert(rt);
    npa3_policy policy = {.user = argv[1], .max_workers = 8, .resolve = resolve, .allow_affinity = true};
    npa3_state *s = npa3_create(ctx, rt, &policy); assert(s);
    assert(npa_script_register(ctx, rt) && npa2_script_register(ctx, rt) && npa3_script_register(s));
    uint64_t timer, interval, event;
    assert(npa3_timer(s, 0, false, &timer) == NPA_OK);
    assert(npa3_event(s, &event) == NPA_OK && event == timer);
    assert(npa3_event(s, &event) == NPA_EMPTY);
    assert(npa3_timer(s, 1, true, &interval) == NPA_OK);
    assert(npa3_event(s, &event) == NPA_OK && event == interval);
    assert(npa3_timer_cancel(s, interval) == NPA_OK);
    assert(npa3_timer(s, 0, true, &timer) == NPA_RANGE);
    assert(npa3_sleep(s, 5) == NPA_OK);
    assert(npa3_cpu_count() > 0);
    npa_value topology = {0}; assert(npa3_topology(s, &topology) == NPA_OK); npa_drop(topology);
    uint64_t workers[8], ninth;
    for (size_t i = 0; i < 8; ++i) assert(npa3_start(s, NPA_LITERAL("echo.app"), &workers[i]) == NPA_OK);
    assert(npa3_start(s, NPA_LITERAL("echo.app"), &ninth) == NPA_LIMIT);
    bool applied = true;
    assert(npa3_affinity(s, workers[0], 0, false, false, &applied) == NPA_OK && !applied);
    assert(npa3_affinity(s, workers[0], UINT64_MAX, true, false, &applied) == NPA_OK && !applied);
    npa_handle bytes;
    assert(npa2_bytes_from(ctx, NPA_LITERAL("izole"), &bytes) == NPA_OK);
    /* All eight VMs execute 1250 receives and sends each, 10,000 roundtrips. */
    for (size_t round = 0; round < 1250; ++round) {
        for (size_t i = 0; i < 8; ++i) assert(npa3_send(s, workers[i], bytes) == NPA_OK);
        for (size_t i = 0; i < 8; ++i) {
            npa_handle answer; npa_span view;
            assert(npa3_receive(s, workers[i], &answer) == NPA_OK);
            assert(npa2_bytes_view(ctx, answer, &view) == NPA_OK && view.len == 5 && !memcmp(view.data, "izole", 5));
            assert(npa_close(ctx, answer) == NPA_OK);
        }
    }
    for (size_t i = 0; i < 8; ++i) {
        npa_handle result;
        assert(npa3_result(s, workers[i], &result) == NPA_OK);
        assert(npa_close(ctx, result) == NPA_OK);
        assert(npa3_stop(s, workers[i]) == NPA_OK);
    }
    assert(npa_close(ctx, bytes) == NPA_OK);
    npa3_destroy(s);
    /* Immediate stop before VM run and waiting-on-empty-mailbox shutdown. */
    for (size_t i = 0; i < 40; ++i) {
        s = npa3_create(ctx, rt, &policy); assert(s);
        assert(npa3_start(s, NPA_LITERAL("echo.app"), &ninth) == NPA_OK);
        assert(npa3_stop(s, ninth) == NPA_OK);
        npa3_destroy(s);
    }
    s = npa3_create(ctx, rt, &policy); assert(s);
    npa_cancel(ctx);
    assert(npa3_sleep(s, 10000) == NPA_CANCELLED);
    assert(npa3_event(s, &event) == NPA_CANCELLED);
    npa3_destroy(s); nopen_embed_destroy(rt); npa_destroy(ctx);
    puts("PASS API3: 8 isolated VMs, 10000 messages, timers, denied affinity, cancellation");
    return 0;
}
