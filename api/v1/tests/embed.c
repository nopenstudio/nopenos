#define _POSIX_C_SOURCE 200809L
#include "nopen_embed.h"
#include "nopen_script_api1.h"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct {
    nopen_runtime_t *rt;
    atomic_bool sleeping, done;
    uint64_t clock;
    char text[128];
} test_session;

static void tut(void *user, uint32_t tag, const uint8_t *text, size_t len, uint64_t sequence)
{
    (void)tag;
    (void)sequence;
    test_session *session = user;
    if (len < sizeof(session->text)) {
        memcpy(session->text, text, len);
        session->text[len] = '\0';
    }
}

static npa_status monotonic(void *user, uint64_t *out)
{
    *out = ((test_session *)user)->clock;
    return NPA_OK;
}

static npa_status sleep_us(void *user, nopen_api_ctx_t *ctx, uint32_t us)
{
    test_session *session = user;
    atomic_store_explicit(&session->sleeping, true, memory_order_release);
    const struct timespec slice = {.tv_nsec = (long)us * 1000};
    nanosleep(&slice, NULL);
    session->clock += us;
    return npa_cancelled(ctx) ? NPA_CANCELLED : NPA_OK;
}

static void *cancel(void *user)
{
    test_session *session = user;
    const struct timespec slice = {.tv_nsec = 1000000};
    while (!atomic_load_explicit(&session->done, memory_order_acquire)) {
        if (atomic_load_explicit(&session->sleeping, memory_order_acquire)) {
            nopen_embed_request_cancel(session->rt);
            break;
        }
        nanosleep(&slice, NULL);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 4)
        return 2;
    test_session session = {0};
    atomic_init(&session.sleeping, false);
    atomic_init(&session.done, false);
    const nopen_embed_callbacks_t options = {.on_tut = tut, .user_data = &session};
    session.rt = nopen_embed_create(&options);
    npa_host host = {.user = &session, .monotonic_us = monotonic, .sleep_us = sleep_us};
    nopen_api_ctx_t *ctx = npa_create(&host, 0, NULL, 0);
    if (!ctx || !session.rt) {
        nopen_embed_destroy(session.rt);
        npa_destroy(ctx);
        return 1;
    }
    bool ok;
    if (argc == 4) {
        ok = npa_script_load(ctx, session.rt, "os.kodlama", argv[2], argv[3]) &&
             nopen_embed_load_app_file(session.rt, argv[1]) && nopen_embed_run(session.rt, NULL);
        if (ok) {
            ok = strcmp(session.text, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0;
            if (ok)
                puts("NPM2 shared provider SHA256 PASS");
        } else {
            fprintf(stderr, "%s\n", nopen_embed_last_error(session.rt));
        }
    } else {
        ok = npa_script_register(ctx, session.rt) && nopen_embed_load_app_file(session.rt, argv[1]);
        pthread_t thread;
        if (ok && pthread_create(&thread, NULL, cancel, &session) == 0) {
            bool completed = nopen_embed_run(session.rt, NULL);
            atomic_store_explicit(&session.done, true, memory_order_release);
            pthread_join(thread, NULL);
            ok = !completed && npa_cancelled(ctx) && session.clock < 100000;
            if (ok)
                printf("ABI_1_1_WAIT_CANCEL PASS simulated_us=%llu status=%d\n",
                       (unsigned long long)session.clock, nopen_embed_last_status(session.rt));
        } else {
            ok = false;
        }
    }
    nopen_embed_destroy(session.rt);
    npa_destroy(ctx);
    return ok ? 0 : 1;
}
