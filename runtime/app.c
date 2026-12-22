#include "app.h"
#include "nopen_embed.h"
#include "nopen_host_api1.h"
#include "nopen_host_api2.h"
#include "nopen_script_api2.h"
#include "nopen_script_api1.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

static void on_tut(void *context, uint32_t tag, const uint8_t *text,
                   size_t length, uint64_t sequence)
{
    (void)context;
    (void)tag;
    printf("nopenruntime: tut[%" PRIu64 "] = ", sequence);
    fwrite(text, 1, length, stdout);
    putchar('\n');
}

static void on_error(void *context, int status, uint32_t function, uint32_t pc,
                     const char *message)
{
    (void)context;
    fprintf(stderr, "nopenruntime: app error %d (function=%" PRIu32
            ", pc=%" PRIu32 "): %s\n", status, function, pc, message);
}

int nopenos_run_app(const char *path, const nopenos_app_options *options)
{
    const nopen_embed_callbacks_t callbacks = {
        .on_tut = on_tut,
        .on_error = on_error,
    };
    nopen_runtime_t *runtime = nopen_embed_create(&callbacks);
    if (!runtime) {
        fputs("nopenruntime: could not create NopenScript runtime\n", stderr);
        return EXIT_FAILURE;
    }

    const bool native_boot = !options;
    const nopenos_app_options empty = {0};
    if (native_boot)
        options = &empty;
    npa_host host;
    npa_system_host *system = NULL;
    npa_status host_status = npa_system_host_create(options->assets, options->save, options->console,
                                                   &system, &host);
    nopen_api_ctx_t *ctx = NULL;
    if (host_status == NPA_OK) {
        if (native_boot)
            host.platform = "NopenOS";
        uint64_t seed = 0;
        if (host.monotonic_us)
            host.monotonic_us(host.user, &seed);
        ctx = npa_create(&host, options->arg_count, options->args, seed);
    }
    bool ok = ctx && npa2_configure_system(ctx, options->random) == NPA_OK &&
              npa_script_register(ctx, runtime) && npa2_script_register(ctx, runtime);
    if (!ctx)
        fprintf(stderr, "nopenruntime: could not create API 1 context (host status %d)\n", host_status);
    if (ok && options->console)
        ok = nopen_embed_allow_policy(runtime, "os", "konsol", 3);
    if (ok && options->random)
        ok = nopen_embed_allow_policy(runtime, "os", "kripto", 3);
    if (ok && options->assets)
        ok = nopen_embed_allow_policy(runtime, "os", "assets", 3);
    if (ok && options->save)
        ok = nopen_embed_allow_policy(runtime, "os", "save", 3);
    for (size_t i = 0; ok && i < options->library_count; ++i)
        ok = nopen_embed_add_lib_file(runtime, options->libraries[i]);
    if (ok)
        ok = nopen_embed_load_app_file(runtime, path) && nopen_embed_run(runtime, NULL);

    nopen_embed_destroy(runtime);
    npa_destroy(ctx);
    npa_system_host_destroy(system);

    if (fflush(stdout) == EOF) {
        perror("nopenruntime: stdout");
        return EXIT_FAILURE;
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
