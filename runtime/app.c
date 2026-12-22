#include "app.h"
#include "nopen_embed.h"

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

int nopenos_run_app(const char *path)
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

    bool ok = nopen_embed_load_app_file(runtime, path) &&
              nopen_embed_run(runtime, NULL);
    nopen_embed_destroy(runtime);

    if (fflush(stdout) == EOF) {
        perror("nopenruntime: stdout");
        return EXIT_FAILURE;
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
