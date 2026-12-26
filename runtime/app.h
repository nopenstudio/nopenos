#ifndef NOPENOS_RUNTIME_APP_H
#define NOPENOS_RUNTIME_APP_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    const char *assets;
    const char *save;
    bool console, random, affinity;
    const char *const *libraries;
    size_t library_count;
    const char *const *args;
    size_t arg_count;
} nopenos_app_options;

int nopenos_run_app(const char *path, const nopenos_app_options *options);

#endif
