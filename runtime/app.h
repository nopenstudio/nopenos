#ifndef NOPENOS_RUNTIME_APP_H
#define NOPENOS_RUNTIME_APP_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    const char *assets;
    const char *save;
    bool console, random;
    const char *const *libraries;
    size_t library_count;
    const char *const *net_allow;
    size_t net_allow_count;
    const char *net_ca;
    unsigned shell_grants;
    const char *fs_root;
    const char *const *exec_allow;
    size_t exec_allow_count;
    const char *const *args;
    size_t arg_count;
} nopenos_app_options;

int nopenos_run_app(const char *path, const nopenos_app_options *options);

#endif
