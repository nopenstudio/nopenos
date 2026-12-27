#include "app.h"
#include "nopen_embed.h"
#include "nopen_host_api1.h"
#include "nopen_host_api2.h"
#include "nopen_script_api1.h"
#include "nopen_script_api2.h"
#include "nopen_script_api35.h"
#include "nopen_shell_api4.h"
#include <unistd.h>

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    npa_host inner;
    bool allow_network;
} runtime_host_proxy;

static npa_status proxy_authorize(void *user, npa_service service)
{
    runtime_host_proxy *p = user;
    if (service == NPA_NETWORK)
        return p->allow_network ? NPA_OK : NPA_DENIED;
    return p->inner.authorize ? p->inner.authorize(p->inner.user, service) : NPA_DENIED;
}

static npa_status proxy_term_write(void *u, nopen_api_ctx_t *c, npa_span s)
{
    runtime_host_proxy *p = u;
    return p->inner.terminal_write ? p->inner.terminal_write(p->inner.user, c, s) : NPA_DENIED;
}

static npa_status proxy_term_read(void *u, nopen_api_ctx_t *c, size_t lim, npa_buf *out)
{
    runtime_host_proxy *p = u;
    return p->inner.terminal_read ? p->inner.terminal_read(p->inner.user, c, lim, out) : NPA_DENIED;
}

static npa_status proxy_term_clear(void *u, nopen_api_ctx_t *c)
{
    runtime_host_proxy *p = u;
    return p->inner.terminal_clear ? p->inner.terminal_clear(p->inner.user, c) : NPA_DENIED;
}

static npa_status proxy_mono(void *u, uint64_t *out)
{
    runtime_host_proxy *p = u;
    return p->inner.monotonic_us ? p->inner.monotonic_us(p->inner.user, out) : NPA_IO;
}

static npa_status proxy_unix(void *u, int64_t *out)
{
    runtime_host_proxy *p = u;
    return p->inner.unix_us ? p->inner.unix_us(p->inner.user, out) : NPA_IO;
}

static npa_status proxy_sleep(void *u, nopen_api_ctx_t *c, uint32_t us)
{
    runtime_host_proxy *p = u;
    return p->inner.sleep_us ? p->inner.sleep_us(p->inner.user, c, us) : NPA_IO;
}

static npa_status proxy_file(void *u, nopen_api_ctx_t *c, npa_service svc, npa_file_op op,
                             npa_span path, npa_span in, npa_buf *buf, npa_value *val)
{
    runtime_host_proxy *p = u;
    return p->inner.file ? p->inner.file(p->inner.user, c, svc, op, path, in, buf, val) : NPA_DENIED;
}

static bool parse_u16(const char *s, size_t len, uint16_t *out)
{
    if (len == 0 || len > 5)
        return false;
    unsigned long v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (!isdigit((unsigned char)s[i]))
            return false;
        v = v * 10u + (unsigned long)(s[i] - '0');
        if (v > 65535u)
            return false;
    }
    if (v == 0)
        return false;
    *out = (uint16_t)v;
    return true;
}

static bool parse_allow_spec(const char *spec, npa_net_allow_rule *out)
{
    if (!spec || !*spec)
        return false;
    const char *host_start = spec;
    const char *host_end = NULL;
    const char *port_str = NULL;
    if (*spec == '[') {
        const char *rb = strchr(spec + 1, ']');
        if (!rb || rb[1] != ':')
            return false;
        host_start = spec + 1;
        host_end = rb;
        port_str = rb + 2;
    } else {
        const char *colon = strrchr(spec, ':');
        if (!colon || colon == spec)
            return false;
        host_end = colon;
        port_str = colon + 1;
    }
    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= 256u)
        return false;
    uint16_t pmin = 0, pmax = 0;
    const char *dash = strchr(port_str, '-');
    if (dash) {
        if (!parse_u16(port_str, (size_t)(dash - port_str), &pmin) ||
            !parse_u16(dash + 1, strlen(dash + 1), &pmax) || pmax < pmin)
            return false;
    } else {
        if (!parse_u16(port_str, strlen(port_str), &pmin))
            return false;
        pmax = pmin;
    }
    *out = (npa_net_allow_rule){
        .host_pattern = {host_start, hlen},
        .port_min = pmin,
        .port_max = pmax,
        .protocols = NPA_NET_PROTO_ALL,
    };
    return true;
}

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
    npa_host base_host;
    npa_system_host *system = NULL;
    npa_status host_status = npa_system_host_create(options->assets, options->save, options->console,
                                                   &system, &base_host);
    runtime_host_proxy proxy = {
        .inner = base_host,
        .allow_network = options->net_allow_count > 0,
    };
    npa_host wrapped_host = {
        .user = &proxy,
        .platform = native_boot ? "NopenOS" : base_host.platform,
        .authorize = proxy_authorize,
        .terminal_write = proxy_term_write,
        .terminal_read = proxy_term_read,
        .terminal_clear = proxy_term_clear,
        .monotonic_us = proxy_mono,
        .unix_us = proxy_unix,
        .sleep_us = proxy_sleep,
        .file = proxy_file,
    };

    nopen_api_ctx_t *ctx = NULL;
    if (host_status == NPA_OK) {
        uint64_t seed = 0;
        if (wrapped_host.monotonic_us)
            wrapped_host.monotonic_us(wrapped_host.user, &seed);
        ctx = npa_create(&wrapped_host, options->arg_count, options->args, seed);
    }

    bool ok = ctx && npa2_configure_system(ctx, options->random) == NPA_OK &&
              npa_script_register(ctx, runtime) && npa2_script_register(ctx, runtime) &&
              npa35_script_register(ctx, runtime) && npa4_script_register(ctx, runtime);
    if (ok && options->shell_grants) {
        npa4_config shell = {
            .grants = options->shell_grants, .root = options->fs_root,
            .exec_allow = options->exec_allow, .exec_count = options->exec_allow_count,
            .input_fd = STDIN_FILENO, .output_fd = STDOUT_FILENO
        };
        npa_status configured = npa4_configure(ctx, &shell);
        if (configured != NPA_OK) {
            fprintf(stderr, "nopenruntime: API 4 configuration error %d\n", configured);
            ok = false;
        }
    }
    if (!ctx)
        fprintf(stderr, "nopenruntime: could not create API 1 context (host status %d)\n", host_status);

    if (ok) {
        npa_net_config net_cfg = {.ca_file = options->net_ca};
        if (npa_net_configure(ctx, &net_cfg) != NPA_OK)
            ok = false;
        for (size_t i = 0; ok && i < options->net_allow_count; ++i) {
            npa_net_allow_rule rule = {0};
            if (!parse_allow_spec(options->net_allow[i], &rule) ||
                npa_net_allow(ctx, rule) != NPA_OK) {
                fprintf(stderr, "nopenruntime: invalid --net-allow rule: %s\n", options->net_allow[i]);
                ok = false;
            }
        }
    }

    if (ok && options->console)
        ok = nopen_embed_allow_policy(runtime, "os", "konsol", 3);
    if (ok && options->random)
        ok = nopen_embed_allow_policy(runtime, "os", "kripto", 3);
    if (ok && options->assets)
        ok = nopen_embed_allow_policy(runtime, "os", "assets", 3);
    if (ok && options->save)
        ok = nopen_embed_allow_policy(runtime, "os", "save", 3);
    if (ok && options->net_allow_count > 0)
        ok = nopen_embed_allow_policy(runtime, "os", "ag", 3);
    static const struct { unsigned grant; const char *path; } shell_policies[] = {
        {NPA4_FS, "dosya.sistem"}, {NPA4_PROCESS, "süreç"}, {NPA4_TERMINAL, "uçbirim"}, {NPA4_ADMIN, "üs"}
    };
    for (size_t i = 0; ok && i < sizeof(shell_policies)/sizeof(*shell_policies); ++i)
        if (options->shell_grants & shell_policies[i].grant)
            ok = nopen_embed_allow_policy(runtime, "os", shell_policies[i].path, 3);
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
