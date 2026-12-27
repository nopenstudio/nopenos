#ifndef NPA_INTERNAL4_H
#define NPA_INTERNAL4_H
#include "nopen_shell_api4.h"
#include "internal.h"
#include <limits.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/stat.h>

#define NPA4_PATH 4096
#define NPA4_MAX_FILE (1024u*1024u)
#define NPA4_IO_CHUNK 8192u
#define NPA4_MAX_ENV 128u
#define NPA4_MAX_ARGS 128u
#define NPA4_MAX_CHILDREN 32u
#define NPA4_MAX_LINE 4096

typedef struct {
    npa4_config config;
    int root, wake[2];
    bool confined;
    char cwd[NPA4_PATH];
    char *environment[NPA4_MAX_ENV+1];
    char *allow[NPA4_MAX_ARGS];
    struct stat allowed_identity[NPA4_MAX_ARGS];
    size_t env_count, allow_count;
    unsigned children;
    uint32_t token, admin_ticket;
    void *terminal;
    void *foreground;
} shell4;

npa_status npa4_errno(int);
npa_status npa4_ready(nopen_api_ctx_t *, unsigned, npa_handle, shell4 **);
npa_status npa4_insert(nopen_api_ctx_t *, shell4 *, unsigned, void *, npa_slot_drop, npa_handle *);
void *npa4_payload(nopen_api_ctx_t *, npa_handle, unsigned);
npa_status npa4_poll(nopen_api_ctx_t *, struct pollfd *, nfds_t, uint32_t);
npa_status npa4_path(shell4 *, npa_span, char[NPA4_PATH]);
npa_status npa4_directory(shell4 *, const char *, int *);
npa_status npa4_text(npa_span, char *, size_t);
npa_status npa4_record(const char *const *, const npa_value *, size_t, npa_value *);
npa_status npa4_open_terminal(nopen_api_ctx_t *, shell4 *, npa_handle *);
npa_status npa4_admin_transport(shell4 *, enum npa4_admin_operation, uint32_t, uint32_t, npa_buf *, uint32_t *);
int npa4_terminal_fd(const shell4 *);
void npa4_terminal_input(nopen_api_ctx_t *);
void npa4_interrupt(shell4 *);
#endif
