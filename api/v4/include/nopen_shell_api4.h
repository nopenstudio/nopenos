#ifndef NOPEN_SHELL_API4_H
#define NOPEN_SHELL_API4_H
#include "nopen_os_api1.h"

enum { NPA4_FS=1, NPA4_PROCESS=2, NPA4_TERMINAL=4, NPA4_ADMIN=8 };
enum { NPA4_FS_SLOT=96, NPA4_PROCESS_SLOT, NPA4_CHILD_SLOT, NPA4_TERMINAL_SLOT, NPA4_ADMIN_SLOT };
#define NPA4_UNSUPPORTED ((npa_status)10)
#define NPA4_TIMEOUT ((npa_status)11)
enum { NPA4_LINE=1, NPA4_KEY, NPA4_INTERRUPT, NPA4_EOF };
enum npa4_admin_operation {
    NPA4_US_OPEN, NPA4_US_REALMS, NPA4_US_TREE, NPA4_US_SERVICES,
    NPA4_US_FREEZE, NPA4_US_THAW, NPA4_US_AFFINITY, NPA4_US_TERMINATE,
    NPA4_US_REQUEST, NPA4_US_APPROVE, NPA4_US_CANCEL
};

typedef struct {
    unsigned grants;
    const char *root;
    const char *const *exec_allow;
    size_t exec_count;
    int input_fd, output_fd;
    /* Optional trusted host transport. Applications cannot supply callbacks. */
    npa_status (*admin)(void *, enum npa4_admin_operation, uint32_t, uint32_t, npa_buf *, uint32_t *);
    void *admin_user;
} npa4_config;

npa_status npa4_configure(nopen_api_ctx_t *, const npa4_config *);
npa_status npa4_open(nopen_api_ctx_t *, unsigned, npa_handle *);
npa_status npa4_close(nopen_api_ctx_t *, npa_handle, unsigned);
npa_status npa4_pwd(nopen_api_ctx_t *, npa_handle, npa_buf *);
npa_status npa4_cd(nopen_api_ctx_t *, npa_handle, npa_span);
npa_status npa4_list(nopen_api_ctx_t *, npa_handle, npa_span, npa_value *);
npa_status npa4_mkdir(nopen_api_ctx_t *, npa_handle, npa_span);
npa_status npa4_remove(nopen_api_ctx_t *, npa_handle, npa_span, bool directory);
npa_status npa4_exists(nopen_api_ctx_t *, npa_handle, npa_span, bool *);
npa_status npa4_read(nopen_api_ctx_t *, npa_handle, npa_span, npa_buf *);
npa_status npa4_write(nopen_api_ctx_t *, npa_handle, npa_span, npa_span);
npa_status npa4_copy(nopen_api_ctx_t *, npa_handle, npa_span, npa_span);
npa_status npa4_move(nopen_api_ctx_t *, npa_handle, npa_span, npa_span);
npa_status npa4_info(nopen_api_ctx_t *, npa_handle, npa_span, npa_value *);
npa_status npa4_disk(nopen_api_ctx_t *, npa_handle, npa_value *);
npa_status npa4_spawn(nopen_api_ctx_t *, npa_handle, npa_span program, npa_value args, npa_span cwd,
                      npa_value environment, npa_handle *);
npa_status npa4_send(nopen_api_ctx_t *, npa_handle, npa_span, uint32_t ms, size_t *);
npa_status npa4_end_input(nopen_api_ctx_t *, npa_handle);
npa_status npa4_receive(nopen_api_ctx_t *, npa_handle, bool error, uint32_t ms, npa_buf *);
npa_status npa4_wait(nopen_api_ctx_t *, npa_handle, uint32_t ms, int *);
npa_status npa4_running(nopen_api_ctx_t *, npa_handle, bool *);
npa_status npa4_signal(nopen_api_ctx_t *, npa_handle, bool terminate);
npa_status npa4_env_get(nopen_api_ctx_t *, npa_handle, npa_span, npa_buf *);
npa_status npa4_env_set(nopen_api_ctx_t *, npa_handle, npa_span, npa_span);
npa_status npa4_env_remove(nopen_api_ctx_t *, npa_handle, npa_span);
npa_status npa4_env_list(nopen_api_ctx_t *, npa_handle, npa_value *);
npa_status npa4_terminal_wait(nopen_api_ctx_t *, npa_handle, uint32_t, unsigned *);
npa_status npa4_terminal_take(nopen_api_ctx_t *, npa_handle, bool line, npa_buf *);
npa_status npa4_terminal_size(nopen_api_ctx_t *, npa_handle, npa_value *);
npa_status npa4_terminal_clear(nopen_api_ctx_t *, npa_handle);
npa_status npa4_admin(nopen_api_ctx_t *, npa_handle, enum npa4_admin_operation, uint32_t, uint32_t,
                      npa_buf *, uint32_t *);
struct nopen_runtime;
bool npa4_script_register(nopen_api_ctx_t *, struct nopen_runtime *);
#endif
