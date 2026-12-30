#ifndef NOPEN_OTA_SERVER_H
#define NOPEN_OTA_SERVER_H

#include "boot.h"
#include "nopenos/ota_ipc.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    int listen_fd;
    int stop_fd;
    magma_ota_auth auth;
    char active_slot;
    char current_version[32];
    const char *esp_path;
    const char *cache_path;
    const char *lock_path;
    const char *key_path;
    const char *active_dev;
    const char *passive_dev;
    bool ota_mounted;
    void (*on_reboot)(void *user);
    void *reboot_user;
#ifdef NOPEN_OTA_TEST
    uint16_t test_port;
    const char *test_ca;
    bool allow_unprivileged_key;
    uint32_t test_step_delay_ms;
#endif
} ota_server_config;

/* Run the Magma OTA IPC server loop until stop_fd triggers, lifetime_pidfd exits,
 * or listen_fd errors. Joins any active worker and closes all internal fds before returning. */
int ota_server_run(const ota_server_config *config);

#endif
