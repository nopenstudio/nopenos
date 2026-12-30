#ifndef NOPENOS_OTA_IPC_H
#define NOPENOS_OTA_IPC_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define MAGMA_OTA_IPC_VERSION 1u
#define MAGMA_OTA_SOCKET "/run/nopenium/ota"
#define MAGMA_OTA_CAP_UPDATE 0x4f544131u
#define MAGMA_OTA_NOTES_MAX 1024u
#define MAGMA_OTA_LOG_MAX 8u
#define MAGMA_OTA_LOG_LINE 96u

enum magma_ota_op {
    MAGMA_OTA_OP_STATUS = 1,
    MAGMA_OTA_OP_SET_CHANNEL,
    MAGMA_OTA_OP_CHECK,
    MAGMA_OTA_OP_INSTALL,
    MAGMA_OTA_OP_ROLLBACK,
    MAGMA_OTA_OP_WATCH
};

enum magma_ota_channel {
    MAGMA_OTA_CHANNEL_STABLE = 0,
    MAGMA_OTA_CHANNEL_DEV = 1
};

enum magma_ota_state {
    MAGMA_OTA_STATE_IDLE = 0,
    MAGMA_OTA_STATE_CHECKING,
    MAGMA_OTA_STATE_UP_TO_DATE,
    MAGMA_OTA_STATE_DOWNLOADING,
    MAGMA_OTA_STATE_VERIFYING,
    MAGMA_OTA_STATE_READY,
    MAGMA_OTA_STATE_WRITING,
    MAGMA_OTA_STATE_STAGED,
    MAGMA_OTA_STATE_ROLLED_BACK,
    MAGMA_OTA_STATE_ERROR
};

enum magma_ota_passive_status {
    MAGMA_OTA_PASSIVE_READY = 0,
    MAGMA_OTA_PASSIVE_PROTECTED = 1,
    MAGMA_OTA_PASSIVE_STAGED = 2
};

enum magma_ota_flags {
    MAGMA_OTA_FLAG_REBOOT = 1u << 0
};

typedef struct {
    uint32_t version;
    uint32_t op;
    uint32_t channel;
    uint32_t flags;
    uint32_t capability;
    uint32_t reserved;
} magma_ota_request;

typedef struct {
    uint32_t version;
    int32_t error;
    uint32_t state;
    uint32_t channel;
    uint32_t active_slot;
    uint32_t passive_slot;
    uint32_t active_healthy;
    uint32_t passive_status;
    uint32_t can_rollback;
    uint32_t candidate_ready;
    uint32_t sha256_verified;
    uint32_t ed25519_verified;
    uint32_t progress_percent;
    uint32_t log_count;
    uint64_t progress_done;
    uint64_t progress_total;
    uint64_t candidate_size;
    char current_version[32];
    char passive_version[32];
    char kernel_release[64];
    char candidate_version[32];
    char candidate_published[24];
    char candidate_notes[MAGMA_OTA_NOTES_MAX];
    char error_message[128];
    char logs[MAGMA_OTA_LOG_MAX][MAGMA_OTA_LOG_LINE];
} magma_ota_snapshot;

typedef struct {
    uid_t allowed_uid;
    pid_t allowed_pid;
    int lifetime_pidfd;
    bool allow_root;
    bool grant_os_guncelleme;
} magma_ota_auth;

static inline magma_ota_request magma_ota_make_request(enum magma_ota_op op)
{
    return (magma_ota_request){
        .version = MAGMA_OTA_IPC_VERSION,
        .op = (uint32_t)op,
        .capability = MAGMA_OTA_CAP_UPDATE
    };
}

/* Authenticate an incoming SOCK_SEQPACKET peer via SO_PEERCRED + SO_PEERPIDFD
 * and os:guncelleme policy before any OTA logic executes. */
bool magma_ota_peer_authorized(int connection, const magma_ota_auth *auth,
                               uid_t *peer_uid, pid_t *peer_pid);
bool magma_ota_request_authorized(const magma_ota_request *req, const magma_ota_auth *auth,
                                  uid_t peer_uid);

/* Production client helpers (hardcoded MAGMA_OTA_SOCKET and root server UID 0). */
int magma_ota_call(magma_ota_request request, magma_ota_snapshot *reply);
int magma_ota_watch_open(magma_ota_snapshot *initial);
int magma_ota_watch_read(int fd, magma_ota_snapshot *snapshot);

/* Parameterized helpers for isolated tests and custom endpoints. */
int magma_ota_call_at(const char *socket_path, uid_t expected_server_uid,
                      magma_ota_request request, magma_ota_snapshot *reply);
int magma_ota_watch_open_at(const char *socket_path, uid_t expected_server_uid,
                            magma_ota_snapshot *initial);

#endif
