#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sipahi.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

/* ---- 1. Ebeveyn PIN Doğrulama (Argon2id + Kalıcı Üstel Bekleme) ----------- */

static uint32_t backoff_seconds_for(uint32_t failed_attempts)
{
    static const uint32_t table[] = {
        0u, 0u, 0u, /* İlk 3 deneme anında */
        5u, 15u, 45u, 120u, 300u, 900u, 3600u
    };
    if (failed_attempts < SIPAHI_PIN_FREE_TRIES)
        return 0u;
    size_t idx = failed_attempts;
    if (idx >= sizeof(table) / sizeof(table[0]))
        idx = (sizeof(table) / sizeof(table[0])) - 1u;
    return table[idx];
}

int sipahi_pin_set(sipahi_pin_state *pin, const char *raw_pin, size_t pin_len)
{
    if (!pin || !raw_pin || pin_len < 4u || pin_len >= SIPAHI_PIN_MAX)
        return -EINVAL;
    uint8_t salt[SIPAHI_SALT_BYTES];
    uint8_t derived[SIPAHI_HASH_BYTES];
    int rc = sipahi_random_bytes(salt, sizeof(salt));
    if (rc == 0) {
        uint32_t mem = pin->memory_kib ? pin->memory_kib : SIPAHI_PIN_ARGON2_MEM_KIB;
        uint32_t iters = pin->iterations ? pin->iterations : SIPAHI_PIN_ARGON2_TIME;
        rc = sipahi_argon2id((const uint8_t *)raw_pin, pin_len, salt, sizeof(salt),
                             iters, mem, derived, sizeof(derived));
        if (rc == 0) {
            pin->configured = 1u;
            memcpy(pin->salt, salt, sizeof(salt));
            memcpy(pin->hash, derived, sizeof(derived));
            pin->memory_kib = mem;
            pin->iterations = iters;
            pin->failed_attempts = 0u;
            pin->locked_until = 0u;
        }
    }
    sipahi_secure_zero(salt, sizeof(salt));
    sipahi_secure_zero(derived, sizeof(derived));
    return rc;
}

int sipahi_pin_verify(sipahi_pin_state *pin, const char *raw_pin, size_t pin_len,
                      uint64_t now_sec, uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec)
        *out_retry_after_sec = 0u;
    if (!pin || !pin->configured)
        return -ENOENT;
    if (!raw_pin || pin_len == 0u || pin_len >= SIPAHI_PIN_MAX)
        return -EINVAL;

    if (pin->locked_until > now_sec) {
        if (out_retry_after_sec) {
            uint64_t diff = pin->locked_until - now_sec;
            *out_retry_after_sec = diff > UINT32_MAX ? UINT32_MAX : (uint32_t)diff;
        }
        return -EBUSY;
    }

    uint8_t derived[SIPAHI_HASH_BYTES];
    int rc = sipahi_argon2id((const uint8_t *)raw_pin, pin_len,
                             pin->salt, sizeof(pin->salt),
                             pin->iterations ? pin->iterations : SIPAHI_PIN_ARGON2_TIME,
                             pin->memory_kib ? pin->memory_kib : SIPAHI_PIN_ARGON2_MEM_KIB,
                             derived, sizeof(derived));
    if (rc < 0) {
        sipahi_secure_zero(derived, sizeof(derived));
        return rc;
    }

    bool ok = sipahi_ct_equal(derived, pin->hash, SIPAHI_HASH_BYTES);
    sipahi_secure_zero(derived, sizeof(derived));
    if (ok) {
        pin->failed_attempts = 0u;
        pin->locked_until = 0u;
        return 0;
    }

    if (pin->failed_attempts < UINT32_MAX)
        pin->failed_attempts++;
    uint32_t wait = backoff_seconds_for(pin->failed_attempts);
    if (wait > 0u) {
        pin->locked_until = now_sec + (uint64_t)wait;
        if (out_retry_after_sec)
            *out_retry_after_sec = wait;
    }
    return -EACCES;
}

/* ---- 2. Kalıcı Durum Saklama (Geliştirici Modu ASLA kalıcı kaydedilmez) --- */

#define SIPAHI_STATE_MAGIC 0x53505331u /* 'SPS1' */

typedef struct {
    uint32_t magic;
    uint32_t version;
    sipahi_time_policy time_policy;
    sipahi_launch_policy launch_policy;
    sipahi_net_policy net_policy;
    sipahi_pin_state pin;
    uint8_t vault_has_pubkey;
    uint8_t vault_parent_pubkey[SIPAHI_KEY_BYTES];
} persisted_broker_state;

void sipahi_broker_init(sipahi_broker_state *state, uid_t child_uid, uid_t parent_uid,
                        const char *cgroup_root, const char *state_path, const char *audit_path)
{
    if (!state)
        return;
    memset(state, 0, sizeof(*state));
    bekci_time_policy_init(&state->time_policy, child_uid);
    bekci_launch_policy_init(&state->launch_policy);
    sipahi_net_policy_init(&state->net_policy, child_uid);
    sipahi_vault_writer_init(&state->vault, child_uid, parent_uid);
    sipahi_audit_init(&state->audit, 32u, 10u, NULL);
    /* Geliştirici Modu yeniden başlatmada KESİNLİKLE kapalı başlar. */
    state->dev_mode = 0u;
    if (cgroup_root && *cgroup_root)
        snprintf(state->cgroup_root, sizeof(state->cgroup_root), "%s", cgroup_root);
    if (state_path && *state_path)
        snprintf(state->state_path, sizeof(state->state_path), "%s", state_path);
    if (audit_path && *audit_path)
        snprintf(state->audit_path, sizeof(state->audit_path), "%s", audit_path);
}

static int write_exact(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        off += (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EBADMSG;
        off += (size_t)n;
    }
    return 0;
}

int sipahi_broker_save(const sipahi_broker_state *state)
{
    if (!state)
        return -EINVAL;
    int rc = 0;
    if (state->state_path[0]) {
        char tmp[SIPAHI_PATH_MAX + 16];
        int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", state->state_path, (long)getpid());
        if (n < 0 || (size_t)n >= sizeof(tmp))
            return -ENAMETOOLONG;

        persisted_broker_state disk;
        memset(&disk, 0, sizeof(disk));
        disk.magic = SIPAHI_STATE_MAGIC;
        disk.version = SIPAHI_IPC_VERSION;
        disk.time_policy = state->time_policy;
        disk.launch_policy = state->launch_policy;
        disk.net_policy = state->net_policy;
        disk.pin = state->pin;
        disk.vault_has_pubkey = state->vault.has_pubkey;
        memcpy(disk.vault_parent_pubkey, state->vault.parent_pubkey, SIPAHI_KEY_BYTES);

        int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0)
            return -errno;
        rc = write_exact(fd, &disk, sizeof(disk));
        if (rc == 0 && fsync(fd) < 0)
            rc = -errno;
        close(fd);
        sipahi_secure_zero(&disk, sizeof(disk));
        if (rc < 0) {
            unlink(tmp);
            return rc;
        }
        if (rename(tmp, state->state_path) < 0) {
            rc = -errno;
            unlink(tmp);
            return rc;
        }
    }
    if (rc == 0 && state->audit_path[0])
        rc = sipahi_audit_save(&state->audit, state->audit_path);
    return rc;
}

int sipahi_broker_load(sipahi_broker_state *state)
{
    if (!state)
        return -EINVAL;
    /* Yeniden başlatma kuralı: Geliştirici Modu her yüklemede kesinlikle false olur. */
    state->dev_mode = 0u;
    if (!state->state_path[0])
        return -ENOENT;

    int fd = open(state->state_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    persisted_broker_state disk;
    int rc = read_exact(fd, &disk, sizeof(disk));
    close(fd);
    if (rc == 0 && (disk.magic != SIPAHI_STATE_MAGIC || disk.version != SIPAHI_IPC_VERSION))
        rc = -EBADMSG;
    if (rc == 0) {
        state->time_policy = disk.time_policy;
        state->launch_policy = disk.launch_policy;
        state->net_policy = disk.net_policy;
        state->pin = disk.pin;
        state->vault.has_pubkey = disk.vault_has_pubkey;
        memcpy(state->vault.parent_pubkey, disk.vault_parent_pubkey, SIPAHI_KEY_BYTES);
        state->dev_mode = 0u;
    }
    sipahi_secure_zero(&disk, sizeof(disk));
    if (rc == 0 && state->audit_path[0]) {
        int arc = sipahi_audit_load(&state->audit, state->audit_path);
        if (arc < 0 && arc != -ENOENT)
            rc = arc;
    }
    return rc;
}

/* ---- 3. Yarışsız Magma IPC (SO_PEERCRED + SO_PEERPIDFD + KAPTAN) ---------- */

static uint64_t current_epoch(uint64_t provided)
{
    if (provided != 0u)
        return provided;
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && ts.tv_sec > 0)
        return (uint64_t)ts.tv_sec;
    return 1u;
}

static int wait_readable(int fd, int timeout_ms)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int rc;
    do {
        rc = poll(&p, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc > 0 && (p.revents & POLLIN);
}

static bool peer_pidfd_alive(int conn, int lifetime_pidfd)
{
    int peerfd = -1;
    socklen_t sz = sizeof(peerfd);
    if (getsockopt(conn, SOL_SOCKET, SO_PEERPIDFD, &peerfd, &sz) < 0 ||
        peerfd < 0 || sz != sizeof(peerfd)) {
        if (peerfd >= 0)
            close(peerfd);
        return false;
    }
    bool live;
    if (lifetime_pidfd >= 0) {
        struct pollfd fds[2] = {
            {.fd = lifetime_pidfd, .events = POLLIN},
            {.fd = peerfd, .events = POLLIN}
        };
        live = poll(fds, 2, 0) == 0;
    } else {
        struct pollfd f = {.fd = peerfd, .events = POLLIN};
        live = poll(&f, 1, 0) == 0;
    }
    close(peerfd);
    return live;
}

static bool is_child_peer(const struct ucred *peer, const sipahi_ipc_auth *auth)
{
    return auth && auth->child_uid != 0 && peer->uid == auth->child_uid;
}

static bool peer_is_kaptan(int conn, const struct ucred *peer,
                           const sipahi_ipc_auth *auth, uint32_t cap)
{
    if (!auth || peer->pid <= 0 || is_child_peer(peer, auth))
        return false;
    if (cap != SIPAHI_CAP_KAPTAN)
        return false;
    if (auth->allow_root && peer->uid == 0)
        return peer_pidfd_alive(conn, -1);
    if (peer->uid != auth->parent_uid)
        return false;
    if (auth->parent_pid > 0 && peer->pid != auth->parent_pid)
        return false;
    return peer_pidfd_alive(conn, auth->parent_lifetime_pidfd);
}

static bool peer_can_read(int conn, const struct ucred *peer,
                          const sipahi_ipc_auth *auth, uint32_t cap)
{
    if (!auth || peer->pid <= 0 || is_child_peer(peer, auth))
        return false;
    if (cap != SIPAHI_CAP_READ && cap != SIPAHI_CAP_KAPTAN)
        return false;
    if (auth->allow_root && peer->uid == 0)
        return peer_pidfd_alive(conn, -1);
    if (peer->uid != auth->parent_uid)
        return false;
    if (auth->parent_pid > 0 && peer->pid != auth->parent_pid)
        return false;
    return peer_pidfd_alive(conn, auth->parent_lifetime_pidfd);
}

static bool peer_is_bekci(int conn, const struct ucred *peer,
                          const sipahi_ipc_auth *auth, uint32_t cap)
{
    if (!auth || peer->pid <= 0 || is_child_peer(peer, auth))
        return false;
    if (cap != SIPAHI_CAP_BEKCI)
        return false;
    if (auth->allow_root && peer->uid == 0)
        return peer_pidfd_alive(conn, -1);
    if (peer->uid != auth->bekci_uid)
        return false;
    if (auth->bekci_pid > 0 && peer->pid != auth->bekci_pid)
        return false;
    return peer_pidfd_alive(conn, auth->bekci_lifetime_pidfd);
}

static void fill_common_reply(const sipahi_broker_state *state, sipahi_ipc_reply *reply)
{
    reply->version = SIPAHI_IPC_VERSION;
    reply->pin_configured = state->pin.configured;
    reply->failed_attempts = state->pin.failed_attempts;
    reply->dev_mode = state->dev_mode;
    reply->time_policy = state->time_policy;
    reply->launch_policy = state->launch_policy;
    reply->lease_count = state->net_policy.lease_count;
    reply->vault_count = state->vault.record_count;
    reply->vault_last_seq = state->vault.next_seq > 1u ? state->vault.next_seq - 1u : 0u;
    reply->audit_count = state->audit.count;
    reply->audit_dropped = state->audit.dropped_rate_limited;
}

static void fill_audit_entries(const sipahi_audit_log *log, sipahi_ipc_reply *reply)
{
    uint32_t take = log->count < SIPAHI_REPLY_AUDIT_MAX ? log->count : SIPAHI_REPLY_AUDIT_MAX;
    reply->audit_count = take;
    for (uint32_t i = 0; i < take; ++i) {
        uint32_t idx = (log->head + SIPAHI_AUDIT_RING_MAX - take + i) % SIPAHI_AUDIT_RING_MAX;
        reply->audit[i] = log->entries[idx];
    }
}

static int verify_pin_and_audit(sipahi_broker_state *state, const char *pin, size_t pin_len,
                                uint64_t now_sec, const struct ucred *peer,
                                uint32_t *retry_after)
{
    int rc = sipahi_pin_verify(&state->pin, pin, pin_len, now_sec, retry_after);
    if (rc == -EBUSY) {
        (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_PIN_LOCKOUT, -EBUSY,
                                  peer->uid, peer->pid, "sipahi-ipc", "pin",
                                  "ebeveyn PIN geçici kilitli (hız sınırı)");
        (void)sipahi_broker_save(state);
    } else if (rc == -EACCES) {
        (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_PIN_FAIL, -EACCES,
                                  peer->uid, peer->pid, "sipahi-ipc", "pin",
                                  "hatalı ebeveyn PIN denemesi");
        (void)sipahi_broker_save(state);
    } else if (rc == 0) {
        (void)sipahi_broker_save(state);
    }
    return rc;
}

int sipahi_ipc_handle_one(int listen_fd, sipahi_broker_state *state, const sipahi_ipc_auth *auth)
{
    if (listen_fd < 0 || !state || !auth)
        return -EINVAL;
    int conn = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (conn < 0)
        return -errno;

    sipahi_ipc_request *req = calloc(1, sizeof(*req));
    sipahi_ipc_reply *reply = calloc(1, sizeof(*reply));
    if (!req || !reply) {
        free(req);
        free(reply);
        close(conn);
        return -ENOMEM;
    }

    reply->version = SIPAHI_IPC_VERSION;
    reply->error = -EACCES;

    struct ucred peer = {.pid = -1, .uid = (uid_t)-1, .gid = (gid_t)-1};
    socklen_t psize = sizeof(peer);
    bool got_peer = getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &peer, &psize) == 0 &&
                    psize == sizeof(peer) && peer.pid > 0;

    ssize_t got = wait_readable(conn, 250) ? recv(conn, req, sizeof(*req), MSG_TRUNC) : -1;
    if (got != (ssize_t)sizeof(*req) || req->version != SIPAHI_IPC_VERSION) {
        reply->error = -EPROTO;
        goto send_and_cleanup;
    }
    req->app_name[sizeof(req->app_name) - 1u] = '\0';
    req->domain[sizeof(req->domain) - 1u] = '\0';
    req->pin[sizeof(req->pin) - 1u] = '\0';
    req->new_pin[sizeof(req->new_pin) - 1u] = '\0';

    uint64_t now_sec = current_epoch(req->now_sec);

    if (!got_peer || is_child_peer(&peer, auth)) {
        (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                  peer.uid, peer.pid, "sipahi-ipc", SIPAHI_IPC_SOCKET,
                                  "çocuk/yetkisiz süreç IPC çağrısı reddedildi");
        (void)sipahi_broker_save(state);
        reply->error = -EACCES;
        goto send_and_cleanup;
    }

    switch (req->op) {
    case SIPAHI_OP_STATUS:
    case SIPAHI_OP_TIME_GET:
    case SIPAHI_OP_LAUNCH_GET:
    case SIPAHI_OP_DEVMODE_GET:
        if (!peer_can_read(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "durum",
                                      "okuma yetkisi yok");
            reply->error = -EACCES;
        } else {
            reply->error = 0;
        }
        break;

    case SIPAHI_OP_TIME_SET:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "sure",
                                      "Kaptan yetkisi yok");
            reply->error = -EACCES;
        } else {
            state->time_policy.daily_limit_sec = req->daily_limit_sec;
            state->time_policy.sleep_enabled = req->sleep_enabled ? 1u : 0u;
            state->time_policy.sleep_start_min = req->sleep_start_min % 1440u;
            state->time_policy.sleep_end_min = req->sleep_end_min % 1440u;
            state->time_policy.manual_freeze = req->manual_freeze ? 1u : 0u;
            reply->error = sipahi_broker_save(state);
        }
        break;

    case SIPAHI_OP_TIME_TICK:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability) &&
            !peer_is_bekci(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "sure-tick",
                                      "süre değerlendirme yetkisi yok");
            reply->error = -EACCES;
        } else {
            if (req->used_today_sec > state->time_policy.used_today_sec)
                state->time_policy.used_today_sec = req->used_today_sec;
            reply->error = bekci_time_evaluate(&state->time_policy, state->cgroup_root,
                                               req->current_minute, now_sec, &state->audit);
            if (reply->error == 0)
                (void)sipahi_broker_save(state);
        }
        break;

    case SIPAHI_OP_TIME_EXTEND:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "sure-uzat",
                                      "Kaptan yetkisi yok");
            reply->error = -EACCES;
        } else {
            int prc = verify_pin_and_audit(state, req->pin, req->pin_len, now_sec, &peer,
                                           &reply->retry_after_sec);
            if (prc < 0) {
                reply->error = prc;
            } else {
                reply->error = bekci_time_extend_and_thaw(&state->time_policy, state->cgroup_root,
                                                          req->extend_sec ? req->extend_sec : 900u,
                                                          now_sec, &state->audit);
                if (reply->error == 0)
                    (void)sipahi_broker_save(state);
            }
        }
        break;

    case SIPAHI_OP_LAUNCH_SET:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "oda-politika",
                                      "Kaptan yetkisi yok");
            reply->error = -EACCES;
        } else {
            state->launch_policy.allowed_rooms = req->room_mask & SIPAHI_ROOM_ALL;
            int rc = 0;
            if (req->app_name[0]) {
                if (req->flags & 1u)
                    rc = bekci_launch_deny_app(&state->launch_policy, req->app_name);
                else if (req->flags & 2u)
                    rc = bekci_launch_allow_app(&state->launch_policy, req->app_name);
            }
            if (rc == 0)
                rc = sipahi_broker_save(state);
            reply->error = rc;
        }
        break;

    case SIPAHI_OP_LAUNCH_CHECK:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability) &&
            !peer_is_bekci(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "oda-denetim",
                                      "başlatma denetimi yetkisi yok");
            reply->error = -EACCES;
        } else {
            reply->error = bekci_check_launch(&state->launch_policy, req->room_mask,
                                              req->app_name, req->target_uid ? req->target_uid : state->time_policy.child_uid,
                                              peer.pid, now_sec, &state->audit);
            (void)sipahi_broker_save(state);
        }
        break;

    case SIPAHI_OP_NET_GET:
        if (!peer_can_read(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            uint32_t take = state->net_policy.domain_count < SIPAHI_REPLY_DOMAINS_MAX
                ? state->net_policy.domain_count : SIPAHI_REPLY_DOMAINS_MAX;
            reply->domain_count = take;
            for (uint32_t i = 0; i < take; ++i)
                reply->domains[i] = state->net_policy.domains[i];
            reply->error = 0;
        }
        break;

    case SIPAHI_OP_NET_ALLOW_DOMAIN:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", req->domain,
                                      "alan adı ekleme yetkisi yok");
            reply->error = -EACCES;
        } else {
            reply->error = sipahi_net_allow_domain(&state->net_policy, req->domain, req->ttl_sec);
            if (reply->error == 0)
                (void)sipahi_broker_save(state);
        }
        break;

    case SIPAHI_OP_NET_REMOVE_DOMAIN:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            reply->error = sipahi_net_remove_domain(&state->net_policy, req->domain);
            if (reply->error == 0)
                (void)sipahi_broker_save(state);
        }
        break;

    case SIPAHI_OP_NET_RECORD_DNS:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            reply->error = sipahi_net_record_dns_answer(&state->net_policy, req->domain,
                                                        req->ip_family, req->ip_addr,
                                                        req->ttl_sec, now_sec);
        }
        break;

    case SIPAHI_OP_NET_EVAL:
        if (!peer_can_read(conn, &peer, auth, req->capability) &&
            !peer_is_bekci(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            int verdict = sipahi_net_eval_egress(&state->net_policy,
                                                 req->target_uid ? req->target_uid : state->net_policy.child_uid,
                                                 req->proto, req->ip_family, req->ip_addr,
                                                 req->dst_port, now_sec);
            reply->net_verdict = verdict;
            reply->error = (verdict == SIPAHI_NET_ALLOW) ? 0 : -EACCES;
            if (verdict < 0) {
                (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_NET_DROP, -EACCES,
                                          req->target_uid ? req->target_uid : state->net_policy.child_uid,
                                          peer.pid, "sipahi-net", "egress",
                                          verdict == SIPAHI_NET_DROP_DOT ? "DoT (853) engellendi"
                                          : verdict == SIPAHI_NET_DROP_QUIC ? "izinsiz QUIC (UDP:443) engellendi"
                                          : verdict == SIPAHI_NET_DROP_DOH ? "DoH uç noktası engellendi"
                                          : "DNS dışı doğrudan IP engellendi");
            }
        }
        break;

    case SIPAHI_OP_NET_RENDER_NFT:
        if (!peer_can_read(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            int n = sipahi_net_render_nft(&state->net_policy, now_sec,
                                          reply->nft_text, sizeof(reply->nft_text));
            if (n < 0) {
                reply->error = n;
            } else {
                reply->nft_len = (uint32_t)n;
                reply->error = 0;
            }
        }
        break;

    case SIPAHI_OP_VAULT_SET_PUBKEY:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            reply->error = sipahi_vault_writer_set_pubkey(&state->vault, req->pubkey);
            if (reply->error == 0)
                (void)sipahi_broker_save(state);
        }
        break;

    case SIPAHI_OP_VAULT_SUBMIT:
        if (!peer_is_bekci(conn, &peer, auth, req->capability) &&
            !peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_VAULT_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-vault", "kasa",
                                      "kasa yazma yetkisi yok");
            reply->error = -EACCES;
        } else {
            int rc = sipahi_vault_seal_record(&state->vault, req->target_uid, req->vault_kind,
                                              now_sec, req->payload, req->payload_len, NULL);
            if (rc == -EACCES) {
                (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_VAULT_DENY, -EACCES,
                                          req->target_uid, peer.pid, "sipahi-vault", "kasa",
                                          "ebeveyn/yetkisiz UID kasa kaydı reddedildi");
            }
            reply->error = rc;
        }
        break;

    case SIPAHI_OP_VAULT_LIST:
        if (!peer_can_read(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else if (state->dev_mode) {
            /* Geliştirici Modu aktifken üretim/ebeveyn kasasına kördür. */
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_VAULT_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-vault", "kasa",
                                      "Geliştirici Modu aktifken kasa erişimi engellendi");
            reply->error = -EACCES;
        } else {
            uint32_t take = state->vault.record_count < SIPAHI_REPLY_AUDIT_MAX
                ? state->vault.record_count : SIPAHI_REPLY_AUDIT_MAX;
            reply->vault_count = take;
            for (uint32_t i = 0; i < take; ++i) {
                uint32_t idx = (state->vault.record_head + SIPAHI_MAX_VAULT_RECORDS - take + i)
                               % SIPAHI_MAX_VAULT_RECORDS;
                const sipahi_vault_record *r = &state->vault.records[idx];
                reply->vault_items[i].seq = r->seq;
                reply->vault_items[i].timestamp = r->timestamp;
                reply->vault_items[i].kind = r->kind;
                reply->vault_items[i].child_uid = r->child_uid;
                reply->vault_items[i].payload_len = r->payload_len;
                memcpy(reply->vault_items[i].eph_pubkey, r->eph_pubkey, SIPAHI_KEY_BYTES);
            }
            reply->error = 0;
        }
        break;

    case SIPAHI_OP_AUDIT_GET:
        if (!peer_can_read(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            fill_audit_entries(&state->audit, reply);
            reply->error = 0;
        }
        break;

    case SIPAHI_OP_AUDIT_VERIFY:
        if (!peer_can_read(conn, &peer, auth, req->capability)) {
            reply->error = -EACCES;
        } else {
            sipahi_audit_entry ordered[SIPAHI_AUDIT_RING_MAX];
            for (uint32_t i = 0; i < state->audit.count; ++i) {
                uint32_t idx = (state->audit.head + SIPAHI_AUDIT_RING_MAX - state->audit.count + i)
                               % SIPAHI_AUDIT_RING_MAX;
                ordered[i] = state->audit.entries[idx];
            }
            int vrc = sipahi_audit_verify_chain(ordered, state->audit.count, NULL);
            reply->chain_valid = (vrc == 0) ? 1u : 0u;
            reply->error = vrc;
        }
        break;

    case SIPAHI_OP_PIN_SET:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "pin-ayarla",
                                      "Kaptan yetkisi yok");
            reply->error = -EACCES;
        } else {
            int prc = 0;
            if (state->pin.configured) {
                prc = verify_pin_and_audit(state, req->pin, req->pin_len, now_sec, &peer,
                                           &reply->retry_after_sec);
            }
            if (prc < 0) {
                reply->error = prc;
            } else {
                const char *target_pin = req->new_pin_len ? req->new_pin : req->pin;
                size_t target_len = req->new_pin_len ? req->new_pin_len : req->pin_len;
                reply->error = sipahi_pin_set(&state->pin, target_pin, target_len);
                if (reply->error == 0)
                    reply->error = sipahi_broker_save(state);
            }
        }
        break;

    case SIPAHI_OP_PIN_VERIFY:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "pin-dogrula",
                                      "Kaptan yetkisi yok");
            reply->error = -EACCES;
        } else {
            reply->error = verify_pin_and_audit(state, req->pin, req->pin_len, now_sec, &peer,
                                                &reply->retry_after_sec);
        }
        break;

    case SIPAHI_OP_DEVMODE_SET:
        if (!peer_is_kaptan(conn, &peer, auth, req->capability)) {
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_IPC_DENY, -EACCES,
                                      peer.uid, peer.pid, "sipahi-ipc", "gelistirici-modu",
                                      "Kaptan yetkisi yok");
            reply->error = -EACCES;
        } else if (req->dev_mode_enable) {
            int prc = verify_pin_and_audit(state, req->pin, req->pin_len, now_sec, &peer,
                                           &reply->retry_after_sec);
            if (prc < 0) {
                reply->error = prc;
            } else {
                state->dev_mode = 1u;
                (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_DEVMODE, 0,
                                          peer.uid, peer.pid, "kaptan", "gelistirici-modu",
                                          "Geliştirici Modu açıldı (üretim kasasına kör)");
                reply->error = 0;
            }
        } else {
            state->dev_mode = 0u;
            (void)sipahi_audit_append(&state->audit, now_sec, SIPAHI_AUDIT_DEVMODE, 0,
                                      peer.uid, peer.pid, "kaptan", "gelistirici-modu",
                                      "Geliştirici Modu kapatıldı");
            reply->error = 0;
        }
        break;

    default:
        reply->error = -EINVAL;
        break;
    }

    fill_common_reply(state, reply);

send_and_cleanup:
    /* PIN ve ham kasa verisini bellekten derhâl sıfırla. */
    sipahi_secure_zero(req, sizeof(*req));
    (void)send(conn, reply, sizeof(*reply), MSG_NOSIGNAL);
    free(req);
    free(reply);
    close(conn);
    return 0;
}

void sipahi_ipc_serve_loop(int listen_fd, int lifetime_fd, sipahi_broker_state *state,
                           const sipahi_ipc_auth *auth)
{
    if (listen_fd < 0 || !state || !auth)
        return;
    for (;;) {
        struct pollfd fds[2] = {
            {.fd = listen_fd, .events = POLLIN},
            {.fd = lifetime_fd, .events = POLLIN}
        };
        nfds_t nfds = lifetime_fd >= 0 ? 2u : 1u;
        int rc = poll(fds, nfds, -1);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0 || (nfds == 2u && fds[1].revents))
            break;
        if (fds[0].revents & POLLIN) {
            int hr = sipahi_ipc_handle_one(listen_fd, state, auth);
            if (hr < 0 && hr != -EINTR && hr != -EAGAIN)
                break;
        }
    }
}

int sipahi_ipc_call_at(const char *socket_path, uid_t expected_server_uid,
                       const sipahi_ipc_request *req, sipahi_ipc_reply *reply)
{
    if (!socket_path || !*socket_path || !req || !reply)
        return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (strlen(socket_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    int rc = -EIO;
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        rc = -errno;
    } else {
        struct ucred server;
        socklen_t sz = sizeof(server);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &server, &sz) < 0 ||
            sz != sizeof(server) || server.uid != expected_server_uid) {
            rc = -EACCES;
        } else {
            sipahi_ipc_request wire = *req;
            wire.version = SIPAHI_IPC_VERSION;
            ssize_t sent = send(fd, &wire, sizeof(wire), MSG_NOSIGNAL);
            sipahi_secure_zero(&wire, sizeof(wire));
            if (sent != (ssize_t)sizeof(wire)) {
                rc = sent < 0 ? -errno : -EIO;
            } else if (!wait_readable(fd, 5000)) {
                rc = -ETIMEDOUT;
            } else {
                ssize_t got = recv(fd, reply, sizeof(*reply), MSG_TRUNC);
                if (got != (ssize_t)sizeof(*reply) || reply->version != SIPAHI_IPC_VERSION)
                    rc = -EPROTO;
                else
                    rc = reply->error;
            }
        }
    }
    close(fd);
    return rc;
}

int sipahi_ipc_call(const sipahi_ipc_request *req, sipahi_ipc_reply *reply)
{
    return sipahi_ipc_call_at(SIPAHI_IPC_SOCKET, 0, req, reply);
}
