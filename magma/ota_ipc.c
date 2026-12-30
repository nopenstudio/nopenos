#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/ota_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

static int wait_readable(int fd, int timeout_ms)
{
    struct pollfd wait = {.fd = fd, .events = POLLIN};
    int rc;
    do {
        rc = poll(&wait, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc > 0 && (wait.revents & POLLIN);
}

static void sanitize_snapshot(magma_ota_snapshot *snap)
{
    snap->current_version[sizeof(snap->current_version) - 1] = 0;
    snap->passive_version[sizeof(snap->passive_version) - 1] = 0;
    snap->kernel_release[sizeof(snap->kernel_release) - 1] = 0;
    snap->candidate_version[sizeof(snap->candidate_version) - 1] = 0;
    snap->candidate_published[sizeof(snap->candidate_published) - 1] = 0;
    snap->candidate_notes[sizeof(snap->candidate_notes) - 1] = 0;
    snap->error_message[sizeof(snap->error_message) - 1] = 0;
    if (snap->log_count > MAGMA_OTA_LOG_MAX)
        snap->log_count = MAGMA_OTA_LOG_MAX;
    for (uint32_t i = 0; i < MAGMA_OTA_LOG_MAX; ++i)
        snap->logs[i][MAGMA_OTA_LOG_LINE - 1] = 0;
    if (snap->progress_percent > 100u)
        snap->progress_percent = 100u;
}

bool magma_ota_peer_authorized(int connection, const magma_ota_auth *auth,
                               uid_t *peer_uid, pid_t *peer_pid)
{
    if (connection < 0 || !auth)
        return false;
    struct ucred peer;
    socklen_t size = sizeof(peer);
    if (getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &peer, &size) < 0 ||
        size != sizeof(peer) || peer.pid <= 0)
        return false;
    if (peer_uid)
        *peer_uid = peer.uid;
    if (peer_pid)
        *peer_pid = peer.pid;
    if (auth->allow_root && peer.uid == 0)
        return true;
    if (!auth->grant_os_guncelleme)
        return false;
    if (peer.uid != auth->allowed_uid || peer.pid != auth->allowed_pid)
        return false;
    int peerfd = -1;
    socklen_t fd_size = sizeof(peerfd);
    if (getsockopt(connection, SOL_SOCKET, SO_PEERPIDFD, &peerfd, &fd_size) < 0 ||
        peerfd < 0 || fd_size != sizeof(peerfd)) {
        if (peerfd >= 0)
            close(peerfd);
        return false;
    }
    bool live = false;
    if (auth->lifetime_pidfd >= 0) {
        struct pollfd tasks[2] = {
            {.fd = auth->lifetime_pidfd, .events = POLLIN},
            {.fd = peerfd, .events = POLLIN}
        };
        live = poll(tasks, 2, 0) == 0;
    } else {
        struct pollfd task = {.fd = peerfd, .events = POLLIN};
        live = poll(&task, 1, 0) == 0;
    }
    close(peerfd);
    return live;
}

bool magma_ota_request_authorized(const magma_ota_request *req, const magma_ota_auth *auth,
                                  uid_t peer_uid)
{
    if (!req || !auth || req->version != MAGMA_OTA_IPC_VERSION)
        return false;
    if (req->capability != MAGMA_OTA_CAP_UPDATE)
        return false;
    if (auth->allow_root && peer_uid == 0)
        return true;
    return auth->grant_os_guncelleme;
}

static int connect_endpoint(const char *socket_path, uid_t expected_server_uid)
{
    const char *path = socket_path && *socket_path ? socket_path : MAGMA_OTA_SOCKET;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(addr.sun_path))
        return -EINVAL;
    memcpy(addr.sun_path, path, len + 1);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    struct ucred server;
    socklen_t size = sizeof(server);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &server, &size) < 0 ||
        size != sizeof(server) || server.uid != expected_server_uid) {
        close(fd);
        return -EACCES;
    }
    return fd;
}

int magma_ota_call_at(const char *socket_path, uid_t expected_server_uid,
                      magma_ota_request request, magma_ota_snapshot *reply)
{
    if (!reply)
        return -EINVAL;
    int fd = connect_endpoint(socket_path, expected_server_uid);
    if (fd < 0)
        return fd;
    if (!request.version)
        request.version = MAGMA_OTA_IPC_VERSION;
    int result = -EIO;
    ssize_t sent = send(fd, &request, sizeof(request), MSG_NOSIGNAL);
    if (sent == (ssize_t)sizeof(request) && wait_readable(fd, 1500)) {
        struct iovec iov = {reply, sizeof(*reply)};
        struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
        ssize_t got = recvmsg(fd, &msg, 0);
        if (got == (ssize_t)sizeof(*reply) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
            reply->version == MAGMA_OTA_IPC_VERSION) {
            sanitize_snapshot(reply);
            result = reply->error;
        } else {
            result = -EPROTO;
        }
    }
    close(fd);
    return result;
}

int magma_ota_call(magma_ota_request request, magma_ota_snapshot *reply)
{
    return magma_ota_call_at(MAGMA_OTA_SOCKET, 0, request, reply);
}

int magma_ota_watch_open_at(const char *socket_path, uid_t expected_server_uid,
                            magma_ota_snapshot *initial)
{
    int fd = connect_endpoint(socket_path, expected_server_uid);
    if (fd < 0)
        return fd;
    magma_ota_request request = magma_ota_make_request(MAGMA_OTA_OP_WATCH);
    magma_ota_snapshot snap = {0};
    ssize_t sent = send(fd, &request, sizeof(request), MSG_NOSIGNAL);
    if (sent != (ssize_t)sizeof(request) || !wait_readable(fd, 1500)) {
        close(fd);
        return -EIO;
    }
    struct iovec iov = {&snap, sizeof(snap)};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t got = recvmsg(fd, &msg, 0);
    if (got != (ssize_t)sizeof(snap) || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        snap.version != MAGMA_OTA_IPC_VERSION) {
        close(fd);
        return -EPROTO;
    }
    sanitize_snapshot(&snap);
    if (snap.error < 0) {
        close(fd);
        return snap.error;
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (initial)
        *initial = snap;
    return fd;
}

int magma_ota_watch_open(magma_ota_snapshot *initial)
{
    return magma_ota_watch_open_at(MAGMA_OTA_SOCKET, 0, initial);
}

int magma_ota_watch_read(int fd, magma_ota_snapshot *snapshot)
{
    if (fd < 0 || !snapshot)
        return -EINVAL;
    struct iovec iov = {snapshot, sizeof(*snapshot)};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t got = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (got < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;
        return -errno;
    }
    if (got == 0)
        return -ECONNRESET;
    if (got != (ssize_t)sizeof(*snapshot) || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        snapshot->version != MAGMA_OTA_IPC_VERSION)
        return -EPROTO;
    sanitize_snapshot(snapshot);
    return 1;
}
