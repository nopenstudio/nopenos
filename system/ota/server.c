#define _GNU_SOURCE
#include "server.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/pem.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define OTA_MAX_WATCHERS 4u

typedef struct {
    ota_server_config cfg;
    pthread_mutex_t lock;
    magma_ota_snapshot snap;
    ota_manifest cached_manifest;
    int cached_fd;
    int watchers[OTA_MAX_WATCHERS];
    bool busy;
    bool worker_running;
    bool stopping;
    bool reboot_requested;
    pthread_t worker;
    nopen_api_ctx_t *active_ctx;
    uint32_t pending_flags;
    uint32_t last_broadcast_percent;
} ota_server;

static npa_status authorize_network(void *user, npa_service kind)
{
    (void)user;
    return kind == NPA_NETWORK ? NPA_OK : NPA_DENIED;
}

static void log_line_locked(ota_server *s, const char *line)
{
    if (!line || !*line)
        return;
    if (s->snap.log_count == MAGMA_OTA_LOG_MAX) {
        memmove(s->snap.logs, s->snap.logs + 1,
                (MAGMA_OTA_LOG_MAX - 1) * sizeof(s->snap.logs[0]));
        --s->snap.log_count;
    }
    snprintf(s->snap.logs[s->snap.log_count], MAGMA_OTA_LOG_LINE, "%s", line);
    ++s->snap.log_count;
}

static void broadcast_locked(ota_server *s)
{
    magma_ota_snapshot copy = s->snap;
    copy.version = MAGMA_OTA_IPC_VERSION;
    copy.error = 0;
    for (unsigned i = 0; i < OTA_MAX_WATCHERS; ++i) {
        int fd = s->watchers[i];
        if (fd < 0)
            continue;
        ssize_t sent = send(fd, &copy, sizeof(copy), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent != (ssize_t)sizeof(copy) && errno != EAGAIN && errno != EWOULDBLOCK) {
            close(fd);
            s->watchers[i] = -1;
        }
    }
}

static void clear_cached_locked(ota_server *s)
{
    if (s->cached_fd >= 0) {
        close(s->cached_fd);
        s->cached_fd = -1;
    }
    memset(&s->cached_manifest, 0, sizeof(s->cached_manifest));
    s->snap.candidate_ready = 0;
    s->snap.sha256_verified = 0;
    s->snap.ed25519_verified = 0;
    s->snap.candidate_size = 0;
    s->snap.candidate_version[0] = 0;
    s->snap.candidate_published[0] = 0;
    s->snap.candidate_notes[0] = 0;
    s->snap.progress_done = 0;
    s->snap.progress_total = 0;
    s->snap.progress_percent = 0;
}

static void refresh_slots_locked(ota_server *s)
{
    char active = (s->cfg.active_slot == 'B') ? 'B' : 'A';
    s->snap.active_slot = (uint32_t)active;
    s->snap.passive_slot = (uint32_t)(active == 'A' ? 'B' : 'A');
    snprintf(s->snap.current_version, sizeof(s->snap.current_version), "%s",
             s->cfg.current_version[0] ? s->cfg.current_version : "1.0.0");
    struct utsname info;
    if (uname(&info) == 0)
        snprintf(s->snap.kernel_release, sizeof(s->snap.kernel_release), "%.63s", info.release);
    if (!s->cfg.ota_mounted || !s->cfg.esp_path) {
        s->snap.active_healthy = 1;
        s->snap.passive_status = MAGMA_OTA_PASSIVE_READY;
        s->snap.can_rollback = 0;
        s->snap.passive_version[0] = 0;
        return;
    }
    int esp = open(s->cfg.esp_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (esp < 0) {
        s->snap.active_healthy = 1;
        s->snap.passive_status = MAGMA_OTA_PASSIVE_READY;
        s->snap.can_rollback = 0;
        return;
    }
    ota_slot_state slots;
    if (ota_inspect_slots(esp, active, s->snap.current_version, &slots) == NPA_OK) {
        s->snap.active_healthy = slots.active_healthy ? 1u : 0u;
        s->snap.can_rollback = slots.passive_has_rollback ? 1u : 0u;
        if (slots.passive_has_trial)
            s->snap.passive_status = MAGMA_OTA_PASSIVE_STAGED;
        else if (slots.passive_has_rollback)
            s->snap.passive_status = MAGMA_OTA_PASSIVE_PROTECTED;
        else
            s->snap.passive_status = MAGMA_OTA_PASSIVE_READY;
        snprintf(s->snap.passive_version, sizeof(s->snap.passive_version), "%s",
                 slots.passive_version);
    }
    close(esp);
}

static EVP_PKEY *load_trusted_key(const ota_server_config *cfg)
{
    if (!cfg->key_path || !*cfg->key_path)
        return NULL;
    int fd = open(cfg->key_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode)) {
        close(fd);
        return NULL;
    }
#ifdef NOPEN_OTA_TEST
    if (!cfg->allow_unprivileged_key && (info.st_uid != 0 || (info.st_mode & 0022))) {
        close(fd);
        return NULL;
    }
#else
    if (info.st_uid != 0 || (info.st_mode & 0022)) {
        close(fd);
        return NULL;
    }
#endif
    FILE *file = fdopen(fd, "r");
    if (!file) {
        close(fd);
        return NULL;
    }
    EVP_PKEY *key = PEM_read_PUBKEY(file, NULL, NULL, NULL);
    fclose(file);
    return key;
}

static ota_feed make_feed(const ota_server_config *cfg, uint32_t channel)
{
    ota_feed feed = {
        .channel = channel == MAGMA_OTA_CHANNEL_DEV ? OTA_DEVELOPMENT : OTA_STABLE
    };
#ifdef NOPEN_OTA_TEST
    feed.test_port = cfg->test_port;
    feed.test_ca = cfg->test_ca;
#else
    (void)cfg;
#endif
    return feed;
}

static void on_progress(void *user, uint64_t done, uint64_t total)
{
    ota_server *s = user;
    uint32_t pct = total ? (uint32_t)((done * 100u) / total) : 0u;
    if (pct > 100u)
        pct = 100u;
    pthread_mutex_lock(&s->lock);
    s->snap.progress_done = done;
    s->snap.progress_total = total;
    s->snap.progress_percent = pct;
    if (pct != s->last_broadcast_percent || done == total) {
        s->last_broadcast_percent = pct;
        broadcast_locked(s);
    }
    pthread_mutex_unlock(&s->lock);
#ifdef NOPEN_OTA_TEST
    if (s->cfg.test_step_delay_ms)
        usleep(s->cfg.test_step_delay_ms * 1000u);
#endif
}

static int acquire_ota_lock(const ota_server_config *cfg)
{
    if (!cfg->lock_path || !*cfg->lock_path)
        return -1;
    int fd = open(cfg->lock_path, O_RDONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *check_worker(void *arg)
{
    ota_server *s = arg;
    pthread_mutex_lock(&s->lock);
    uint32_t channel = s->snap.channel;
    char current_version[32];
    snprintf(current_version, sizeof(current_version), "%s", s->snap.current_version);
    pthread_mutex_unlock(&s->lock);

    EVP_PKEY *key = load_trusted_key(&s->cfg);
    const npa_host host = {.platform = "NopenOS", .authorize = authorize_network};
    nopen_api_ctx_t *ctx = key ? npa_create(&host, 0, NULL, 0) : NULL;

    pthread_mutex_lock(&s->lock);
    s->active_ctx = ctx;
    bool stopping = s->stopping;
    pthread_mutex_unlock(&s->lock);

    ota_feed feed = make_feed(&s->cfg, channel);
    ota_manifest manifest;
    memset(&manifest, 0, sizeof(manifest));
    npa_status status = stopping ? NPA_CANCELLED : !key ? NPA_DENIED : !ctx ? NPA_NOMEM : NPA_OK;

    if (status == NPA_OK)
        status = ota_check(ctx, feed, key, &manifest);

    if (status != NPA_OK) {
        pthread_mutex_lock(&s->lock);
        clear_cached_locked(s);
        s->snap.state = MAGMA_OTA_STATE_ERROR;
        if (status == NPA_DENIED) {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Ed25519 imza doğrulaması başarısız · Pasif yuva korunuyor");
            log_line_locked(s, "Hata: Ed25519 imza doğrulaması reddedildi");
        } else if (status == NPA_INVALID) {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Güncelleme bildirimi geçersiz · İşlem durduruldu");
            log_line_locked(s, "Hata: Güncelleme bildirimi doğrulanamadı");
        } else if (status == NPA_CANCELLED) {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Güncelleme denetimi iptal edildi");
            log_line_locked(s, "Denetim iptal edildi");
        } else {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Güncelleme sunucusuna ulaşılamadı");
            log_line_locked(s, "Hata: Güncelleme sunucusuna bağlanılamadı");
        }
        s->active_ctx = NULL;
        s->busy = false;
        broadcast_locked(s);
        pthread_mutex_unlock(&s->lock);
        if (ctx)
            npa_destroy(ctx);
        EVP_PKEY_free(key);
        return NULL;
    }

    pthread_mutex_lock(&s->lock);
    s->snap.ed25519_verified = 1;
    snprintf(s->snap.candidate_version, sizeof(s->snap.candidate_version), "%s", manifest.version);
    snprintf(s->snap.candidate_published, sizeof(s->snap.candidate_published), "%s", manifest.published);
    {
        size_t nlen = strlen(manifest.notes);
        if (nlen >= sizeof(s->snap.candidate_notes)) {
            nlen = sizeof(s->snap.candidate_notes) - 1;
            while (nlen > 0 && ((unsigned char)manifest.notes[nlen] & 0xc0u) == 0x80u)
                --nlen;
        }
        memcpy(s->snap.candidate_notes, manifest.notes, nlen);
        s->snap.candidate_notes[nlen] = 0;
    }
    s->snap.candidate_size = manifest.size;
    log_line_locked(s, "Ed25519 imza doğrulandı");
    int cmp = ota_version_compare(current_version, manifest.version);
    if (cmp != 1) {
        s->snap.state = MAGMA_OTA_STATE_UP_TO_DATE;
        s->snap.candidate_ready = 0;
        s->snap.sha256_verified = 0;
        s->snap.error_message[0] = 0;
        log_line_locked(s, "Sistem güncel · Yeni sürüm bulunamadı");
        s->active_ctx = NULL;
        s->busy = false;
        broadcast_locked(s);
        pthread_mutex_unlock(&s->lock);
        npa_destroy(ctx);
        EVP_PKEY_free(key);
        return NULL;
    }
    s->snap.state = MAGMA_OTA_STATE_DOWNLOADING;
    s->snap.progress_done = 0;
    s->snap.progress_total = manifest.size;
    s->snap.progress_percent = 0;
    s->last_broadcast_percent = UINT32_MAX;
    log_line_locked(s, "Aday paket indiriliyor ve SHA-256 denetleniyor");
    broadcast_locked(s);
    pthread_mutex_unlock(&s->lock);

    int cache_fd = s->cfg.cache_path
        ? open(s->cfg.cache_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    int verified_fd = -1;
    if (cache_fd < 0) {
        status = NPA_IO;
    } else {
        status = ota_download(ctx, feed, key, &manifest, cache_fd, on_progress, s, &verified_fd);
        close(cache_fd);
    }

    pthread_mutex_lock(&s->lock);
    s->active_ctx = NULL;
    if (status == NPA_OK && verified_fd >= 0) {
        if (s->cached_fd >= 0)
            close(s->cached_fd);
        s->cached_fd = verified_fd;
        s->cached_manifest = manifest;
        s->snap.sha256_verified = 1;
        s->snap.ed25519_verified = 1;
        s->snap.candidate_ready = 1;
        s->snap.state = MAGMA_OTA_STATE_READY;
        s->snap.progress_done = manifest.size;
        s->snap.progress_total = manifest.size;
        s->snap.progress_percent = 100;
        s->snap.error_message[0] = 0;
        log_line_locked(s, "Paket SHA-256 özeti doğrulandı");
        log_line_locked(s, "Aday sürüm pasif yuvaya kuruluma hazır");
    } else {
        if (verified_fd >= 0)
            close(verified_fd);
        s->snap.sha256_verified = 0;
        s->snap.candidate_ready = 0;
        s->snap.progress_done = 0;
        s->snap.progress_total = 0;
        s->snap.progress_percent = 0;
        s->snap.state = MAGMA_OTA_STATE_ERROR;
        if (status == NPA_DENIED) {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Paket SHA-256 doğrulaması başarısız · Pasif yuva korunuyor");
            log_line_locked(s, "Hata: Paket SHA-256 doğrulaması başarısız");
        } else if (status == NPA_CANCELLED) {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "İndirme iptal edildi");
            log_line_locked(s, "İndirme iptal edildi");
        } else {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Aday paket indirilemedi · Pasif yuva korunuyor");
            log_line_locked(s, "Hata: Paket indirme tamamlanamadı");
        }
    }
    s->busy = false;
    broadcast_locked(s);
    pthread_mutex_unlock(&s->lock);

    npa_destroy(ctx);
    EVP_PKEY_free(key);
    return NULL;
}

static int open_passive_target(const char *path)
{
    struct stat info;
    if (stat(path, &info) < 0)
        return -1;
    int flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC;
    if (S_ISBLK(info.st_mode))
        flags |= O_EXCL;
    return open(path, flags);
}

static void *install_worker(void *arg)
{
    ota_server *s = arg;
    pthread_mutex_lock(&s->lock);
    ota_manifest manifest = s->cached_manifest;
    int verified_fd = s->cached_fd >= 0 ? fcntl(s->cached_fd, F_DUPFD_CLOEXEC, 3) : -1;
    uint32_t flags = s->pending_flags;
    char active_slot = (char)s->snap.active_slot;
    char current_version[32];
    snprintf(current_version, sizeof(current_version), "%s", s->snap.current_version);
    s->snap.state = MAGMA_OTA_STATE_WRITING;
    s->snap.progress_done = 0;
    s->snap.progress_total = manifest.size;
    s->snap.progress_percent = 0;
    s->last_broadcast_percent = UINT32_MAX;
    s->snap.error_message[0] = 0;
    log_line_locked(s, "Pasif yuvaya doğrulamalı yazım başlatıldı");
    broadcast_locked(s);
    pthread_mutex_unlock(&s->lock);

    EVP_PKEY *key = load_trusted_key(&s->cfg);
    const npa_host host = {.platform = "NopenOS", .authorize = authorize_network};
    nopen_api_ctx_t *ctx = key ? npa_create(&host, 0, NULL, 0) : NULL;

    pthread_mutex_lock(&s->lock);
    s->active_ctx = ctx;
    pthread_mutex_unlock(&s->lock);

    int lock_fd = acquire_ota_lock(&s->cfg);
    int esp = s->cfg.esp_path ? open(s->cfg.esp_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    int active = s->cfg.active_dev ? open(s->cfg.active_dev, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
    int passive = s->cfg.passive_dev ? open_passive_target(s->cfg.passive_dev) : -1;

    npa_status status = NPA_OK;
    if (!key || !ctx)
        status = NPA_DENIED;
    else if (lock_fd < 0)
        status = NPA_DENIED;
    else if (verified_fd < 0 || esp < 0 || active < 0 || passive < 0)
        status = NPA_IO;
    else
        status = ota_publish_trial_progress(ctx, key, &manifest, verified_fd, active, passive,
                                            esp, active_slot, current_version, on_progress, s);

    int descriptors[] = {passive, active, esp, lock_fd, verified_fd};
    for (size_t i = 0; i < sizeof(descriptors) / sizeof(*descriptors); ++i)
        if (descriptors[i] >= 0)
            close(descriptors[i]);

    bool should_reboot = false;
    pthread_mutex_lock(&s->lock);
    s->active_ctx = NULL;
    if (status == NPA_OK) {
        refresh_slots_locked(s);
        s->snap.state = MAGMA_OTA_STATE_STAGED;
        s->snap.passive_status = MAGMA_OTA_PASSIVE_STAGED;
        s->snap.progress_done = manifest.size;
        s->snap.progress_total = manifest.size;
        s->snap.progress_percent = 100;
        s->snap.error_message[0] = 0;
        char note[MAGMA_OTA_LOG_LINE];
        snprintf(note, sizeof(note), "Yuva %c yazıldı ve SHA-256 geri okuma doğrulandı",
                 (char)s->snap.passive_slot);
        log_line_locked(s, note);
        log_line_locked(s, "Deneme açılışı bayrağı (+2) ayarlandı");
        should_reboot = (flags & MAGMA_OTA_FLAG_REBOOT) != 0;
        s->reboot_requested = should_reboot;
    } else {
        s->snap.state = MAGMA_OTA_STATE_ERROR;
        if (status == NPA_DENIED) {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "İmza veya bütünlük doğrulaması reddedildi · Pasif yuva korunuyor");
            log_line_locked(s, "Hata: Yazım öncesi güvenlik kapısı reddetti");
        } else {
            snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                     "Pasif yuvaya kurulum tamamlanamadı · Mevcut yuva korunuyor");
            log_line_locked(s, "Hata: Pasif yuvaya yazım başarısız");
        }
    }
    s->busy = false;
    broadcast_locked(s);
    pthread_mutex_unlock(&s->lock);

    if (ctx)
        npa_destroy(ctx);
    EVP_PKEY_free(key);

    if (should_reboot && s->cfg.on_reboot)
        s->cfg.on_reboot(s->cfg.reboot_user);
    return NULL;
}

static void join_finished_worker(ota_server *s)
{
    bool need_join = false;
    pthread_t handle;
    pthread_mutex_lock(&s->lock);
    if (s->worker_running && !s->busy) {
        need_join = true;
        handle = s->worker;
        s->worker_running = false;
    }
    pthread_mutex_unlock(&s->lock);
    if (need_join)
        pthread_join(handle, NULL);
}

static void handle_connection(ota_server *s, int conn)
{
    join_finished_worker(s);

    uid_t peer_uid = (uid_t)-1;
    pid_t peer_pid = -1;
    magma_ota_request req = {0};
    magma_ota_snapshot reply = {.version = MAGMA_OTA_IPC_VERSION, .error = -EACCES};

    bool peer_ok = magma_ota_peer_authorized(conn, &s->cfg.auth, &peer_uid, &peer_pid);
    struct pollfd wait = {.fd = conn, .events = POLLIN};
    bool got_req = false;
    if (poll(&wait, 1, 250) > 0 && (wait.revents & POLLIN)) {
        ssize_t bytes = recv(conn, &req, sizeof(req), MSG_TRUNC);
        got_req = bytes == (ssize_t)sizeof(req);
    }
    if (!peer_ok || !got_req || !magma_ota_request_authorized(&req, &s->cfg.auth, peer_uid)) {
        reply.error = -EACCES;
        snprintf(reply.error_message, sizeof(reply.error_message),
                 "Yetkisiz erişim · os:guncelleme izni gerekli");
        (void)send(conn, &reply, sizeof(reply), MSG_NOSIGNAL);
        close(conn);
        return;
    }

    if (req.op == MAGMA_OTA_OP_WATCH) {
        pthread_mutex_lock(&s->lock);
        int slot = -1;
        for (unsigned i = 0; i < OTA_MAX_WATCHERS; ++i)
            if (s->watchers[i] < 0) {
                slot = (int)i;
                break;
            }
        reply = s->snap;
        reply.version = MAGMA_OTA_IPC_VERSION;
        if (slot < 0) {
            reply.error = -ENOSPC;
            pthread_mutex_unlock(&s->lock);
            (void)send(conn, &reply, sizeof(reply), MSG_NOSIGNAL);
            close(conn);
            return;
        }
        reply.error = 0;
        if (send(conn, &reply, sizeof(reply), MSG_NOSIGNAL) == (ssize_t)sizeof(reply)) {
            int fl = fcntl(conn, F_GETFL);
            if (fl >= 0)
                (void)fcntl(conn, F_SETFL, fl | O_NONBLOCK);
            s->watchers[slot] = conn;
        } else {
            close(conn);
        }
        pthread_mutex_unlock(&s->lock);
        return;
    }

    bool do_reboot = false;
    pthread_mutex_lock(&s->lock);
    switch (req.op) {
    case MAGMA_OTA_OP_STATUS:
        if (!s->busy)
            refresh_slots_locked(s);
        reply = s->snap;
        reply.error = 0;
        break;
    case MAGMA_OTA_OP_SET_CHANNEL:
        if (s->busy) {
            reply = s->snap;
            reply.error = -EBUSY;
        } else if (req.channel != MAGMA_OTA_CHANNEL_STABLE &&
                   req.channel != MAGMA_OTA_CHANNEL_DEV) {
            reply = s->snap;
            reply.error = -EINVAL;
        } else {
            if (s->snap.channel != req.channel) {
                s->snap.channel = req.channel;
                clear_cached_locked(s);
                s->snap.state = MAGMA_OTA_STATE_IDLE;
                s->snap.error_message[0] = 0;
                log_line_locked(s, req.channel == MAGMA_OTA_CHANNEL_STABLE
                                ? "Güncelleme kanalı: Kararlı"
                                : "Güncelleme kanalı: Geliştirme");
                broadcast_locked(s);
            }
            reply = s->snap;
            reply.error = 0;
        }
        break;
    case MAGMA_OTA_OP_CHECK:
        if (s->busy || s->worker_running) {
            reply = s->snap;
            reply.error = -EBUSY;
        } else {
            clear_cached_locked(s);
            s->snap.state = MAGMA_OTA_STATE_CHECKING;
            s->snap.error_message[0] = 0;
            log_line_locked(s, "Güncelleme bildirimi denetleniyor");
            s->busy = true;
            if (pthread_create(&s->worker, NULL, check_worker, s) == 0) {
                s->worker_running = true;
                broadcast_locked(s);
                reply = s->snap;
                reply.error = 0;
            } else {
                s->busy = false;
                s->snap.state = MAGMA_OTA_STATE_ERROR;
                snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                         "Güncelleme iş parçacığı başlatılamadı");
                reply = s->snap;
                reply.error = -EAGAIN;
            }
        }
        break;
    case MAGMA_OTA_OP_INSTALL:
        if (s->busy || s->worker_running) {
            reply = s->snap;
            reply.error = -EBUSY;
        } else if (!s->snap.candidate_ready || !s->snap.sha256_verified ||
                   !s->snap.ed25519_verified || s->cached_fd < 0) {
            reply = s->snap;
            reply.error = -EINVAL;
            snprintf(reply.error_message, sizeof(reply.error_message),
                     "Kurulum için doğrulanmış aday sürüm gerekli");
        } else if (!s->cfg.ota_mounted) {
            reply = s->snap;
            reply.error = -ENODEV;
            snprintf(reply.error_message, sizeof(reply.error_message),
                     "A/B sistem disk bölümleri bağlı değil");
        } else {
            s->pending_flags = req.flags;
            s->busy = true;
            if (pthread_create(&s->worker, NULL, install_worker, s) == 0) {
                s->worker_running = true;
                reply = s->snap;
                reply.error = 0;
            } else {
                s->busy = false;
                reply = s->snap;
                reply.error = -EAGAIN;
            }
        }
        break;
    case MAGMA_OTA_OP_ROLLBACK:
        if (s->busy || s->worker_running) {
            reply = s->snap;
            reply.error = -EBUSY;
        } else if (!s->cfg.ota_mounted || !s->cfg.esp_path) {
            reply = s->snap;
            reply.error = -ENODEV;
            snprintf(reply.error_message, sizeof(reply.error_message),
                     "A/B sistem disk bölümleri bağlı değil");
        } else {
            int lock_fd = acquire_ota_lock(&s->cfg);
            int esp = lock_fd >= 0
                ? open(s->cfg.esp_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
            npa_status rc = (lock_fd < 0) ? NPA_DENIED : (esp < 0) ? NPA_IO :
                ota_rollback_slot(esp, (char)s->snap.active_slot, s->snap.current_version);
            if (esp >= 0)
                close(esp);
            if (lock_fd >= 0)
                close(lock_fd);
            if (rc == NPA_OK) {
                refresh_slots_locked(s);
                s->snap.state = MAGMA_OTA_STATE_ROLLED_BACK;
                s->snap.error_message[0] = 0;
                log_line_locked(s, "Önceki sağlıklı yuva bir sonraki açılış için seçildi");
                broadcast_locked(s);
                reply = s->snap;
                reply.error = 0;
                do_reboot = (req.flags & MAGMA_OTA_FLAG_REBOOT) != 0;
            } else {
                s->snap.state = MAGMA_OTA_STATE_ERROR;
                snprintf(s->snap.error_message, sizeof(s->snap.error_message),
                         rc == NPA_NOT_FOUND
                         ? "Dönülebilecek önceki sağlıklı yuva bulunamadı"
                         : "Önceki sürüme dönüş hazırlanamadı");
                log_line_locked(s, "Hata: Önceki sürüme dönüş başarısız");
                broadcast_locked(s);
                reply = s->snap;
                reply.error = rc == NPA_NOT_FOUND ? -ENOENT : -EIO;
            }
        }
        break;
    default:
        reply = s->snap;
        reply.error = -EINVAL;
        break;
    }
    reply.version = MAGMA_OTA_IPC_VERSION;
    pthread_mutex_unlock(&s->lock);

    (void)send(conn, &reply, sizeof(reply), MSG_NOSIGNAL);
    close(conn);

    if (do_reboot && s->cfg.on_reboot)
        s->cfg.on_reboot(s->cfg.reboot_user);
}

static void prune_watchers(ota_server *s)
{
    pthread_mutex_lock(&s->lock);
    for (unsigned i = 0; i < OTA_MAX_WATCHERS; ++i) {
        int fd = s->watchers[i];
        if (fd < 0)
            continue;
        struct pollfd check = {.fd = fd, .events = POLLIN};
        if (poll(&check, 1, 0) > 0 && (check.revents & (POLLHUP | POLLERR | POLLNVAL))) {
            close(fd);
            s->watchers[i] = -1;
        }
    }
    pthread_mutex_unlock(&s->lock);
}

int ota_server_run(const ota_server_config *config)
{
    if (!config || config->listen_fd < 0)
        return -EINVAL;
    ota_server s;
    memset(&s, 0, sizeof(s));
    s.cfg = *config;
    s.cached_fd = -1;
    s.last_broadcast_percent = UINT32_MAX;
    for (unsigned i = 0; i < OTA_MAX_WATCHERS; ++i)
        s.watchers[i] = -1;
    if (pthread_mutex_init(&s.lock, NULL) != 0)
        return -ENOMEM;

    s.snap.version = MAGMA_OTA_IPC_VERSION;
    s.snap.channel = MAGMA_OTA_CHANNEL_STABLE;
    s.snap.state = MAGMA_OTA_STATE_IDLE;
    refresh_slots_locked(&s);
    char initial_log[MAGMA_OTA_LOG_LINE];
    snprintf(initial_log, sizeof(initial_log), "Yuva %c (%s) aktif ve sağlıklı",
             (char)s.snap.active_slot, s.snap.current_version);
    log_line_locked(&s, initial_log);

    for (;;) {
        join_finished_worker(&s);
        prune_watchers(&s);
        struct pollfd fds[3] = {
            {.fd = config->listen_fd, .events = POLLIN},
            {.fd = config->auth.lifetime_pidfd, .events = POLLIN},
            {.fd = config->stop_fd, .events = POLLIN}
        };
        int ready = poll(fds, 3, -1);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if ((fds[1].fd >= 0 && fds[1].revents) || (fds[2].fd >= 0 && fds[2].revents))
            break;
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))
            break;
        if (!(fds[0].revents & POLLIN))
            continue;
        int conn = accept4(config->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (conn < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            break;
        }
        handle_connection(&s, conn);
    }

    pthread_mutex_lock(&s.lock);
    s.stopping = true;
    if (s.active_ctx)
        npa_cancel(s.active_ctx);
    bool running = s.worker_running;
    pthread_t handle = s.worker;
    s.worker_running = false;
    pthread_mutex_unlock(&s.lock);
    if (running)
        pthread_join(handle, NULL);

    pthread_mutex_lock(&s.lock);
    clear_cached_locked(&s);
    for (unsigned i = 0; i < OTA_MAX_WATCHERS; ++i)
        if (s.watchers[i] >= 0) {
            close(s.watchers[i]);
            s.watchers[i] = -1;
        }
    pthread_mutex_unlock(&s.lock);
    pthread_mutex_destroy(&s.lock);
    return 0;
}
