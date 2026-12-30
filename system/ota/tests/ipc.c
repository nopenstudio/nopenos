#define _GNU_SOURCE
#include "server.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static size_t open_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    assert(dir);
    size_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)))
        count += entry->d_name[0] != '.';
    closedir(dir);
    return count;
}

static void file_sha256(const char *path, uint8_t digest[32])
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    assert(ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1);
    uint8_t buf[16384];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0)
        assert(EVP_DigestUpdate(ctx, buf, (size_t)n) == 1);
    assert(n == 0);
    unsigned len = 0;
    assert(EVP_DigestFinal_ex(ctx, digest, &len) == 1 && len == 32);
    EVP_MD_CTX_free(ctx);
    close(fd);
}

static void write_file(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(fd >= 0);
    assert(write(fd, data, len) == (ssize_t)len);
    assert(close(fd) == 0);
}

static int bind_unix(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    assert(strlen(path) < sizeof(addr.sun_path));
    strcpy(addr.sun_path, path);
    unlink(path);
    assert(bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(fd, 8) == 0);
    return fd;
}

typedef struct {
    ota_server_config cfg;
    int result;
} server_thread;

static void *run_server(void *arg)
{
    server_thread *t = arg;
    t->result = ota_server_run(&t->cfg);
    return NULL;
}

static void record_reboot(void *user)
{
    int *flag = user;
    *flag = 1;
}

static void wait_terminal(int watch_fd, magma_ota_snapshot *out, bool *saw_progress)
{
    uint64_t deadline_loops = 0;
    while (deadline_loops < 200) {
        struct pollfd p = {.fd = watch_fd, .events = POLLIN};
        int r = poll(&p, 1, 100);
        assert(r >= 0);
        if (r == 0) {
            ++deadline_loops;
            continue;
        }
        int got = magma_ota_watch_read(watch_fd, out);
        assert(got == 1);
        if (out->state == MAGMA_OTA_STATE_DOWNLOADING || out->state == MAGMA_OTA_STATE_WRITING) {
            if (saw_progress && out->progress_total > 0)
                *saw_progress = true;
            continue;
        }
        if (out->state == MAGMA_OTA_STATE_CHECKING)
            continue;
        return;
    }
    assert(!"timeout waiting for OTA IPC terminal state");
}

static void check_unauth_sibling(const char *sock_path, uid_t server_uid)
{
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        magma_ota_snapshot reply = {0};
        int rc = magma_ota_call_at(sock_path, server_uid, magma_ota_make_request(MAGMA_OTA_OP_STATUS), &reply);
        int rc2 = magma_ota_call_at(sock_path, server_uid, magma_ota_make_request(MAGMA_OTA_OP_CHECK), &reply);
        int rc3 = magma_ota_call_at(sock_path, server_uid, magma_ota_make_request(MAGMA_OTA_OP_INSTALL), &reply);
        int rc4 = magma_ota_call_at(sock_path, server_uid, magma_ota_make_request(MAGMA_OTA_OP_ROLLBACK), &reply);
        int ok = rc == -EACCES && rc2 == -EACCES && rc3 == -EACCES && rc4 == -EACCES &&
                 strstr(reply.error_message, "os:guncelleme") != NULL;
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void make_esp_tree(const char *esp_dir)
{
    char path[512];
    assert(mkdir(esp_dir, 0700) == 0);
    snprintf(path, sizeof(path), "%s/loader", esp_dir);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/loader/entries", esp_dir);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/nopen", esp_dir);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/nopen/a", esp_dir);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/nopen/b", esp_dir);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/nopen/a/vmlinuz-zen", esp_dir);
    write_file(path, "MZ-slot-a-kernel", 16);
    snprintf(path, sizeof(path), "%s/nopen/a/initramfs", esp_dir);
    write_file(path, "slot-a-initramfs", 16);
    snprintf(path, sizeof(path), "%s/loader/entries/nopen-a.conf", esp_dir);
    const char entry[] =
        "title NopenOS 1.0.0 · Yuva A\nsort-key nopenos\nversion 0000000000000001\n"
        "linux /nopen/a/vmlinuz-zen\ninitrd /nopen/a/initramfs\n"
        "options console=tty0 nopen.ota=1 nopen.slot=A nopen.version=1.0.0 nopenium=orbit\n";
    write_file(path, entry, sizeof(entry) - 1);
}

int main(int argc, char **argv)
{
    assert(argc == 6);
    const char *work = argv[1];
    uint16_t port_valid = (uint16_t)atoi(argv[2]);
    uint16_t port_badsig = (uint16_t)atoi(argv[3]);
    uint16_t port_badsha = (uint16_t)atoi(argv[4]);
    size_t img_size = (size_t)strtoull(argv[5], NULL, 10);

    size_t fds_before = open_fds();
    uid_t me = geteuid();
    pid_t my_pid = getpid();

    char sock_path[256], esp_dir[256], cache_dir[256], lock_path[256], key_path[256], ca_path[256];
    char active_path[256], passive_path[256], data_file[256], img_path[256];
    snprintf(sock_path, sizeof(sock_path), "%s/ota.sock", work);
    snprintf(esp_dir, sizeof(esp_dir), "%s/esp", work);
    snprintf(cache_dir, sizeof(cache_dir), "%s/cache", work);
    snprintf(lock_path, sizeof(lock_path), "%s/lock", work);
    snprintf(key_path, sizeof(key_path), "%s/pub", work);
    snprintf(ca_path, sizeof(ca_path), "%s/tls-cert", work);
    snprintf(active_path, sizeof(active_path), "%s/slot-a.img", work);
    snprintf(passive_path, sizeof(passive_path), "%s/slot-b.img", work);
    snprintf(data_file, sizeof(data_file), "%s/nopen-data-notes.db", work);
    snprintf(img_path, sizeof(img_path), "%s/valid.nimg", work);

    make_esp_tree(esp_dir);
    assert(mkdir(cache_dir, 0700) == 0);

    uint8_t *slot_a_bytes = malloc(img_size);
    uint8_t *slot_b_bytes = calloc(1, img_size);
    assert(slot_a_bytes && slot_b_bytes);
    for (size_t i = 0; i < img_size; ++i)
        slot_a_bytes[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    write_file(active_path, slot_a_bytes, img_size);
    write_file(passive_path, slot_b_bytes, img_size);
    free(slot_a_bytes);
    free(slot_b_bytes);

    const char notes_content[] = "0\tNopenOS kullanıcı görevi · İğüşöç\n";
    write_file(data_file, notes_content, sizeof(notes_content) - 1);

    uint8_t a_sha_before[32], b_sha_before[32], data_sha_before[32], valid_img_sha[32];
    file_sha256(active_path, a_sha_before);
    file_sha256(passive_path, b_sha_before);
    file_sha256(data_file, data_sha_before);
    file_sha256(img_path, valid_img_sha);

    int lifetime = (int)syscall(SYS_pidfd_open, my_pid, 0);
    assert(lifetime >= 0);

    /* 1. Negative security test: unauthorized UID (server expects UID != me) */
    {
        int listen_fd = bind_unix(sock_path);
        int stop_pipe[2];
        assert(pipe2(stop_pipe, O_CLOEXEC) == 0);
        server_thread srv = {
            .cfg = {
                .listen_fd = listen_fd,
                .stop_fd = stop_pipe[0],
                .auth = {
                    .allowed_uid = me + 1u,
                    .allowed_pid = my_pid,
                    .lifetime_pidfd = lifetime,
                    .allow_root = false,
                    .grant_os_guncelleme = true
                },
                .active_slot = 'A',
                .current_version = "1.0.0",
                .esp_path = esp_dir,
                .cache_path = cache_dir,
                .lock_path = lock_path,
                .key_path = key_path,
                .active_dev = active_path,
                .passive_dev = passive_path,
                .ota_mounted = true,
                .test_port = port_valid,
                .test_ca = ca_path,
                .allow_unprivileged_key = true
            }
        };
        pthread_t th;
        assert(pthread_create(&th, NULL, run_server, &srv) == 0);
        magma_ota_snapshot reply = {0};
        int rc = magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_STATUS), &reply);
        assert(rc == -EACCES && strstr(reply.error_message, "os:guncelleme") != NULL);
        assert(write(stop_pipe[1], "x", 1) == 1);
        assert(pthread_join(th, NULL) == 0 && srv.result == 0);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        close(listen_fd);
        puts("PASS negative-1a unauthorized UID rejected (-EACCES)");
    }

    /* 2. Negative security test: bad Ed25519 signature + unauthorized sibling PID + missing capability */
    {
        int listen_fd = bind_unix(sock_path);
        int stop_pipe[2];
        assert(pipe2(stop_pipe, O_CLOEXEC) == 0);
        server_thread srv = {
            .cfg = {
                .listen_fd = listen_fd,
                .stop_fd = stop_pipe[0],
                .auth = {
                    .allowed_uid = me,
                    .allowed_pid = my_pid,
                    .lifetime_pidfd = lifetime,
                    .allow_root = false,
                    .grant_os_guncelleme = true
                },
                .active_slot = 'A',
                .current_version = "1.0.0",
                .esp_path = esp_dir,
                .cache_path = cache_dir,
                .lock_path = lock_path,
                .key_path = key_path,
                .active_dev = active_path,
                .passive_dev = passive_path,
                .ota_mounted = true,
                .test_port = port_badsig,
                .test_ca = ca_path,
                .allow_unprivileged_key = true
            }
        };
        pthread_t th;
        assert(pthread_create(&th, NULL, run_server, &srv) == 0);

        /* Unauthorized sibling PID */
        check_unauth_sibling(sock_path, me);
        puts("PASS negative-1b unauthorized PID rejected via SO_PEERPIDFD (-EACCES)");

        /* Missing os:guncelleme capability token */
        magma_ota_request nocap = {.version = MAGMA_OTA_IPC_VERSION, .op = MAGMA_OTA_OP_CHECK, .capability = 0};
        magma_ota_snapshot reply = {0};
        assert(magma_ota_call_at(sock_path, me, nocap, &reply) == -EACCES);
        puts("PASS negative-1c missing os:guncelleme capability rejected (-EACCES)");

        /* Invalid Ed25519 signature rejected without touching passive slot */
        magma_ota_snapshot snap = {0};
        int watch = magma_ota_watch_open_at(sock_path, me, &snap);
        assert(watch >= 0 && snap.active_slot == 'A' && snap.active_healthy == 1);
        assert(magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_CHECK), &reply) == 0);
        wait_terminal(watch, &snap, NULL);
        assert(snap.state == MAGMA_OTA_STATE_ERROR && !snap.ed25519_verified && !snap.sha256_verified &&
               !snap.candidate_ready && strstr(snap.error_message, "Ed25519") != NULL);
        assert(magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_INSTALL), &reply) == -EINVAL);
        close(watch);

        assert(write(stop_pipe[1], "x", 1) == 1);
        assert(pthread_join(th, NULL) == 0 && srv.result == 0);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        close(listen_fd);

        uint8_t b_sha_now[32];
        file_sha256(passive_path, b_sha_now);
        assert(memcmp(b_sha_before, b_sha_now, 32) == 0);
        puts("PASS negative-2a invalid Ed25519 signature rejected; passive_bytes_written=0");
    }

    /* 3. Negative security test: corrupt SHA-256 package */
    {
        int listen_fd = bind_unix(sock_path);
        int stop_pipe[2];
        assert(pipe2(stop_pipe, O_CLOEXEC) == 0);
        server_thread srv = {
            .cfg = {
                .listen_fd = listen_fd,
                .stop_fd = stop_pipe[0],
                .auth = {
                    .allowed_uid = me,
                    .allowed_pid = my_pid,
                    .lifetime_pidfd = lifetime,
                    .allow_root = false,
                    .grant_os_guncelleme = true
                },
                .active_slot = 'A',
                .current_version = "1.0.0",
                .esp_path = esp_dir,
                .cache_path = cache_dir,
                .lock_path = lock_path,
                .key_path = key_path,
                .active_dev = active_path,
                .passive_dev = passive_path,
                .ota_mounted = true,
                .test_port = port_badsha,
                .test_ca = ca_path,
                .allow_unprivileged_key = true
            }
        };
        pthread_t th;
        assert(pthread_create(&th, NULL, run_server, &srv) == 0);

        magma_ota_snapshot snap = {0}, reply = {0};
        int watch = magma_ota_watch_open_at(sock_path, me, &snap);
        assert(watch >= 0);
        assert(magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_CHECK), &reply) == 0);
        wait_terminal(watch, &snap, NULL);
        assert(snap.state == MAGMA_OTA_STATE_ERROR && snap.ed25519_verified == 1 &&
               snap.sha256_verified == 0 && snap.candidate_ready == 0 &&
               strstr(snap.error_message, "SHA-256") != NULL);
        assert(magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_INSTALL), &reply) == -EINVAL);
        close(watch);

        assert(write(stop_pipe[1], "x", 1) == 1);
        assert(pthread_join(th, NULL) == 0 && srv.result == 0);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        close(listen_fd);

        uint8_t b_sha_now[32];
        file_sha256(passive_path, b_sha_now);
        assert(memcmp(b_sha_before, b_sha_now, 32) == 0);
        puts("PASS negative-2b corrupt SHA-256 rejected; passive_bytes_written=0");
    }

    /* 4. Full E2E: valid signed manifest + package -> check -> install -> readback -> +2 trial -> active & data unchanged */
    int rebooted = 0;
    {
        int listen_fd = bind_unix(sock_path);
        int stop_pipe[2];
        assert(pipe2(stop_pipe, O_CLOEXEC) == 0);
        server_thread srv = {
            .cfg = {
                .listen_fd = listen_fd,
                .stop_fd = stop_pipe[0],
                .auth = {
                    .allowed_uid = me,
                    .allowed_pid = my_pid,
                    .lifetime_pidfd = lifetime,
                    .allow_root = false,
                    .grant_os_guncelleme = true
                },
                .active_slot = 'A',
                .current_version = "1.0.0",
                .esp_path = esp_dir,
                .cache_path = cache_dir,
                .lock_path = lock_path,
                .key_path = key_path,
                .active_dev = active_path,
                .passive_dev = passive_path,
                .ota_mounted = true,
                .on_reboot = record_reboot,
                .reboot_user = &rebooted,
                .test_port = port_valid,
                .test_ca = ca_path,
                .allow_unprivileged_key = true
            }
        };
        pthread_t th;
        assert(pthread_create(&th, NULL, run_server, &srv) == 0);

        magma_ota_snapshot snap = {0}, reply = {0};
        int watch = magma_ota_watch_open_at(sock_path, me, &snap);
        assert(watch >= 0 && snap.active_slot == 'A' && snap.passive_slot == 'B' &&
               snap.active_healthy == 1 && snap.can_rollback == 0);

        /* Channel switch roundtrip */
        magma_ota_request ch_req = magma_ota_make_request(MAGMA_OTA_OP_SET_CHANNEL);
        ch_req.channel = MAGMA_OTA_CHANNEL_DEV;
        assert(magma_ota_call_at(sock_path, me, ch_req, &reply) == 0 && reply.channel == MAGMA_OTA_CHANNEL_DEV);
        ch_req.channel = MAGMA_OTA_CHANNEL_STABLE;
        assert(magma_ota_call_at(sock_path, me, ch_req, &reply) == 0 && reply.channel == MAGMA_OTA_CHANNEL_STABLE);
        /* Drain the two channel watch notifications */
        for (int i = 0; i < 2; ++i)
            assert(magma_ota_watch_read(watch, &snap) == 1);

        /* Check and verify */
        bool saw_dl_progress = false;
        assert(magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_CHECK), &reply) == 0);
        wait_terminal(watch, &snap, &saw_dl_progress);
        assert(saw_dl_progress && snap.state == MAGMA_OTA_STATE_READY);
        assert(snap.ed25519_verified == 1 && snap.sha256_verified == 1 && snap.candidate_ready == 1);
        assert(strcmp(snap.candidate_version, "2.0.0") == 0);
        assert(strstr(snap.candidate_notes, "Türkçe") != NULL);

        /* Install + trial boot flag + reboot trigger */
        bool saw_wr_progress = false;
        magma_ota_request inst_req = magma_ota_make_request(MAGMA_OTA_OP_INSTALL);
        inst_req.flags = MAGMA_OTA_FLAG_REBOOT;
        assert(magma_ota_call_at(sock_path, me, inst_req, &reply) == 0);
        wait_terminal(watch, &snap, &saw_wr_progress);
        assert(saw_wr_progress && snap.state == MAGMA_OTA_STATE_STAGED &&
               snap.passive_status == MAGMA_OTA_PASSIVE_STAGED);
        close(watch);

        assert(write(stop_pipe[1], "x", 1) == 1);
        assert(pthread_join(th, NULL) == 0 && srv.result == 0);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        close(listen_fd);
    }

    assert(rebooted == 1);
    uint8_t a_sha_after[32], b_sha_after[32], data_sha_after[32];
    file_sha256(active_path, a_sha_after);
    file_sha256(passive_path, b_sha_after);
    file_sha256(data_file, data_sha_after);
    assert(memcmp(a_sha_before, a_sha_after, 32) == 0);
    assert(memcmp(b_sha_after, valid_img_sha, 32) == 0);
    assert(memcmp(data_sha_before, data_sha_after, 32) == 0);

    char trial_entry[512];
    snprintf(trial_entry, sizeof(trial_entry), "%s/loader/entries/nopen-b+2.conf", esp_dir);
    assert(access(trial_entry, R_OK) == 0);
    puts("PASS e2e-3 verified -> passive write + readback OK -> +2 trial set; active_sha256=identical data_sha256=identical");

    /* 5. Simulate healthy B commit, then IPC rollback from B back to A */
    int esp_fd = open(esp_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(esp_fd >= 0);
    assert(ota_commit_trial(esp_fd, 'B', "2.0.0") == NPA_OK);
    close(esp_fd);

    int rollback_reboot = 0;
    {
        int listen_fd = bind_unix(sock_path);
        int stop_pipe[2];
        assert(pipe2(stop_pipe, O_CLOEXEC) == 0);
        server_thread srv = {
            .cfg = {
                .listen_fd = listen_fd,
                .stop_fd = stop_pipe[0],
                .auth = {
                    .allowed_uid = me,
                    .allowed_pid = my_pid,
                    .lifetime_pidfd = lifetime,
                    .allow_root = false,
                    .grant_os_guncelleme = true
                },
                .active_slot = 'B',
                .current_version = "2.0.0",
                .esp_path = esp_dir,
                .cache_path = cache_dir,
                .lock_path = lock_path,
                .key_path = key_path,
                .active_dev = passive_path,
                .passive_dev = active_path,
                .ota_mounted = true,
                .on_reboot = record_reboot,
                .reboot_user = &rollback_reboot,
                .test_port = port_valid,
                .test_ca = ca_path,
                .allow_unprivileged_key = true
            }
        };
        pthread_t th;
        assert(pthread_create(&th, NULL, run_server, &srv) == 0);

        magma_ota_snapshot reply = {0};
        assert(magma_ota_call_at(sock_path, me, magma_ota_make_request(MAGMA_OTA_OP_STATUS), &reply) == 0);
        assert(reply.active_slot == 'B' && reply.passive_slot == 'A' && reply.active_healthy == 1 &&
               reply.can_rollback == 1 && reply.passive_status == MAGMA_OTA_PASSIVE_PROTECTED &&
               strcmp(reply.passive_version, "1.0.0") == 0);

        magma_ota_request rb = magma_ota_make_request(MAGMA_OTA_OP_ROLLBACK);
        rb.flags = MAGMA_OTA_FLAG_REBOOT;
        assert(magma_ota_call_at(sock_path, me, rb, &reply) == 0);
        assert(reply.state == MAGMA_OTA_STATE_ROLLED_BACK && rollback_reboot == 1);

        assert(write(stop_pipe[1], "x", 1) == 1);
        assert(pthread_join(th, NULL) == 0 && srv.result == 0);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        close(listen_fd);
    }

    /* Verify slot A entry promoted to order 3 and raw slot/data hashes still untouched */
    char entry_a[512], buf[512] = {0};
    snprintf(entry_a, sizeof(entry_a), "%s/loader/entries/nopen-a.conf", esp_dir);
    int fd = open(entry_a, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0 && read(fd, buf, sizeof(buf) - 1) > 0);
    close(fd);
    assert(strstr(buf, "version 0000000000000003") != NULL);
    file_sha256(active_path, a_sha_after);
    file_sha256(data_file, data_sha_after);
    assert(memcmp(a_sha_before, a_sha_after, 32) == 0);
    assert(memcmp(data_sha_before, data_sha_after, 32) == 0);
    puts("PASS rollback B -> A promoted order=3; active_sha256=identical data_sha256=identical");

    close(lifetime);
    unlink(sock_path);
    size_t fds_after = open_fds();
    assert(fds_before == fds_after);
    printf("PASS ota_ipc fds_before=%zu fds_after=%zu\n", fds_before, fds_after);
    return 0;
}
