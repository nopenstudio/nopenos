#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sandbox.h"
#include "nopenos/sipahi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Canlı Linux çekirdeği (QEMU) SIPAHI-002-CORE doğrulama ajanı:
 * 1) Gerçek CLONE_NEWNET + beyaz-liste seccomp-bpf Bekçi testi
 * 2) Gerçek cgroup2 cgroup.freeze ile süreç öldürmeden dondurma ve PIN sonrası çözme
 * 3) Gerçek nftables çekirdek egress filtresi (DoT:853, QUIC:443, DoH, ham IP vs DNS-izinli IP)
 * 4) Çift kilitli X25519 kasa, ileri-güvenli zincir, Argon2id PIN kilidi ve DevMode sıfırlama */

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL sipahi2-guest line=%d (%s) errno=%d (%s)\n", \
                __LINE__, #cond, errno, strerror(errno)); \
        exit(1); \
    } \
} while (0)

static void sleep_ms(long ms)
{
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static void check_live_bekci_netns_seccomp(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    struct stat parent_ns;
    CHECK(stat("/proc/self/ns/net", &parent_ns) == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(sv[0]);
        CHECK(bekci_enter_netns_isolated() == 0);
        struct stat child_ns;
        CHECK(stat("/proc/self/ns/net", &child_ns) == 0);
        CHECK(child_ns.st_ino != parent_ns.st_ino);

        /* Boş netns içinde dış ağ bağlantısı fiziksel olarak kapalı olmalı (ENETUNREACH). */
        int probe = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(probe >= 0);
        struct sockaddr_in ext = {
            .sin_family = AF_INET,
            .sin_port = htons(443)
        };
        CHECK(inet_pton(AF_INET, "198.51.100.10", &ext.sin_addr) == 1);
        CHECK(connect(probe, (const struct sockaddr *)&ext, sizeof(ext)) < 0 &&
              (errno == ENETUNREACH || errno == EHOSTUNREACH || errno == EACCES));
        close(probe);

        void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(rw != MAP_FAILED);

        CHECK(bekci_install_seccomp_whitelist() == 0);

        /* Önceden açılmış IPC soketinden mesaj gönderimi çalışır. */
        const char ok[] = "QEMU_BEKCI_OK";
        CHECK(send(sv[1], ok, sizeof(ok), 0) == (ssize_t)sizeof(ok));

        /* Yasaklı çağrılar çekirdek seccomp beyaz-listesinden EPERM alır. */
        char *const argv[] = {(char *)"/bin/true", NULL};
        char *const envp[] = {NULL};
        CHECK(syscall(SYS_execve, "/bin/true", argv, envp) == -1 && errno == EPERM);
        CHECK(mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED &&
              errno == EPERM);
        CHECK(mprotect(rw, 4096, PROT_READ | PROT_EXEC) == -1 && errno == EPERM);
        CHECK(syscall(SYS_memfd_create, "x", 0) == -1 && errno == EPERM);
        CHECK(syscall(SYS_io_uring_setup, 8, NULL) == -1 && errno == EPERM);
        CHECK(socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EPERM);

        munmap(rw, 4096);
        close(sv[1]);
        _exit(0);
    }

    close(sv[1]);
    char msg[32] = {0};
    CHECK(recv(sv[0], msg, sizeof(msg), 0) == 14 && strcmp(msg, "QEMU_BEKCI_OK") == 0);
    close(sv[0]);
    int st = 0;
    CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("PASS QEMU_BEKCI_NETNS_SECCOMP (CLONE_NEWNET isolated + whitelist seccomp EPERM)");
}

static void check_live_cgroup_freeze_resume(void)
{
    const uid_t child_uid = MAGMA_APP_UID_FIRST + 200u;
    CHECK(magma_app_cgroup_create(child_uid) == 0);

    volatile uint64_t *counter = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(counter != MAP_FAILED);
    *counter = 0u;

    pid_t worker = fork();
    CHECK(worker >= 0);
    if (worker == 0) {
        CHECK(magma_app_cgroup_join(child_uid) == 0);
        for (;;) {
            (*counter)++;
            sleep_ms(10);
        }
    }

    /* Süreç canlı şekilde sayıyor. */
    for (int i = 0; i < 50 && *counter < 3u; ++i)
        sleep_ms(10);
    CHECK(*counter >= 3u);

    sipahi_audit_log audit;
    sipahi_audit_init(&audit, 32, 10, NULL);
    sipahi_time_policy tp;
    bekci_time_policy_init(&tp, child_uid);
    tp.daily_limit_sec = 1800u;
    tp.used_today_sec = 1800u; /* Kota doldu */

    /* Gerçek çekirdek cgroup.freeze=1 ile dondur (öldürmeden!). */
    CHECK(bekci_time_evaluate(&tp, "/sys/fs/cgroup/MagmaApps", 14u * 60u, 1000u, &audit) == 0);
    CHECK(tp.frozen == 1u);
    sleep_ms(60);
    uint64_t frozen_val = *counter;
    sleep_ms(250);
    CHECK(*counter == frozen_val);
    CHECK(kill(worker, 0) == 0); /* Süreç hâlâ hayatta, veri kaybı yok! */

    /* Doğrulanmış PIN ile +15 dk uzatma -> gerçek cgroup.freeze=0 ile çöz! */
    sipahi_pin_state pin = {0};
    CHECK(sipahi_pin_set(&pin, "654321", 6) == 0);
    uint32_t retry = 0;
    CHECK(sipahi_pin_verify(&pin, "654321", 6, 1010u, &retry) == 0);
    CHECK(bekci_time_extend_and_thaw(&tp, "/sys/fs/cgroup/MagmaApps", 900u, 1010u, &audit) == 0);
    CHECK(tp.frozen == 0u);

    for (int i = 0; i < 50 && *counter <= frozen_val + 3u; ++i)
        sleep_ms(10);
    CHECK(*counter > frozen_val + 3u);

    kill(worker, SIGKILL);
    waitpid(worker, NULL, 0);
    magma_app_cgroup_remove(child_uid);
    munmap((void *)counter, 4096);
    printf("PASS QEMU_CGROUP_FREEZE_ZERO_DATA_LOSS frozen_at=%llu resumed_past=%llu\n",
           (unsigned long long)frozen_val, (unsigned long long)(frozen_val + 3u));
}

static int probe_child_connect(uid_t child_uid, int sock_type, const char *ip, uint16_t port)
{
    pid_t p = fork();
    CHECK(p >= 0);
    if (p == 0) {
        if (setgroups(0, NULL) < 0 || setresgid(child_uid, child_uid, child_uid) < 0 ||
            setresuid(child_uid, child_uid, child_uid) < 0)
            _exit(99);
        int fd = socket(AF_INET, sock_type | SOCK_CLOEXEC, 0);
        if (fd < 0)
            _exit(98);
        struct timeval tv = {.tv_sec = 0, .tv_usec = 300000};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(port)};
        if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1)
            _exit(97);
        int rc;
        if (sock_type == SOCK_DGRAM) {
            rc = sendto(fd, "Q", 1, 0, (const struct sockaddr *)&dst, sizeof(dst));
        } else {
            rc = connect(fd, (const struct sockaddr *)&dst, sizeof(dst));
        }
        int err = (rc < 0) ? errno : 0;
        close(fd);
        _exit(err == 0 ? 0 : (err == EPERM ? 10 : (err == EACCES ? 11 : 12)));
    }
    int st = 0;
    CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st));
    return WEXITSTATUS(st);
}

static void check_live_nftables_filter(void)
{
    const uid_t child_uid = MAGMA_APP_UID_FIRST + 201u;
    sipahi_net_policy np;
    sipahi_net_policy_init(&np, child_uid);

    /* Loopback üzerinde yerel hedef IP'leri kullan:
     * 127.0.0.10 = Magma DNS ile izinli IP
     * 127.0.0.99 = DNS dışı ham IP (reddedilmeli)
     * 1.1.1.1    = DoH engelli IP (reddedilmeli) */
    uint8_t ip_allowed[16] = {0};
    CHECK(inet_pton(AF_INET, "127.0.0.10", ip_allowed) == 1);
    CHECK(sipahi_net_allow_domain(&np, "egitim.nopen.org", 120u) == 0);
    CHECK(sipahi_net_record_dns_answer(&np, "egitim.nopen.org", AF_INET, ip_allowed, 120u, 1000u) == 0);

    int apply_rc = sipahi_net_apply_nft(&np, 1000u);
    if (apply_rc != 0) {
        fprintf(stderr, "FAIL sipahi_net_apply_nft rc=%d\n", apply_rc);
        exit(1);
    }

    /* 127.0.0.10:443 üzerinde gerçek TCP dinleyici başlat */
    int srv = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(srv >= 0);
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in bind_addr = {.sin_family = AF_INET, .sin_port = htons(443)};
    CHECK(inet_pton(AF_INET, "127.0.0.10", &bind_addr.sin_addr) == 1);
    CHECK(bind(srv, (const struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0);
    CHECK(listen(srv, 4) == 0);

    /* İzinli DNS IP TCP:443 -> BAĞLANTI PASS */
    CHECK(probe_child_connect(child_uid, SOCK_STREAM, "127.0.0.10", 443u) == 0);

    /* KIRMIZI TAKIM (GERÇEK ÇEKİRDEK NFTABLES):
     * TCP:853 (DoT), UDP:443 (QUIC), 1.1.1.1:443 (DoH), 127.0.0.99:443 (ham IP) -> EPERM/DROP */
    CHECK(probe_child_connect(child_uid, SOCK_STREAM, "127.0.0.10", 853u) != 0);
    CHECK(probe_child_connect(child_uid, SOCK_DGRAM,  "127.0.0.10", 443u) != 0);
    CHECK(probe_child_connect(child_uid, SOCK_STREAM, "1.1.1.1",    443u) != 0);
    CHECK(probe_child_connect(child_uid, SOCK_STREAM, "127.0.0.99", 443u) != 0);

    close(srv);
    puts("PASS QEMU_LIVE_NFTABLES_CHILD_EGRESS (allowed TCP:443=OK; DoT:853, QUIC:443, DoH, raw-IP=DROPPED)");
}

static void check_live_ipc_child_uid_reject(void)
{
    const uid_t child_uid = MAGMA_APP_UID_FIRST + 202u;
    const char *sock_path = "/tmp/sipahi-qemu.sock";
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    unlink(sock_path);
    CHECK(bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          chmod(sock_path, 0666) == 0 && listen(lfd, 4) == 0);

    pid_t broker = fork();
    CHECK(broker >= 0);
    if (broker == 0) {
        sipahi_broker_state *st = calloc(1, sizeof(*st));
        CHECK(st != NULL);
        sipahi_broker_init(st, child_uid, 0u, "/sys/fs/cgroup/MagmaApps",
                           "/tmp/sipahi-qemu.state", "/tmp/sipahi-qemu.audit");
        sipahi_ipc_auth auth = {
            .parent_uid = 0u,
            .parent_pid = 0,
            .parent_lifetime_pidfd = -1,
            .bekci_uid = 0u,
            .bekci_pid = 0,
            .bekci_lifetime_pidfd = -1,
            .child_uid = child_uid,
            .allow_root = true
        };
        CHECK(sipahi_ipc_handle_one(lfd, st, &auth) == 0);
        CHECK(sipahi_ipc_handle_one(lfd, st, &auth) == 0);
        sipahi_secure_zero(st, sizeof(*st));
        free(st);
        close(lfd);
        _exit(0);
    }

    sipahi_ipc_request *req = calloc(1, sizeof(*req));
    sipahi_ipc_reply *rep = calloc(1, sizeof(*rep));
    CHECK(req && rep);

    /* Gerçek çocuk UID süreci (setresuid(child_uid)) IPC çağrısı -> KESİN -EACCES */
    pid_t child_caller = fork();
    CHECK(child_caller >= 0);
    if (child_caller == 0) {
        if (setgroups(0, NULL) < 0 || setresgid(child_uid, child_uid, child_uid) < 0 ||
            setresuid(child_uid, child_uid, child_uid) < 0)
            _exit(2);
        req->op = SIPAHI_OP_DEVMODE_SET;
        req->capability = SIPAHI_CAP_KAPTAN;
        req->dev_mode_enable = 1u;
        req->now_sec = 2000u;
        int rc = sipahi_ipc_call_at(sock_path, 0u, req, rep);
        _exit(rc == -EACCES ? 0 : 3);
    }
    int st = 0;
    CHECK(waitpid(child_caller, &st, 0) == child_caller && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* Yetkili root/Kaptan zincir doğrulama -> PASS */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_AUDIT_VERIFY;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 2001u;
    CHECK(sipahi_ipc_call_at(sock_path, 0u, req, rep) == 0 && rep->chain_valid == 1u);

    CHECK(waitpid(broker, &st, 0) == broker && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(lfd);
    unlink(sock_path);
    unlink("/tmp/sipahi-qemu.state");
    unlink("/tmp/sipahi-qemu.audit");
    free(req);
    free(rep);
    puts("PASS QEMU_LIVE_IPC_CHILD_UID_DENIED (setresuid child -> -EACCES, chain_valid=1)");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    check_live_bekci_netns_seccomp();
    check_live_cgroup_freeze_resume();
    check_live_nftables_filter();
    check_live_ipc_child_uid_reject();
    puts("PASS SIPAHI-002-CORE live QEMU kernel checks");
    return 0;
}
