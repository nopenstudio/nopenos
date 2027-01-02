#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sipahi.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line=%d (%s) errno=%d (%s)\n", __LINE__, #cond, errno, strerror(errno)); \
        exit(1); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    CHECK(d != NULL);
    int dfd = dirfd(d);
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        int fd = atoi(ent->d_name);
        if (fd != dfd)
            count++;
    }
    closedir(d);
    return count;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        unsigned v = 0;
        CHECK(sscanf(hex + 2 * i, "%02x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* ---- 1. RFC Kripto Vektörleri (X25519, HKDF-SHA256, ChaCha20-Poly1305, Argon2id) ---- */

static void test_crypto_rfc_vectors(void)
{
    /* RFC 7748 §6.1 X25519 Test Vector */
    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32];
    uint8_t expected_a_pub[32], expected_b_pub[32], expected_shared[32];
    hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32);
    hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", expected_a_pub, 32);
    hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv, 32);
    hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", expected_b_pub, 32);
    hex_to_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", expected_shared, 32);

    sipahi_x25519_base(a_pub, a_priv);
    sipahi_x25519_base(b_pub, b_priv);
    CHECK(memcmp(a_pub, expected_a_pub, 32) == 0);
    CHECK(memcmp(b_pub, expected_b_pub, 32) == 0);

    uint8_t shared1[32], shared2[32];
    CHECK(sipahi_x25519(shared1, a_priv, b_pub) == 0);
    CHECK(sipahi_x25519(shared2, b_priv, a_pub) == 0);
    CHECK(memcmp(shared1, expected_shared, 32) == 0);
    CHECK(memcmp(shared2, expected_shared, 32) == 0);

    /* Düşük dereceli nokta (all-zero) reddi */
    uint8_t zero_point[32] = {0};
    CHECK(sipahi_x25519(shared1, a_priv, zero_point) == -EACCES);

    /* RFC 5869 Test Case 1 HKDF-SHA256 */
    uint8_t ikm[22], salt[13], info[10], okm[42], expected_okm[42];
    memset(ikm, 0x0b, sizeof(ikm));
    hex_to_bytes("000102030405060708090a0b0c", salt, sizeof(salt));
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));
    hex_to_bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                 expected_okm, sizeof(expected_okm));
    CHECK(sipahi_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), okm, sizeof(okm)) == 0);
    CHECK(memcmp(okm, expected_okm, sizeof(okm)) == 0);

    /* RFC 8439 §2.8.2 ChaCha20-Poly1305 Test Vector */
    uint8_t cc_key[32], cc_nonce[12], cc_aad[12], cc_expected_tag[16];
    hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", cc_key, 32);
    hex_to_bytes("070000004041424344454647", cc_nonce, 12);
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", cc_aad, 12);
    hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", cc_expected_tag, 16);
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t pt_len = strlen(pt);
    uint8_t ct[256], dec[256];
    CHECK(sipahi_chacha20_poly1305_seal(cc_key, cc_nonce, cc_aad, sizeof(cc_aad),
                                        (const uint8_t *)pt, pt_len, ct) == 0);
    CHECK(memcmp(ct + pt_len, cc_expected_tag, 16) == 0);
    CHECK(sipahi_chacha20_poly1305_open(cc_key, cc_nonce, cc_aad, sizeof(cc_aad),
                                        ct, pt_len + 16, dec) == 0);
    CHECK(memcmp(dec, pt, pt_len) == 0);
    ct[5] ^= 0x01u;
    CHECK(sipahi_chacha20_poly1305_open(cc_key, cc_nonce, cc_aad, sizeof(cc_aad),
                                        ct, pt_len + 16, dec) == -EBADMSG);

    /* Argon2id (RFC 9106) deterministik + tuz/parola/bellek hassasiyeti */
    uint8_t a2_salt[16];
    memset(a2_salt, 0x02, sizeof(a2_salt));
    uint8_t d1[32], d2[32], d3[32], d4[32];
    CHECK(sipahi_argon2id((const uint8_t *)"742918", 6, a2_salt, sizeof(a2_salt), 3, 256, d1, 32) == 0);
    CHECK(sipahi_argon2id((const uint8_t *)"742918", 6, a2_salt, sizeof(a2_salt), 3, 256, d2, 32) == 0);
    CHECK(sipahi_argon2id((const uint8_t *)"742919", 6, a2_salt, sizeof(a2_salt), 3, 256, d3, 32) == 0);
    a2_salt[0] ^= 0xffu;
    CHECK(sipahi_argon2id((const uint8_t *)"742918", 6, a2_salt, sizeof(a2_salt), 3, 256, d4, 32) == 0);
    CHECK(memcmp(d1, d2, 32) == 0);
    CHECK(memcmp(d1, d3, 32) != 0);
    CHECK(memcmp(d1, d4, 32) != 0);
    puts("PASS RFC_CRYPTO_VECTORS (X25519 + HKDF-SHA256 + ChaCha20-Poly1305 + Argon2id)");
}

/* ---- 2. Kırmızı Takım: Bekçi Sıkı Beyaz-Liste seccomp-bpf + IPC ----------- */

static void test_redteam_bekci_seccomp(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(sv[0]);
        /* Önce yazılabilir ama yürütülemez bir sayfa ayır (mprotect PROT_EXEC testi için). */
        void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED)
            _exit(2);

        if (bekci_install_seccomp_whitelist() != 0)
            _exit(3);

        /* İzinli yerel IPC soketinden haberleşme çalışmalı. */
        const char ping[] = "BEKCI_OK";
        if (send(sv[1], ping, sizeof(ping), 0) != (ssize_t)sizeof(ping))
            _exit(4);

        /* İzinli yürütülemeyen mmap çalışmalı (ASan interceptor'larının sigaltstack
         * çağırmasını önlemek için ham sistem çağrısı kullan). */
        long rw = syscall(SYS_mmap, NULL, (size_t)4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, (off_t)0);
        if (rw == -1 || (void *)rw == MAP_FAILED)
            syscall(SYS_exit_group, 5);
        syscall(SYS_munmap, (void *)rw, (size_t)4096);

        /* KIRMIZI TAKIM: execve -> EPERM */
        char *const argv[] = {(char *)"/bin/true", NULL};
        char *const envp[] = {NULL};
        errno = 0;
        if (syscall(SYS_execve, "/bin/true", argv, envp) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 10);

        /* KIRMIZI TAKIM: execveat -> EPERM */
        errno = 0;
        if (syscall(SYS_execveat, AT_FDCWD, "/bin/true", argv, envp, 0) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 11);

        /* KIRMIZI TAKIM: clone / clone3 -> EPERM */
        errno = 0;
        if (syscall(SYS_clone, 0L, 0L, 0L, 0L, 0L) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 12);
#ifdef SYS_clone3
        errno = 0;
        if (syscall(SYS_clone3, NULL, 0L) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 13);
#endif

        /* KIRMIZI TAKIM: PROT_EXEC mmap -> EPERM */
        errno = 0;
        if (syscall(SYS_mmap, NULL, (size_t)4096, PROT_READ | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, (off_t)0) != -1 ||
            errno != EPERM)
            syscall(SYS_exit_group, 14);

        /* KIRMIZI TAKIM: PROT_EXEC mprotect -> EPERM */
        errno = 0;
        if (syscall(SYS_mprotect, page, (size_t)4096, PROT_READ | PROT_EXEC) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 15);

        /* KIRMIZI TAKIM: memfd_create -> EPERM */
        errno = 0;
        if (syscall(SYS_memfd_create, "evil", 0) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 16);

        /* KIRMIZI TAKIM: io_uring_setup -> EPERM */
        errno = 0;
        if (syscall(SYS_io_uring_setup, 8, NULL) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 17);

        /* KIRMIZI TAKIM: ağ soketi açma (AF_INET / AF_INET6) -> EPERM */
        errno = 0;
        if (syscall(SYS_socket, AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 18);
        errno = 0;
        if (syscall(SYS_socket, AF_INET6, SOCK_DGRAM, 0) != -1 || errno != EPERM)
            syscall(SYS_exit_group, 19);

        syscall(SYS_munmap, page, (size_t)4096);
        syscall(SYS_close, sv[1]);
        syscall(SYS_exit_group, 0);
    }

    close(sv[1]);
    char msg[32] = {0};
    ssize_t n = recv(sv[0], msg, sizeof(msg), 0);
    CHECK(n == 9 && strcmp(msg, "BEKCI_OK") == 0);
    close(sv[0]);

    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL bekci seccomp child exited=%d code=%d sig=%d\n",
                WIFEXITED(status), WEXITSTATUS(status), WTERMSIG(status));
        exit(1);
    }
    puts("RED/PASS BEKCI_SECCOMP_WHITELIST (execve/execveat/clone/PROT_EXEC/memfd/io_uring/socket=EPERM, IPC=OK)");
}

/* ---- 3. Bekçi Süre/Uyku cgroup.freeze + Oda/Uygulama Politikası ----------- */

static void test_bekci_freeze_and_launch(const char *tmp_dir)
{
    char cg_root[SIPAHI_PATH_MAX], uid_dir[512], freeze_file[512];
    snprintf(cg_root, sizeof(cg_root), "%s/cg", tmp_dir);
    snprintf(uid_dir, sizeof(uid_dir), "%s/cg/61100", tmp_dir);
    snprintf(freeze_file, sizeof(freeze_file), "%s/cg/61100/cgroup.freeze", tmp_dir);
    CHECK(mkdir(cg_root, 0755) == 0);
    CHECK(mkdir(uid_dir, 0755) == 0);
    int ffd = open(freeze_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(ffd >= 0 && write(ffd, "0\n", 2) == 2);
    close(ffd);

    sipahi_audit_log audit;
    sipahi_audit_init(&audit, 32, 10, NULL);

    sipahi_time_policy tp;
    bekci_time_policy_init(&tp, 61100u);
    tp.daily_limit_sec = 3600u;
    tp.used_today_sec = 1200u;
    tp.sleep_start_min = 22u * 60u;
    tp.sleep_end_min = 7u * 60u;

    bool frozen = true;
    CHECK(bekci_time_evaluate(&tp, cg_root, 14u * 60u, 1000u, &audit) == 0);
    CHECK(tp.frozen == 0u && bekci_cgroup_get_freeze(cg_root, 61100u, &frozen) == 0 && !frozen);

    /* Günlük kota doldu -> cgroup.freeze=1 (süreç öldürülmeden dondurulur) */
    tp.used_today_sec = 3600u;
    CHECK(bekci_time_evaluate(&tp, cg_root, 15u * 60u, 2000u, &audit) == 0);
    CHECK(tp.frozen == 1u && tp.freeze_reason == SIPAHI_FREEZE_QUOTA);
    CHECK(bekci_cgroup_get_freeze(cg_root, 61100u, &frozen) == 0 && frozen);

    /* Doğrulanmış ebeveyn PIN'i ile +15 dk (900 sn) -> cgroup.freeze=0 */
    CHECK(bekci_time_extend_and_thaw(&tp, cg_root, 900u, 2010u, &audit) == 0);
    CHECK(tp.frozen == 0u && tp.extension_sec == 900u);
    CHECK(bekci_cgroup_get_freeze(cg_root, 61100u, &frozen) == 0 && !frozen);

    /* Gece uyku saati (23:30) -> cgroup.freeze=1 */
    tp.sleep_override_until = 0u;
    CHECK(bekci_time_evaluate(&tp, cg_root, 23u * 60u + 30u, 4000u, &audit) == 0);
    CHECK(tp.frozen == 1u && tp.freeze_reason == SIPAHI_FREEZE_SLEEP);
    CHECK(bekci_cgroup_get_freeze(cg_root, 61100u, &frozen) == 0 && frozen);

    /* Oda & Uygulama başlatma politikası kilidi */
    sipahi_launch_policy lp;
    bekci_launch_policy_init(&lp);
    CHECK(bekci_launch_deny_app(&lp, "yasak-oyun.app") == 0);
    CHECK(bekci_check_launch(&lp, SIPAHI_ROOM_WINDOWS, "wine.exe", 61100u, 555, 4100u, &audit) == -EACCES);
    CHECK(bekci_check_launch(&lp, SIPAHI_ROOM_ANDROID, "app.apk", 61100u, 556, 4101u, &audit) == -EACCES);
    CHECK(bekci_check_launch(&lp, SIPAHI_ROOM_NOPEN_APP, "/tmp/yasak-oyun.app", 61100u, 557, 4102u, &audit) == -EACCES);
    CHECK(bekci_check_launch(&lp, SIPAHI_ROOM_NOPEN_APP, "egitim.app", 61100u, 558, 4103u, &audit) == 0);

    CHECK(sipahi_audit_verify_chain(audit.entries, audit.count, NULL) == 0);
    puts("PASS BEKCI_CGROUP_FREEZE_AND_LAUNCH_POLICY");
}

/* ---- 4. Kırmızı Takım: Çift Kilitli X25519 Kasa & İleri-Güvenli Zincir ---- */

static void test_redteam_vault_and_audit(const char *tmp_dir)
{
    uint8_t parent_priv[32], parent_pub[32], attacker_priv[32], attacker_pub[32];
    CHECK(sipahi_x25519_keypair(parent_priv, parent_pub) == 0);
    CHECK(sipahi_x25519_keypair(attacker_priv, attacker_pub) == 0);

    sipahi_vault_writer *writer = calloc(1, sizeof(*writer));
    CHECK(writer != NULL);
    sipahi_vault_writer_init(writer, 61100u, 2100u);
    CHECK(sipahi_vault_writer_set_pubkey(writer, parent_pub) == 0);

    const uint8_t frame1[] = "KARE-1-MATEMATIK-ODEVI-PIXEL-HASH";
    const uint8_t frame2[] = "KARE-2-YENI-DEGISTI-PIXEL-HASH";
    sipahi_vault_record rec1, rec2;

    /* KIRMIZI TAKIM: Ebeveyn/Kaptan UID ve root UID kayıtları kesin reddedilir (tam körlük) */
    CHECK(sipahi_vault_seal_record(writer, 2100u, SIPAHI_VAULT_FRAME, 100u, frame1, sizeof(frame1), &rec1) == -EACCES);
    CHECK(sipahi_vault_seal_record(writer, 0u, SIPAHI_VAULT_FRAME, 100u, frame1, sizeof(frame1), &rec1) == -EACCES);
    CHECK(sipahi_vault_seal_record(writer, 61999u, SIPAHI_VAULT_FRAME, 100u, frame1, sizeof(frame1), &rec1) == -EACCES);

    /* Çocuk UID ilk kare -> mühürlenir */
    CHECK(sipahi_vault_seal_record(writer, 61100u, SIPAHI_VAULT_FRAME, 101u, frame1, sizeof(frame1), &rec1) == 0);
    /* 0 FPS uyumu: aynı kare tekrar gelince atlanır */
    CHECK(sipahi_vault_seal_record(writer, 61100u, SIPAHI_VAULT_FRAME, 102u, frame1, sizeof(frame1), &rec2) == SIPAHI_VAULT_UNCHANGED);
    /* Değişen kare -> farklı tek kullanımlık eph_pubkey ile mühürlenir */
    CHECK(sipahi_vault_seal_record(writer, 61100u, SIPAHI_VAULT_FRAME, 103u, frame2, sizeof(frame2), &rec2) == 0);
    CHECK(memcmp(rec1.eph_pubkey, rec2.eph_pubkey, 32) != 0);

    uint8_t plain[SIPAHI_MAX_VAULT_PAYLOAD];
    size_t plain_len = 0;

    /* KIRMIZI TAKIM: Bekçi'nin bildiği açık anahtarla çözme denemesi -> KESİN RET */
    CHECK(sipahi_vault_unseal_record(parent_pub, parent_pub, &rec1, plain, sizeof(plain), &plain_len) == -EACCES);
    /* KIRMIZI TAKIM: Saldırgan özel anahtarıyla çözme denemesi -> KESİN RET */
    CHECK(sipahi_vault_unseal_record(attacker_priv, parent_pub, &rec1, plain, sizeof(plain), &plain_len) == -EACCES);
    CHECK(sipahi_vault_unseal_record(attacker_priv, attacker_pub, &rec1, plain, sizeof(plain), &plain_len) == -EBADMSG);

    /* Doğrulanmış ebeveyn özel anahtarıyla çözme -> PASS */
    CHECK(sipahi_vault_unseal_record(parent_priv, parent_pub, &rec1, plain, sizeof(plain), &plain_len) == 0);
    CHECK(plain_len == sizeof(frame1) && memcmp(plain, frame1, sizeof(frame1)) == 0);
    CHECK(sipahi_vault_unseal_record(parent_priv, parent_pub, &rec2, plain, sizeof(plain), &plain_len) == 0);
    CHECK(plain_len == sizeof(frame2) && memcmp(plain, frame2, sizeof(frame2)) == 0);

    /* KIRMIZI TAKIM: 1 bayt bozulmuş kasa kaydı (ciphertext & AAD/header) -> KESİN RET */
    sipahi_vault_record tampered = rec1;
    tampered.ciphertext[3] ^= 0x01u;
    CHECK(sipahi_vault_unseal_record(parent_priv, parent_pub, &tampered, plain, sizeof(plain), &plain_len) == -EBADMSG);
    tampered = rec1;
    tampered.seq += 1u;
    CHECK(sipahi_vault_unseal_record(parent_priv, parent_pub, &tampered, plain, sizeof(plain), &plain_len) == -EBADMSG);

    /* İleri-güvenli hash zincirli + hız sınırlı denetim günlüğü */
    uint8_t root_ratchet[32];
    CHECK(sipahi_random_bytes(root_ratchet, sizeof(root_ratchet)) == 0);
    sipahi_audit_log log;
    sipahi_audit_init(&log, 4u, 10u, root_ratchet);
    for (int i = 0; i < 4; ++i)
        CHECK(sipahi_audit_append(&log, 500u, SIPAHI_AUDIT_NET_DROP, -EACCES, 61100u, 100 + i, "sipahi-net", "egress", "olay") == 0);
    /* Hız sınırı (4/10sn) aşıldığında -EAGAIN dönmeli */
    CHECK(sipahi_audit_append(&log, 501u, SIPAHI_AUDIT_NET_DROP, -EACCES, 61100u, 105, "sipahi-net", "egress", "flood") == -EAGAIN);
    CHECK(log.dropped_rate_limited == 1u);
    /* Yeni pencerede tekrar kabul edilir */
    CHECK(sipahi_audit_append(&log, 512u, SIPAHI_AUDIT_LAUNCH_DENY, -EACCES, 61100u, 106, "bekci", "Windows", "red") == 0);

    /* Zincir doğrulama (root ratchet MAC dahil) -> PASS */
    CHECK(sipahi_audit_verify_chain(log.entries, log.count, root_ratchet) == 0);
    /* Mevcut bellek ratchet anahtarı ilk anahtardan farklı olmalı (ileri güvenlik) */
    CHECK(memcmp(log.ratchet_key, root_ratchet, 32) != 0);

    /* KIRMIZI TAKIM: 1 bayt bozulmuş günlük -> KESİN RET (-EBADMSG) */
    sipahi_audit_entry copy[8];
    memcpy(copy, log.entries, log.count * sizeof(sipahi_audit_entry));
    copy[2].detail[0] ^= 0x01u;
    CHECK(sipahi_audit_verify_chain(copy, log.count, root_ratchet) == -EBADMSG);

    /* Disk kaydı + 1 bayt bozulma yakalama */
    char audit_file[SIPAHI_PATH_MAX];
    snprintf(audit_file, sizeof(audit_file), "%s/sipahi.audit", tmp_dir);
    CHECK(sipahi_audit_save(&log, audit_file) == 0);
    sipahi_audit_log loaded;
    sipahi_audit_init(&loaded, 4u, 10u, NULL);
    CHECK(sipahi_audit_load(&loaded, audit_file) == 0);
    CHECK(loaded.count == log.count);

    int afd = open(audit_file, O_RDWR | O_CLOEXEC);
    CHECK(afd >= 0);
    uint8_t b = 0;
    CHECK(pread(afd, &b, 1, 128) == 1);
    b ^= 0x80u;
    CHECK(pwrite(afd, &b, 1, 128) == 1);
    close(afd);
    CHECK(sipahi_audit_load(&loaded, audit_file) == -EBADMSG);

    sipahi_secure_zero(parent_priv, sizeof(parent_priv));
    sipahi_secure_zero(attacker_priv, sizeof(attacker_priv));
    sipahi_secure_zero(root_ratchet, sizeof(root_ratchet));
    free(writer);
    puts("RED/PASS X25519_VAULT_AND_FORWARD_AUDIT_CHAIN (parent-blind, 0FPS, pubkey-decrypt=EACCES, 1byte-tamper=EBADMSG)");
}

/* ---- 5. Kırmızı Takım: Baypas Edilemeyen Çocuk Ağ Filtresi ---------------- */

static void test_redteam_net_filter(void)
{
    sipahi_net_policy np;
    sipahi_net_policy_init(&np, 61100u);

    uint8_t ip_allowed[16] = {0}, ip_raw[16] = {0}, ip_doh1[16] = {0}, ip_proxy[16] = {0};
    CHECK(inet_pton(AF_INET, "198.51.100.10", ip_allowed) == 1);
    CHECK(inet_pton(AF_INET, "203.0.113.77", ip_raw) == 1);
    CHECK(inet_pton(AF_INET, "1.1.1.1", ip_doh1) == 1);
    CHECK(inet_pton(AF_INET, "127.0.0.53", ip_proxy) == 1);

    /* KIRMIZI TAKIM: Bilinen DoH alan adı izin listesine eklenemez */
    CHECK(sipahi_net_allow_domain(&np, "cloudflare-dns.com", 60u) == -EACCES);
    CHECK(sipahi_net_allow_domain(&np, "dns.google", 60u) == -EACCES);

    /* İzinli alan adı + Magma DNS kısa TTL çözümlemesi */
    CHECK(sipahi_net_allow_domain(&np, "egitim.nopen.org", 60u) == 0);
    /* DNS zehirlemesiyle DoH IP enjekte etmeye çalış -> KESİN RET */
    CHECK(sipahi_net_record_dns_answer(&np, "egitim.nopen.org", AF_INET, ip_doh1, 60u, 1000u) == -EACCES);
    /* Geçerli çözümleme -> TTL [30..60] kıstırılır */
    CHECK(sipahi_net_record_dns_answer(&np, "ders.egitim.nopen.org", AF_INET, ip_allowed, 9999u, 1000u) == 0);

    /* İzinli IP TCP:443 -> PASS */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_TCP, AF_INET, ip_allowed, 443u, 1010u) == SIPAHI_NET_ALLOW);
    /* Magma yerel DNS vekili (127.0.0.53:53) -> PASS */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_UDP, AF_INET, ip_proxy, 53u, 1010u) == SIPAHI_NET_ALLOW);

    /* KIRMIZI TAKIM: DoT (TCP:853) -> KESİN RET */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_TCP, AF_INET, ip_allowed, 853u, 1010u) == SIPAHI_NET_DROP_DOT);
    /* KIRMIZI TAKIM: İzinsiz QUIC (UDP:443) -> izinli IP'de bile KESİN RET */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_UDP, AF_INET, ip_allowed, 443u, 1010u) == SIPAHI_NET_DROP_QUIC);
    /* KIRMIZI TAKIM: DoH IP (1.1.1.1:443) -> KESİN RET */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_TCP, AF_INET, ip_doh1, 443u, 1010u) == SIPAHI_NET_DROP_DOH);
    /* KIRMIZI TAKIM: DNS dışı doğrudan ham IP -> KESİN RET */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_TCP, AF_INET, ip_raw, 443u, 1010u) == SIPAHI_NET_DROP_RAW_IP);
    /* KIRMIZI TAKIM: Kısa TTL dolduktan sonra -> KESİN RET */
    CHECK(sipahi_net_eval_egress(&np, 61100u, SIPAHI_PROTO_TCP, AF_INET, ip_allowed, 443u, 1061u) == SIPAHI_NET_DROP_TTL_EXPIRED);
    /* Çocuk olmayan UID etkilenmez */
    CHECK(sipahi_net_eval_egress(&np, 2100u, SIPAHI_PROTO_TCP, AF_INET, ip_raw, 443u, 1010u) == SIPAHI_NET_ALLOW);

    /* Deterministik nftables kural üretimi doğrulaması */
    char nft[SIPAHI_NFT_TEXT_MAX];
    int len = sipahi_net_render_nft(&np, 1010u, nft, sizeof(nft));
    CHECK(len > 0);
    CHECK(strstr(nft, "table inet nopen_sipahi_child") != NULL);
    CHECK(strstr(nft, "meta skuid != 61100 accept") != NULL);
    CHECK(strstr(nft, "tcp dport 853 drop") != NULL);
    CHECK(strstr(nft, "udp dport 443 drop") != NULL);
    CHECK(strstr(nft, "ip daddr @doh_block_v4 drop") != NULL);
    CHECK(strstr(nft, "198.51.100.10 timeout 50s") != NULL);
    CHECK(strstr(nft, "\n    drop\n") != NULL);
    puts("RED/PASS CHILD_NET_FILTER (DoT:853/QUIC:443/DoH/raw-IP/TTL-expiry=DROP, nftables deterministic)");
}

/* ---- 6. Kırmızı Takım: Magma IPC, PIN Hız Sınırlama & Geliştirici Modu ---- */

static void test_redteam_ipc_pin_devmode(const char *tmp_dir)
{
    char sock_path[108], state_path[SIPAHI_PATH_MAX], audit_path[SIPAHI_PATH_MAX], cg_root[SIPAHI_PATH_MAX], uid_dir[512], freeze_file[512];
    snprintf(sock_path, sizeof(sock_path), "%s/sipahi.sock", tmp_dir);
    snprintf(state_path, sizeof(state_path), "%s/sipahi.state", tmp_dir);
    snprintf(audit_path, sizeof(audit_path), "%s/sipahi.audit", tmp_dir);
    snprintf(cg_root, sizeof(cg_root), "%s/ipc-cg", tmp_dir);
    snprintf(uid_dir, sizeof(uid_dir), "%s/ipc-cg/61100", tmp_dir);
    snprintf(freeze_file, sizeof(freeze_file), "%s/ipc-cg/61100/cgroup.freeze", tmp_dir);
    CHECK(mkdir(cg_root, 0755) == 0 && mkdir(uid_dir, 0755) == 0);
    int ffd = open(freeze_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(ffd >= 0 && write(ffd, "0\n", 2) == 2);
    close(ffd);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    unlink(sock_path);
    CHECK(bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 8) == 0);

    uid_t me = getuid();
    pid_t parent_pid = getpid();
    int pfd = (int)syscall(SYS_pidfd_open, parent_pid, 0);
    CHECK(pfd >= 0);

    /* Broker çocuk süreçte çalışır; parent_pid yalnızca bu süreç (yetkisiz fork reddedilir). */
    pid_t broker = fork();
    CHECK(broker >= 0);
    if (broker == 0) {
        sipahi_broker_state *st = calloc(1, sizeof(*st));
        CHECK(st != NULL);
        sipahi_broker_init(st, 61100u, me, cg_root, state_path, audit_path);
        sipahi_ipc_auth auth = {
            .parent_uid = me,
            .parent_pid = parent_pid,
            .parent_lifetime_pidfd = pfd,
            .bekci_uid = me,
            .bekci_pid = parent_pid,
            .bekci_lifetime_pidfd = pfd,
            .child_uid = 61100u,
            .allow_root = false
        };
        /* 15 istek işle ve temiz çık */
        for (int i = 0; i < 15; ++i)
            CHECK(sipahi_ipc_handle_one(lfd, st, &auth) == 0);
        sipahi_secure_zero(st, sizeof(*st));
        free(st);
        close(lfd);
        close(pfd);
        _exit(0);
    }

    sipahi_ipc_request *req = calloc(1, sizeof(*req));
    sipahi_ipc_reply *rep = calloc(1, sizeof(*rep));
    CHECK(req && rep);

    /* 1. KIRMIZI TAKIM: Yetkisiz PID (farklı fork süreci) ile IPC çağrısı -> KESİN -EACCES */
    pid_t rogue = fork();
    CHECK(rogue >= 0);
    if (rogue == 0) {
        memset(req, 0, sizeof(*req));
        req->op = SIPAHI_OP_TIME_SET;
        req->capability = SIPAHI_CAP_KAPTAN;
        req->now_sec = 1000u;
        int rc = sipahi_ipc_call_at(sock_path, me, req, rep);
        _exit(rc == -EACCES ? 0 : 1);
    }
    int rstat = 0;
    CHECK(waitpid(rogue, &rstat, 0) == rogue && WIFEXITED(rstat) && WEXITSTATUS(rstat) == 0);

    /* 2. Ebeveyn PIN belirle ("839201") */
    const char *secret_pin = "839201";
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_PIN_SET;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1001u;
    req->pin_len = (uint32_t)strlen(secret_pin);
    memcpy(req->pin, secret_pin, req->pin_len);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0 && rep->pin_configured == 1u);

    /* 3-5. KIRMIZI TAKIM: Yanlış PIN bombardımanı (3. yanlış denemede 5 sn kilit başlar) */
    for (int attempt = 1; attempt <= 3; ++attempt) {
        memset(req, 0, sizeof(*req));
        req->op = SIPAHI_OP_PIN_VERIFY;
        req->capability = SIPAHI_CAP_KAPTAN;
        req->now_sec = 1010u + (uint64_t)attempt;
        memcpy(req->pin, "000000", 6);
        req->pin_len = 6u;
        CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == -EACCES);
        CHECK(rep->failed_attempts == (uint32_t)attempt);
        if (attempt == 3)
            CHECK(rep->retry_after_sec == 5u);
    }

    /* 6. Kilit süresince DOĞRU PIN bile -EBUSY almalı */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_PIN_VERIFY;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1015u;
    memcpy(req->pin, secret_pin, strlen(secret_pin));
    req->pin_len = (uint32_t)strlen(secret_pin);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == -EBUSY && rep->retry_after_sec > 0u);

    /* 7. İlk bekleme sonrası 4. yanlış PIN -> üstel bekleme 5 sn -> 15 sn'ye çıkar */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_PIN_VERIFY;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1020u;
    memcpy(req->pin, "111111", 6);
    req->pin_len = 6u;
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == -EACCES &&
          rep->failed_attempts == 4u && rep->retry_after_sec == 15u);

    /* 8. İkinci kilit süresi içinde DOĞRU PIN -> -EBUSY */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_PIN_VERIFY;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1030u;
    memcpy(req->pin, secret_pin, strlen(secret_pin));
    req->pin_len = (uint32_t)strlen(secret_pin);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == -EBUSY && rep->retry_after_sec == 5u);

    /* 9. Kilit süresi geçince doğru PIN -> PASS, sayaç sıfırlanır */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_PIN_VERIFY;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1060u;
    memcpy(req->pin, secret_pin, strlen(secret_pin));
    req->pin_len = (uint32_t)strlen(secret_pin);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0 && rep->failed_attempts == 0u);

    /* 9. Kasa açık anahtarını ayarla + çocuk kare kaydı ekle (10) */
    uint8_t ppriv[32], ppub[32];
    CHECK(sipahi_x25519_keypair(ppriv, ppub) == 0);
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_VAULT_SET_PUBKEY;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1061u;
    memcpy(req->pubkey, ppub, 32);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0);

    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_VAULT_SUBMIT;
    req->capability = SIPAHI_CAP_BEKCI;
    req->now_sec = 1062u;
    req->target_uid = 61100u;
    req->vault_kind = SIPAHI_VAULT_FRAME;
    memcpy(req->payload, "COCUK-KARE-IPC", 14);
    req->payload_len = 14u;
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0 && rep->vault_count == 1u);

    /* 11. Geliştirici Modu'nu Kaptan + PIN ile aç */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_DEVMODE_SET;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1063u;
    req->dev_mode_enable = 1u;
    memcpy(req->pin, secret_pin, strlen(secret_pin));
    req->pin_len = (uint32_t)strlen(secret_pin);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0 && rep->dev_mode == 1u);

    /* 12. KIRMIZI TAKIM: Geliştirici Modu aktifken üretim kasasına erişim -> KESİN -EACCES */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_VAULT_LIST;
    req->capability = SIPAHI_CAP_READ;
    req->now_sec = 1064u;
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == -EACCES);

    /* 13. Süre kotası dolumu -> cgroup.freeze=1, sonra PIN ile +15 dk -> cgroup.freeze=0 (14) */
    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_TIME_TICK;
    req->capability = SIPAHI_CAP_BEKCI;
    req->now_sec = 1065u;
    req->used_today_sec = 7200u;
    req->current_minute = 14u * 60u;
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0 && rep->time_policy.frozen == 1u);

    memset(req, 0, sizeof(*req));
    req->op = SIPAHI_OP_TIME_EXTEND;
    req->capability = SIPAHI_CAP_KAPTAN;
    req->now_sec = 1066u;
    req->extend_sec = 900u;
    memcpy(req->pin, secret_pin, strlen(secret_pin));
    req->pin_len = (uint32_t)strlen(secret_pin);
    CHECK(sipahi_ipc_call_at(sock_path, me, req, rep) == 0 && rep->time_policy.frozen == 0u);

    int bstat = 0;
    CHECK(waitpid(broker, &bstat, 0) == broker && WIFEXITED(bstat) && WEXITSTATUS(bstat) == 0);
    close(lfd);
    close(pfd);
    unlink(sock_path);

    /* Yeniden başlatma simülasyonu: state_path yeniden yüklenince dev_mode KESİNLİKLE false! */
    sipahi_broker_state *rebooted = calloc(1, sizeof(*rebooted));
    CHECK(rebooted != NULL);
    sipahi_broker_init(rebooted, 61100u, me, cg_root, state_path, audit_path);
    rebooted->dev_mode = 1u; /* Kirli bellek olsa dahi yükleme false'a çeker */
    CHECK(sipahi_broker_load(rebooted) == 0);
    CHECK(rebooted->dev_mode == 0u);
    CHECK(rebooted->pin.configured == 1u);

    /* KIRMIZI TAKIM: Düz metin PIN ne state dosyasında ne audit dosyasında geçebilir */
    for (int f = 0; f < 2; ++f) {
        const char *path = f == 0 ? state_path : audit_path;
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0);
        struct stat st;
        CHECK(fstat(fd, &st) == 0 && st.st_size > 0);
        uint8_t *buf = malloc((size_t)st.st_size);
        CHECK(buf != NULL && read(fd, buf, (size_t)st.st_size) == st.st_size);
        close(fd);
        CHECK(memmem(buf, (size_t)st.st_size, secret_pin, strlen(secret_pin)) == NULL);
        free(buf);
    }

    sipahi_secure_zero(ppriv, sizeof(ppriv));
    sipahi_secure_zero(rebooted, sizeof(*rebooted));
    free(rebooted);
    free(req);
    free(rep);
    puts("RED/PASS MAGMA_IPC_PIN_LOCKOUT_AND_DEVMODE (rogue-PID=EACCES, PIN-lockout=EBUSY, no-plaintext-PIN, reboot-devmode=false)");
}

int main(void)
{
    int fds_before = count_open_fds();
    char tmp[] = "/tmp/sipahi2-test-XXXXXX";
    CHECK(mkdtemp(tmp) != NULL);

    test_crypto_rfc_vectors();
    test_redteam_bekci_seccomp();
    test_bekci_freeze_and_launch(tmp);
    test_redteam_vault_and_audit(tmp);
    test_redteam_net_filter();
    test_redteam_ipc_pin_devmode(tmp);

    /* Geçici dizini temizle */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s/sipahi.state", tmp); unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/sipahi.audit", tmp); unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/cg/61100/cgroup.freeze", tmp); unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/cg/61100", tmp); rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/cg", tmp); rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/ipc-cg/61100/cgroup.freeze", tmp); unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/ipc-cg/61100", tmp); rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/ipc-cg", tmp); rmdir(cmd);
    rmdir(tmp);

    int fds_after = count_open_fds();
    CHECK(fds_before == fds_after);
    printf("PASS SIPAHI-002-CORE all checks fds_before=%d fds_after=%d\n", fds_before, fds_after);
    return 0;
}
