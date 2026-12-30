#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/perm.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s (errno=%d %s)\n", __FILE__, __LINE__, #cond, errno, strerror(errno)); \
        _exit(1); \
    } \
} while (0)

static unsigned open_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    assert(dir != NULL);
    unsigned count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)))
        if (entry->d_name[0] != '.')
            ++count;
    closedir(dir);
    return count;
}

static void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(fd >= 0);
    size_t len = strlen(text);
    assert(write(fd, text, len) == (ssize_t)len);
    close(fd);
}

static void read_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1);
    assert(n >= 0);
    buf[n] = 0;
    close(fd);
}

static void wait_ok(pid_t child)
{
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* ---- 1. Politika motoru, grup şablonları, kalıcılık ve Kaptan kurtarma ---- */

static void test_policy_and_persistence(const char *base)
{
    char data_root[256], conf_path[300];
    snprintf(data_root, sizeof(data_root), "%s/nopen-data", base);
    assert(mkdir(data_root, 0700) == 0);
    snprintf(conf_path, sizeof(conf_path), "%s/izinler.conf", data_root);

    /* 8 izin bitinin metin dönüşümü. */
    char formatted[128];
    assert(magma_perm_format_mask(PERM_TUMU, formatted, sizeof(formatted)) > 0);
    assert(!strcmp(formatted, "gir,listele,oku,satir_ekle,degistir,dizin_ac,dosya_ac,mudahale"));
    uint32_t parsed = 0;
    assert(magma_perm_parse_mask(formatted, &parsed) == 0 && parsed == PERM_TUMU);
    assert(magma_perm_parse_mask("gir,satir_ekle", &parsed) == 0 && parsed == (PERM_GIR | PERM_SATIR_EKLE));
    assert(magma_perm_parse_mask("yok", &parsed) == 0 && parsed == PERM_YOK);
    assert(magma_perm_parse_mask("gecersiz_izin", &parsed) == -EINVAL);

    magma_perm_store store;
    magma_perm_store_init(&store, data_root);
    assert(store.group_count == 4);

    /* Varsayılan Ret (Default-Deny): tanınmayan uygulama veya kuralsız yol -> PERM_YOK. */
    assert(magma_perm_effective(&store, "bilinmeyen-app", "Kullanicilar/user-2100/Belgeler", PERM_TUMU) == PERM_YOK);

    /* Özel gruplar (Oyunlar, Gelistirme, Ofis) oluşturma ve silme. */
    assert(magma_perm_group_set_rule(&store, "Oyunlar", "Kullanicilar/user-2100/Belgeler",
                                     PERM_GIR | PERM_OKU) == 0);
    assert(magma_perm_group_set_rule(&store, "Gelistirme", "Kullanicilar/user-2100",
                                     PERM_GIR | PERM_LISTELE | PERM_OKU | PERM_DEGISTIR | PERM_DIZIN_AC | PERM_DOSYA_AC) == 0);
    assert(magma_perm_group_set_rule(&store, "Ofis", "Kullanicilar/user-2100/Belgeler",
                                     PERM_GIR | PERM_LISTELE | PERM_OKU | PERM_SATIR_EKLE) == 0);
    assert(magma_perm_group_delete(&store, "Ofis") == 0);
    /* Yerleşik gruplar silinemez. */
    assert(magma_perm_group_delete(&store, "Kaptan") == -EPERM);
    assert(magma_perm_group_delete(&store, "Standart") == -EPERM);
    assert(magma_perm_group_delete(&store, "Cocuk") == -EPERM);
    assert(magma_perm_group_delete(&store, "Misafir") == -EPERM);

    /* Etkin izin formülü: uygulama_istegi ∩ (grup_izni ∪ uygulama_ozel_onayi). */
    assert(magma_perm_app_set_group(&store, "oyun-motoru", "Oyunlar") == 0);
    assert(magma_perm_app_set_override(&store, "oyun-motoru", "Kullanicilar/user-2100/Belgeler/kayit.log",
                                       PERM_SATIR_EKLE) == 0);
    /* Grup: gir|oku, Özel onay: satir_ekle, İstek: oku|satir_ekle|mudahale => oku|satir_ekle. */
    uint32_t eff = magma_perm_effective(&store, "oyun-motoru",
                                        "Kullanicilar/user-2100/Belgeler/kayit.log",
                                        PERM_OKU | PERM_SATIR_EKLE | PERM_MUDAHALE);
    assert(eff == (PERM_OKU | PERM_SATIR_EKLE));
    /* İstek yalnızca oku ise satir_ekle dahil edilmez (kesişim). */
    eff = magma_perm_effective(&store, "oyun-motoru",
                               "Kullanicilar/user-2100/Belgeler/kayit.log", PERM_OKU);
    assert(eff == PERM_OKU);
    /* Mutlak NOPEN_DATA yoluyla da aynı göreli grup kuralları eşleşir. */
    char abs_target[300];
    snprintf(abs_target, sizeof(abs_target), "%s/Kullanicilar/user-2100/Belgeler/kayit.log", data_root);
    eff = magma_perm_effective(&store, "oyun-motoru", abs_target, PERM_OKU | PERM_SATIR_EKLE | PERM_MUDAHALE);
    assert(eff == (PERM_OKU | PERM_SATIR_EKLE));

    /* Atomik kalıcı saklama ve yeniden okuma. */
    assert(magma_perm_store_save(&store, conf_path) == 0);
    char raw[4096];
    read_file(conf_path, raw, sizeof(raw));
    assert(strstr(raw, "grup=Oyunlar|ozel|Kullanicilar/user-2100/Belgeler|gir,oku") != NULL);
    assert(strstr(raw, "uygulama=oyun-motoru|Oyunlar") != NULL);

    magma_perm_store loaded;
    magma_perm_store_init(&loaded, data_root);
    assert(magma_perm_store_load(&loaded, conf_path) == 0);
    assert(magma_perm_effective(&loaded, "oyun-motoru", abs_target,
                                PERM_OKU | PERM_SATIR_EKLE | PERM_MUDAHALE) == (PERM_OKU | PERM_SATIR_EKLE));

    /* Kaptan kurtarma testi: hiçbir kısıtlayıcı kural veya bozulmuş dosya Kaptan'ı kilitleyemez. */
    assert(magma_perm_group_set_rule(&loaded, "Kaptan", data_root, PERM_OKU) == -EPERM);
    assert(magma_perm_group_set_rule(&loaded, "Kaptan", "/", PERM_YOK) == -EPERM);
    write_file(conf_path,
               "surum=1\n"
               "kok=/Kabuk\n"
               "grup=Kaptan|yerlesik|/|yok\n"
               "grup=Misafir|yerlesik|Ortak|oku\n");
    magma_perm_store recovered;
    magma_perm_store_init(&recovered, data_root);
    assert(magma_perm_store_load(&recovered, conf_path) == 0);
    assert(magma_perm_app_set_group(&recovered, "kaptan-oturum", "Kaptan") == 0);
    assert(magma_perm_effective(&recovered, "kaptan-oturum", abs_target, PERM_TUMU) == PERM_TUMU);
    assert(magma_perm_effective(&recovered, "Kaptan", data_root, PERM_TUMU) == PERM_TUMU);
    puts("PASS policy: 8 permissions, Default-Deny, group templates, atomic persistence and Kaptan recovery");
}

/* ---- 2. Gerçek süreçlerle çekirdek zorlaması (Landlock + O_APPEND + seccomp) ---- */

static void test_append_only_kernel(const char *base, int landlock_abi, bool require_landlock)
{
    char dir[128], log_path[200];
    assert(snprintf(dir, sizeof(dir), "%s/append-box", base) < (int)sizeof(dir));
    assert(mkdir(dir, 0700) == 0);
    assert(snprintf(log_path, sizeof(log_path), "%s/gunluk.log", dir) < (int)sizeof(log_path));
    write_file(log_path, "ilk-satir\n");

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);

    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(sv[0]);
        char tag = 0;
        int fd = -1;
        CHECK(magma_perm_recv_fd(sv[1], &tag, 1, &fd) == 0 && tag == 'A' && fd >= 0);
        close(sv[1]);

        /* Yalnızca satir_ekle: Landlock'ta WRITE_FILE yok + seccomp ftruncate/F_SETFL engeli. */
        magma_perm_rule rules[1] = {{.mask = PERM_SATIR_EKLE}};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", log_path);
        magma_perm_enforce_opts opts = {.require_landlock = require_landlock, .install_append_seccomp = true};
        int rc = magma_perm_apply_landlock(rules, 1, &opts);
        if (landlock_abi >= 1)
            CHECK(rc >= 1);
        else
            CHECK(!require_landlock);

        /* 1) Normal sona ekleme -> BAŞARILI */
        CHECK(write(fd, "ikinci-satir\n", 13) == 13);

        /* 2) lseek(0) + write -> çekirdek O_APPEND yüzünden mevcut veriyi bozamaz, sona ekler */
        CHECK(lseek(fd, 0, SEEK_SET) == 0);
        CHECK(write(fd, "ucuncu-satir\n", 13) == 13);

        /* 3) ftruncate(0) -> seccomp-bpf kesin EACCES */
        errno = 0;
        CHECK(ftruncate(fd, 0) < 0 && errno == EACCES);

        /* 4) fcntl(F_SETFL) ile O_APPEND kaldırma -> seccomp-bpf kesin EACCES */
        int fl = fcntl(fd, F_GETFL);
        CHECK(fl >= 0 && (fl & O_APPEND));
        errno = 0;
        CHECK(fcntl(fd, F_SETFL, fl & ~O_APPEND) < 0 && errno == EACCES);

        /* 5) Landlock aktifse doğrudan O_WRONLY | O_TRUNC ile açma -> EACCES */
        if (landlock_abi >= 1) {
            errno = 0;
            int direct = open(log_path, O_WRONLY | O_TRUNC | O_CLOEXEC);
            CHECK(direct < 0 && errno == EACCES);
        }

        close(fd);
        _exit(0);
    }

    close(sv[1]);
    /* Ebeveyn (Magma) O_WRONLY | O_APPEND | O_NOFOLLOW ile açıp SCM_RIGHTS ile verir. */
    int append_fd = magma_perm_open_append_fd(dir, "gunluk.log");
    assert(append_fd >= 0);
    char tag = 'A';
    assert(magma_perm_send_fd(sv[0], &tag, 1, append_fd) == 0);
    close(append_fd);
    close(sv[0]);
    wait_ok(child);

    char content[256];
    read_file(log_path, content, sizeof(content));
    assert(!strcmp(content, "ilk-satir\nikinci-satir\nucuncu-satir\n"));
    printf("PASS kernel satir_ekle: O_APPEND SCM_RIGHTS + seccomp(ftruncate=-EACCES, F_SETFL~O_APPEND=-EACCES, lseek(0) preserved original bytes) landlock_abi=%d\n",
           landlock_abi);
}

static void test_landlock_matrix(const char *base, int landlock_abi, bool require_landlock)
{
    if (landlock_abi < 1) {
        assert(!require_landlock);
        printf("INFO kernel Landlock unavailable on host (abi=%d); skipping Landlock LSM assertions (verified in live QEMU)\n",
               landlock_abi);
        return;
    }

    char root[128], p1[200], p2[240], p3[240], p4[240];
    assert(snprintf(root, sizeof(root), "%s/ll", base) < (int)sizeof(root));
    assert(mkdir(root, 0700) == 0);

    /* A) Yalnız gir + oku: bilinen alt dosyayı okuyabilir, üst klasörü listeleyemez (EACCES). */
    snprintf(p1, sizeof(p1), "%s/gizli", root);
    snprintf(p2, sizeof(p2), "%s/gizli/veri.txt", root);
    assert(mkdir(p1, 0700) == 0);
    write_file(p2, "merhaba-gir-oku\n");
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        magma_perm_rule rules[2] = {0};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", p1);
        rules[0].mask = PERM_GIR;
        snprintf(rules[1].path, sizeof(rules[1].path), "%s", p2);
        rules[1].mask = PERM_OKU;
        magma_perm_enforce_opts opts = {.require_landlock = true};
        CHECK(magma_perm_apply_landlock(rules, 2, &opts) >= 1);

        int fd = open(p2, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0);
        char buf[64] = {0};
        CHECK(read(fd, buf, sizeof(buf) - 1) > 0 && !strcmp(buf, "merhaba-gir-oku\n"));
        close(fd);

        errno = 0;
        DIR *d = opendir(p1);
        CHECK(d == NULL && errno == EACCES);
        _exit(0);
    }
    wait_ok(child);
    puts("PASS Landlock gir+oku: known child read=PASS, parent readdir=-EACCES");

    /* B) Yalnız listele: dizini listeleyebilir, dosya içeriğini okuyamaz (EACCES). */
    child = fork();
    assert(child >= 0);
    if (!child) {
        magma_perm_rule rules[1] = {0};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", p1);
        rules[0].mask = PERM_LISTELE;
        magma_perm_enforce_opts opts = {.require_landlock = true};
        CHECK(magma_perm_apply_landlock(rules, 1, &opts) >= 1);

        DIR *d = opendir(p1);
        CHECK(d != NULL);
        bool saw_veri = false;
        struct dirent *de;
        while ((de = readdir(d)))
            if (!strcmp(de->d_name, "veri.txt"))
                saw_veri = true;
        closedir(d);
        CHECK(saw_veri);

        errno = 0;
        int fd = open(p2, O_RDONLY | O_CLOEXEC);
        CHECK(fd < 0 && errno == EACCES);
        _exit(0);
    }
    wait_ok(child);
    puts("PASS Landlock listele: readdir=PASS, file read=-EACCES");

    /* C) Yalnız dizin_ac: mkdir PASS, dosya_ac=-EACCES, mudahale(unlink/rename)=-EACCES. */
    snprintf(p1, sizeof(p1), "%s/alan", root);
    snprintf(p2, sizeof(p2), "%s/alan/varolan.txt", root);
    snprintf(p3, sizeof(p3), "%s/alan/yeni-klasor", root);
    snprintf(p4, sizeof(p4), "%s/alan/yasak.txt", root);
    assert(mkdir(p1, 0700) == 0);
    write_file(p2, "korunur\n");
    child = fork();
    assert(child >= 0);
    if (!child) {
        magma_perm_rule rules[1] = {0};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", p1);
        rules[0].mask = PERM_DIZIN_AC;
        magma_perm_enforce_opts opts = {.require_landlock = true};
        CHECK(magma_perm_apply_landlock(rules, 1, &opts) >= 1);

        CHECK(mkdir(p3, 0700) == 0);
        errno = 0;
        CHECK(open(p4, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600) < 0 && errno == EACCES);
        errno = 0;
        CHECK(unlink(p2) < 0 && errno == EACCES);
        errno = 0;
        CHECK(rename(p2, p4) < 0 && errno == EACCES);
        _exit(0);
    }
    wait_ok(child);
    puts("PASS Landlock dizin_ac: mkdir=PASS, dosya_ac=-EACCES, mudahale=-EACCES");

    /* D) Yalnız dosya_ac: yeni dosya açma PASS, mkdir=-EACCES, mudahale=-EACCES. */
    snprintf(p3, sizeof(p3), "%s/alan/yeni-dosya.txt", root);
    snprintf(p4, sizeof(p4), "%s/alan/yasak-klasor", root);
    child = fork();
    assert(child >= 0);
    if (!child) {
        magma_perm_rule rules[1] = {0};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", p1);
        rules[0].mask = PERM_DOSYA_AC;
        magma_perm_enforce_opts opts = {.require_landlock = true};
        CHECK(magma_perm_apply_landlock(rules, 1, &opts) >= 1);

        int fd = open(p3, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        CHECK(write(fd, "ok\n", 3) == 3);
        close(fd);
        errno = 0;
        CHECK(mkdir(p4, 0700) < 0 && errno == EACCES);
        errno = 0;
        CHECK(unlink(p2) < 0 && errno == EACCES);
        _exit(0);
    }
    wait_ok(child);
    puts("PASS Landlock dosya_ac: O_CREAT=PASS, dizin_ac=-EACCES, mudahale=-EACCES");

    /* E) Yalnız degistir: mevcut dosyayı düzenle & kısalt PASS, mudahale(unlink/rename)=-EACCES. */
    snprintf(p4, sizeof(p4), "%s/alan/tasinamaz.txt", root);
    child = fork();
    assert(child >= 0);
    if (!child) {
        magma_perm_rule rules[1] = {0};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", p1);
        rules[0].mask = PERM_DEGISTIR;
        magma_perm_enforce_opts opts = {.require_landlock = true};
        CHECK(magma_perm_apply_landlock(rules, 1, &opts) >= 1);

        int fd = open(p2, O_WRONLY | O_TRUNC | O_CLOEXEC);
        CHECK(fd >= 0);
        CHECK(write(fd, "duzenlendi\n", 11) == 11);
        CHECK(ftruncate(fd, 5) == 0);
        close(fd);
        errno = 0;
        CHECK(unlink(p2) < 0 && errno == EACCES);
        errno = 0;
        CHECK(rename(p2, p4) < 0 && errno == EACCES);
        _exit(0);
    }
    wait_ok(child);
    char edited[32];
    read_file(p2, edited, sizeof(edited));
    assert(!strcmp(edited, "duzen"));
    puts("PASS Landlock degistir: write+truncate=PASS, unlink=-EACCES, rename=-EACCES");

    /* F) Yalnız mudahale: rename/unlink/rmdir PASS, dosya okuma=-EACCES. */
    snprintf(p1, sizeof(p1), "%s/mudahale", root);
    snprintf(p2, sizeof(p2), "%s/mudahale/eski.txt", root);
    snprintf(p3, sizeof(p3), "%s/mudahale/yeni.txt", root);
    snprintf(p4, sizeof(p4), "%s/mudahale/bos-dizin", root);
    char keep[320];
    snprintf(keep, sizeof(keep), "%s/mudahale/korumali.txt", root);
    assert(mkdir(p1, 0700) == 0 && mkdir(p4, 0700) == 0);
    write_file(p2, "silinecek\n");
    write_file(keep, "okunamaz\n");
    child = fork();
    assert(child >= 0);
    if (!child) {
        magma_perm_rule rules[1] = {0};
        snprintf(rules[0].path, sizeof(rules[0].path), "%s", p1);
        rules[0].mask = PERM_MUDAHALE;
        magma_perm_enforce_opts opts = {.require_landlock = true};
        CHECK(magma_perm_apply_landlock(rules, 1, &opts) >= 1);

        CHECK(rename(p2, p3) == 0);
        CHECK(unlink(p3) == 0);
        CHECK(rmdir(p4) == 0);
        errno = 0;
        CHECK(open(keep, O_RDONLY | O_CLOEXEC) < 0 && errno == EACCES);
        _exit(0);
    }
    wait_ok(child);
    puts("PASS Landlock mudahale: rename/unlink/rmdir=PASS, file read=-EACCES");
}

/* ---- 3. Yarışsız /run/nopenium/perm IPC + Canlı Denetim Günlüğü ----------- */

static void test_ipc_and_audit(const char *base)
{
    char sock_path[100], data_root[256], save_path[300], log_file[320];
    snprintf(sock_path, sizeof(sock_path), "%s/perm.sock", base);
    snprintf(data_root, sizeof(data_root), "%s/ipc-data", base);
    snprintf(save_path, sizeof(save_path), "%s/izinler.conf", data_root);
    assert(mkdir(data_root, 0700) == 0);
    snprintf(log_file, sizeof(log_file), "%s/kayit.log", data_root);
    write_file(log_file, "baslangic\n");

    int listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(listen_fd >= 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    assert(strlen(sock_path) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
    unlink(sock_path);
    assert(bind(listen_fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(listen_fd, 8) == 0);

    uid_t me = geteuid();
    pid_t kaptan_pid = getpid();
    int self_pidfd = (int)syscall(SYS_pidfd_open, kaptan_pid, 0);
    assert(self_pidfd >= 0);

    int ready[2];
    assert(pipe(ready) == 0);
    pid_t srv = fork();
    assert(srv >= 0);
    if (!srv) {
        close(ready[0]);
        magma_perm_store store;
        magma_perm_store_init(&store, data_root);
        magma_perm_auth auth = {
            .ui_uid = me,
            .ui_pid = kaptan_pid,
            .ui_lifetime_pidfd = self_pidfd,
            .kaptan_uid = me,
            .kaptan_pid = kaptan_pid,
            .kaptan_lifetime_pidfd = self_pidfd,
            .allow_root = false,
            .grant_os_us = true
        };
        char ok = '1';
        CHECK(write(ready[1], &ok, 1) == 1);
        close(ready[1]);
        /* 8 istemci çağrısına hizmet verip temizce çık. */
        for (int i = 0; i < 8; ++i)
            CHECK(magma_perm_server_handle_one(listen_fd, &store, &auth, save_path) == 0);
        close(listen_fd);
        close(self_pidfd);
        _exit(0);
    }
    close(listen_fd);
    close(self_pidfd);
    close(ready[1]);
    char ok = 0;
    assert(read(ready[0], &ok, 1) == 1 && ok == '1');
    close(ready[0]);

    /* 1) Yetkisiz PID ile kural değiştirme -> kesin -EACCES + denetim günlüğüne kayıt */
    pid_t rogue = fork();
    assert(rogue >= 0);
    if (!rogue) {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_GROUP_SET_RULE,
            .capability = MAGMA_PERM_CAP_KAPTAN,
            .mask = PERM_TUMU,
            .group = "Oyunlar",
            .app = "saldirgan-app",
            .path = "Kullanicilar/user-2100"
        };
        magma_perm_reply rep = {0};
        int rc = magma_perm_call_at(sock_path, me, &req, &rep, NULL);
        CHECK(rc == -EACCES && rep.error == -EACCES);
        _exit(0);
    }
    wait_ok(rogue);

    /* 2) Yetkisiz capability ile kural değiştirme -> kesin -EACCES + denetim günlüğü */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_GROUP_SET_RULE,
            .capability = MAGMA_PERM_CAP_READ,
            .mask = PERM_TUMU,
            .group = "Oyunlar",
            .app = "eksik-yetki",
            .path = "Ortak"
        };
        magma_perm_reply rep = {0};
        assert(magma_perm_call_at(sock_path, me, &req, &rep, NULL) == -EACCES);
    }

    /* 3) Yetkili Kaptan: özel grup oluşturma (Oyunlar) + satir_ekle kuralı */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_GROUP_SET_RULE,
            .capability = MAGMA_PERM_CAP_KAPTAN,
            .mask = PERM_GIR | PERM_SATIR_EKLE,
            .group = "Oyunlar",
            .path = "kayit.log"
        };
        magma_perm_reply rep = {0};
        assert(magma_perm_call_at(sock_path, me, &req, &rep, NULL) == 0);
        assert(rep.group_count == 5);
    }

    /* 4) Yetkili Kaptan: uygulamayı Oyunlar grubuna bağla */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_APP_SET_GROUP,
            .capability = MAGMA_PERM_CAP_KAPTAN,
            .group = "Oyunlar",
            .app = "gunluk-yazici"
        };
        magma_perm_reply rep = {0};
        assert(magma_perm_call_at(sock_path, me, &req, &rep, NULL) == 0);
    }

    /* 5) Yetkili Kaptan'ın Kaptan grubunu kısıtlama girişimi -> -EPERM */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_GROUP_SET_RULE,
            .capability = MAGMA_PERM_CAP_KAPTAN,
            .mask = PERM_OKU,
            .group = "Kaptan",
            .path = "/"
        };
        magma_perm_reply rep = {0};
        assert(magma_perm_call_at(sock_path, me, &req, &rep, NULL) == -EPERM);
    }

    /* 6) OPEN_APPEND_FD (SCM_RIGHTS): izinli uygulama gerçek O_APPEND FD alır ve sona yazar */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_OPEN_APPEND_FD,
            .capability = MAGMA_PERM_CAP_READ,
            .app = "gunluk-yazici",
            .path = "kayit.log"
        };
        magma_perm_reply rep = {0};
        int afd = -1;
        assert(magma_perm_call_at(sock_path, me, &req, &rep, &afd) == 0 && afd >= 0);
        int fl = fcntl(afd, F_GETFL);
        assert(fl >= 0 && (fl & O_APPEND));
        assert(write(afd, "ipc-eklendi\n", 12) == 12);
        close(afd);
        char content[128];
        read_file(log_file, content, sizeof(content));
        assert(!strcmp(content, "baslangic\nipc-eklendi\n"));
    }

    /* 7) OPEN_APPEND_FD negatif: izinsiz uygulama -> -EACCES, FD yok, denetim günlüğüne kayıt */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_OPEN_APPEND_FD,
            .capability = MAGMA_PERM_CAP_READ,
            .app = "izinsiz-app",
            .path = "kayit.log"
        };
        magma_perm_reply rep = {0};
        int afd = -1;
        assert(magma_perm_call_at(sock_path, me, &req, &rep, &afd) == -EACCES && afd == -1);
    }

    /* 8) Canlı denetim günlüğünü oku: 3 reddedilen erişim kaydedilmiş olmalı */
    {
        magma_perm_request req = {
            .version = MAGMA_PERM_IPC_VERSION,
            .op = MAGMA_PERM_OP_GET_AUDIT,
            .capability = MAGMA_PERM_CAP_READ
        };
        magma_perm_reply rep = {0};
        assert(magma_perm_call_at(sock_path, me, &req, &rep, NULL) == 0);
        assert(rep.audit_count == 3);
        assert(!strcmp(rep.audit[0].app, "saldirgan-app") && rep.audit[0].error == -EACCES && rep.audit[0].timestamp > 0);
        assert(!strcmp(rep.audit[1].app, "eksik-yetki") && rep.audit[1].error == -EACCES);
        assert(!strcmp(rep.audit[2].app, "izinsiz-app") && rep.audit[2].requested_mask == PERM_SATIR_EKLE);
    }

    wait_ok(srv);
    unlink(sock_path);
    puts("PASS IPC /run/nopenium/perm: SO_PEERCRED+SO_PEERPIDFD unauthorized=-EACCES, Kaptan mutation, SCM_RIGHTS O_APPEND, live audit log=3");
}

int main(int argc, char **argv)
{
    bool require_landlock = false;
    for (int i = 1; i < argc; ++i)
        if (!strcmp(argv[i], "--require-landlock"))
            require_landlock = true;

    unsigned fds_before = open_fds();
    int abi = magma_perm_landlock_abi();
    printf("INFO SIPAHI-PERM-001 landlock_abi=%d require_landlock=%d\n", abi, require_landlock ? 1 : 0);
    if (require_landlock)
        assert(abi >= 1);

    char base[] = "/tmp/nopen-perm-XXXXXX";
    assert(mkdtemp(base) != NULL);

    test_policy_and_persistence(base);
    test_append_only_kernel(base, abi, require_landlock);
    test_landlock_matrix(base, abi, require_landlock);
    test_ipc_and_audit(base);

    char cleanup[256];
    snprintf(cleanup, sizeof(cleanup), "rm -rf '%s'", base);
    assert(system(cleanup) == 0);

    unsigned fds_after = open_fds();
    assert(fds_before == fds_after);
    printf("PASS SIPAHI-PERM-001 complete (landlock_abi=%d fds_before=%u fds_after=%u)\n",
           abi, fds_before, fds_after);
    return 0;
}
