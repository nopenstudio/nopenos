#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sipahi.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BEKCI_DEFAULT_CGROUP_ROOT "/sys/fs/cgroup/MagmaApps"

#if defined(__x86_64__)
#define BEKCI_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define BEKCI_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

/* ---- 1. Sıkı Beyaz-Liste seccomp-bpf + Boş CLONE_NEWNET ------------------- */

int bekci_install_seccomp_whitelist(void)
{
#ifndef BEKCI_AUDIT_ARCH
    return -EOPNOTSUPP;
#else
#define BEKCI_LOAD_W(field) \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, field))
#define BEKCI_ALLOW_RET BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define BEKCI_DENY_EPERM BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
#define BEKCI_ALLOW_SYS(name) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), BEKCI_ALLOW_RET

    /* Katı beyaz-liste: yalnızca önceden açılmış IPC FD üzerinde çalışan Bekçi
     * gözetmeninin ihtiyaç duyduğu asgari sistem çağrıları açıkça izinlenir.
     * execve, execveat, fork/vfork/clone/clone3, memfd_create, io_uring_setup,
     * socket/connect/openat ve PROT_EXEC içeren mmap/mprotect kesin reddedilir. */
    static const struct sock_filter filter_code[] = {
        /* Mimari doğrulaması (uyuşmazsa süreci anında sonlandır). */
        BEKCI_LOAD_W(arch),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, BEKCI_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        /* Sistem çağrısı numarasını yükle. */
        BEKCI_LOAD_W(nr),
#ifdef __x86_64__
        /* x32 ABI baypasını engelle. */
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000u, 0, 1),
        BEKCI_DENY_EPERM,
#endif

        /* Temel mevcut-FD G/Ç ve yerel IPC soket çağrıları. */
        BEKCI_ALLOW_SYS(read),
        BEKCI_ALLOW_SYS(write),
        BEKCI_ALLOW_SYS(readv),
        BEKCI_ALLOW_SYS(writev),
        BEKCI_ALLOW_SYS(close),
        BEKCI_ALLOW_SYS(fstat),
        BEKCI_ALLOW_SYS(newfstatat),
        BEKCI_ALLOW_SYS(lseek),
#ifdef SYS_poll
        BEKCI_ALLOW_SYS(poll),
#endif
        BEKCI_ALLOW_SYS(ppoll),
        BEKCI_ALLOW_SYS(recvmsg),
        BEKCI_ALLOW_SYS(sendmsg),
        BEKCI_ALLOW_SYS(recvfrom),
        BEKCI_ALLOW_SYS(sendto),

        /* Zaman, uyku ve kilit senkronizasyonu. */
        BEKCI_ALLOW_SYS(clock_gettime),
        BEKCI_ALLOW_SYS(clock_nanosleep),
#ifdef SYS_nanosleep
        BEKCI_ALLOW_SYS(nanosleep),
#endif
        BEKCI_ALLOW_SYS(futex),

        /* Kimlik ve çekirdek rastgelelik. */
        BEKCI_ALLOW_SYS(getpid),
        BEKCI_ALLOW_SYS(gettid),
        BEKCI_ALLOW_SYS(getuid),
        BEKCI_ALLOW_SYS(geteuid),
        BEKCI_ALLOW_SYS(getgid),
        BEKCI_ALLOW_SYS(getegid),
        BEKCI_ALLOW_SYS(getrandom),

        /* Yürütülemeyen bellek yönetimi ve sinyal/çıkış. */
        BEKCI_ALLOW_SYS(brk),
        BEKCI_ALLOW_SYS(munmap),
        BEKCI_ALLOW_SYS(madvise),
        BEKCI_ALLOW_SYS(rt_sigreturn),
        BEKCI_ALLOW_SYS(rt_sigaction),
        BEKCI_ALLOW_SYS(rt_sigprocmask),
        BEKCI_ALLOW_SYS(restart_syscall),
        BEKCI_ALLOW_SYS(exit),
        BEKCI_ALLOW_SYS(exit_group),

        /* mmap / mprotect: PROT_EXEC (args[2] & PROT_EXEC) KESİN RET! */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 0, 4),
        BEKCI_LOAD_W(args[2]),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 0, 1),
        BEKCI_DENY_EPERM,
        BEKCI_ALLOW_RET,

        /* fcntl: yalnızca salt-okunur F_GETFD / F_GETFL izinli. */
        BEKCI_LOAD_W(nr),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fcntl, 0, 4),
        BEKCI_LOAD_W(args[1]),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)F_GETFD, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)F_GETFL, 0, 1),
        BEKCI_ALLOW_RET,

        /* Varsayılan kural (beyaz-liste dışı her şey): KESİN RET (EPERM). */
        BEKCI_DENY_EPERM
    };
#undef BEKCI_ALLOW_SYS
#undef BEKCI_DENY_EPERM
#undef BEKCI_ALLOW_RET
#undef BEKCI_LOAD_W

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter_code) / sizeof(filter_code[0])),
        .filter = (struct sock_filter *)filter_code
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0)
        return -errno;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
        return -errno;
    return 0;
#endif
}

int bekci_enter_netns_isolated(void)
{
    /* Boş ağ ad alanı: hiçbir arayüz etkinleştirilmez, dış ağa fiziksel kapalıdır. */
    if (unshare(CLONE_NEWNET) < 0)
        return -errno;
    return 0;
}

int bekci_enter_sandbox(void)
{
    int rc = bekci_enter_netns_isolated();
    if (rc < 0)
        return rc;
    return bekci_install_seccomp_whitelist();
}

/* ---- 2. Kayıt Yakmayan cgroup.freeze Süre / Uyku Kilidi ------------------- */

static int write_text_file(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    size_t len = strlen(value);
    ssize_t n;
    do {
        n = write(fd, value, len);
    } while (n < 0 && errno == EINTR);
    int rc = (n == (ssize_t)len) ? 0 : (n < 0 ? -errno : -EIO);
    close(fd);
    return rc;
}

static int build_freeze_path(char out[SIPAHI_PATH_MAX], const char *cgroup_root, uid_t uid)
{
    const char *root = (cgroup_root && *cgroup_root) ? cgroup_root : BEKCI_DEFAULT_CGROUP_ROOT;
    int n = snprintf(out, SIPAHI_PATH_MAX, "%s/%u/cgroup.freeze", root, (unsigned)uid);
    if (n < 0 || (size_t)n >= SIPAHI_PATH_MAX)
        return -ENAMETOOLONG;
    return 0;
}

int bekci_cgroup_set_freeze(const char *cgroup_root, uid_t uid, bool freeze)
{
    char path[SIPAHI_PATH_MAX];
    int rc = build_freeze_path(path, cgroup_root, uid);
    if (rc < 0)
        return rc;
    return write_text_file(path, freeze ? "1" : "0");
}

int bekci_cgroup_get_freeze(const char *cgroup_root, uid_t uid, bool *out_frozen)
{
    if (!out_frozen)
        return -EINVAL;
    char path[SIPAHI_PATH_MAX];
    int rc = build_freeze_path(path, cgroup_root, uid);
    if (rc < 0)
        return rc;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    char buf[16] = {0};
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    int err = (n < 0) ? -errno : 0;
    close(fd);
    if (err < 0)
        return err;
    *out_frozen = (n > 0 && buf[0] == '1');
    return 0;
}

void bekci_time_policy_init(sipahi_time_policy *policy, uid_t child_uid)
{
    if (!policy)
        return;
    memset(policy, 0, sizeof(*policy));
    policy->child_uid = child_uid;
    policy->daily_limit_sec = 7200u; /* Varsayılan: 2 saat */
    policy->sleep_enabled = 1u;
    policy->sleep_start_min = 21u * 60u; /* 21:00 */
    policy->sleep_end_min = 7u * 60u;    /* 07:00 */
}

bool bekci_is_sleep_window(const sipahi_time_policy *policy, uint16_t minute_of_day, uint64_t now_sec)
{
    if (!policy || !policy->sleep_enabled)
        return false;
    if (policy->sleep_override_until && now_sec < policy->sleep_override_until)
        return false;
    uint16_t m = minute_of_day % 1440u;
    uint16_t s = policy->sleep_start_min % 1440u;
    uint16_t e = policy->sleep_end_min % 1440u;
    if (s == e)
        return false;
    if (s < e)
        return m >= s && m < e;
    /* Gece yarısını aşan uyku aralığı (ör. 21:00 -> 07:00). */
    return m >= s || m < e;
}

static uint32_t effective_daily_budget(const sipahi_time_policy *policy)
{
    uint64_t sum = (uint64_t)policy->daily_limit_sec + (uint64_t)policy->extension_sec;
    return sum > UINT32_MAX ? UINT32_MAX : (uint32_t)sum;
}

int bekci_time_evaluate(sipahi_time_policy *policy, const char *cgroup_root,
                        uint16_t minute_of_day, uint64_t now_sec,
                        sipahi_audit_log *audit)
{
    if (!policy)
        return -EINVAL;

    uint32_t reason = SIPAHI_FREEZE_NONE;
    if (policy->manual_freeze) {
        reason = SIPAHI_FREEZE_MANUAL;
    } else if (bekci_is_sleep_window(policy, minute_of_day, now_sec)) {
        reason = SIPAHI_FREEZE_SLEEP;
    } else if (policy->daily_limit_sec > 0u &&
               policy->used_today_sec >= effective_daily_budget(policy)) {
        reason = SIPAHI_FREEZE_QUOTA;
    }

    bool want_freeze = (reason != SIPAHI_FREEZE_NONE);
    int rc = 0;
    if (cgroup_root && *cgroup_root) {
        rc = bekci_cgroup_set_freeze(cgroup_root, policy->child_uid, want_freeze);
        if (rc < 0)
            return rc;
    }

    bool changed = (policy->frozen != (uint8_t)(want_freeze ? 1u : 0u));
    policy->frozen = want_freeze ? 1u : 0u;
    policy->freeze_reason = reason;

    if (changed && audit) {
        const char *detail = want_freeze
            ? (reason == SIPAHI_FREEZE_SLEEP ? "uyku saati: cgroup.freeze=1"
               : reason == SIPAHI_FREEZE_QUOTA ? "günlük süre doldu: cgroup.freeze=1"
               : "elle dondurma: cgroup.freeze=1")
            : "süre/uyku çözüldü: cgroup.freeze=0";
        (void)sipahi_audit_append(audit, now_sec,
                                  want_freeze ? SIPAHI_AUDIT_TIME_FREEZE : SIPAHI_AUDIT_TIME_THAW,
                                  0, policy->child_uid, 0, "bekci", "cgroup.freeze", detail);
    }
    return 0;
}

int bekci_time_extend_and_thaw(sipahi_time_policy *policy, const char *cgroup_root,
                               uint32_t extra_sec, uint64_t now_sec,
                               sipahi_audit_log *audit)
{
    if (!policy || extra_sec == 0u || extra_sec > 86400u)
        return -EINVAL;

    uint64_t total_ext = (uint64_t)policy->extension_sec + (uint64_t)extra_sec;
    policy->extension_sec = total_ext > UINT32_MAX ? UINT32_MAX : (uint32_t)total_ext;
    policy->manual_freeze = 0u;
    /* Uyku saatinde uzatma gelirse geçici uyku ertelemesi tanımla. */
    if (policy->freeze_reason == SIPAHI_FREEZE_SLEEP || policy->sleep_enabled) {
        uint64_t until = now_sec + (uint64_t)extra_sec;
        if (until > policy->sleep_override_until)
            policy->sleep_override_until = until;
    }

    if (cgroup_root && *cgroup_root) {
        int rc = bekci_cgroup_set_freeze(cgroup_root, policy->child_uid, false);
        if (rc < 0)
            return rc;
    }

    policy->frozen = 0u;
    policy->freeze_reason = SIPAHI_FREEZE_NONE;

    if (audit) {
        char detail[SIPAHI_DETAIL_MAX];
        snprintf(detail, sizeof(detail), "ebeveyn uzatma +%u sn: cgroup.freeze=0", extra_sec);
        (void)sipahi_audit_append(audit, now_sec, SIPAHI_AUDIT_TIME_THAW, 0,
                                  policy->child_uid, 0, "ebeveyn", "cgroup.freeze", detail);
    }
    return 0;
}

/* ---- 3. Uygulama ve Oda Başlatma Politikası Kilidi ------------------------ */

static bool valid_app_name(const char *s)
{
    if (!s || !*s)
        return false;
    size_t len = strlen(s);
    if (len >= SIPAHI_NAME_MAX)
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || c == '\n' || c == '\r' || c == '|')
            return false;
    }
    return true;
}

static const char *app_basename(const char *path)
{
    const char *slash = strrchr(path, '/');
    return (slash && slash[1]) ? slash + 1 : path;
}

static bool ascii_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return false;
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

void bekci_launch_policy_init(sipahi_launch_policy *policy)
{
    if (!policy)
        return;
    memset(policy, 0, sizeof(*policy));
    /* Çocuk profilinde varsayılan: yalnızca .app (NopenScript) ve tarayıcı açık;
     * Windows ve Android uyumluluk odaları kapalı başlar. */
    policy->allowed_rooms = SIPAHI_ROOM_NOPEN_APP | SIPAHI_ROOM_BROWSER;
}

int bekci_launch_deny_app(sipahi_launch_policy *policy, const char *app_name)
{
    if (!policy || !valid_app_name(app_name))
        return -EINVAL;
    const char *base = app_basename(app_name);
    for (uint32_t i = 0; i < policy->denied_app_count; ++i) {
        if (ascii_ieq(policy->denied_apps[i], base))
            return 0;
    }
    if (policy->denied_app_count >= SIPAHI_MAX_DENIED_APPS)
        return -ENOSPC;
    snprintf(policy->denied_apps[policy->denied_app_count++], SIPAHI_NAME_MAX, "%s", base);
    return 0;
}

int bekci_launch_allow_app(sipahi_launch_policy *policy, const char *app_name)
{
    if (!policy || !valid_app_name(app_name))
        return -EINVAL;
    const char *base = app_basename(app_name);
    for (uint32_t i = 0; i < policy->denied_app_count; ++i) {
        if (ascii_ieq(policy->denied_apps[i], base)) {
            for (uint32_t j = i + 1; j < policy->denied_app_count; ++j)
                memcpy(policy->denied_apps[j - 1], policy->denied_apps[j], SIPAHI_NAME_MAX);
            policy->denied_app_count--;
            memset(policy->denied_apps[policy->denied_app_count], 0, SIPAHI_NAME_MAX);
            return 0;
        }
    }
    return -ENOENT;
}

static const char *room_name(uint32_t room_bit)
{
    switch (room_bit) {
    case SIPAHI_ROOM_WINDOWS:   return "Windows";
    case SIPAHI_ROOM_ANDROID:   return "Android";
    case SIPAHI_ROOM_NOPEN_APP: return ".app";
    case SIPAHI_ROOM_BROWSER:   return "Tarayıcı";
    case SIPAHI_ROOM_CUSTOM:    return "Özel";
    default:                    return "Bilinmeyen";
    }
}

int bekci_check_launch(const sipahi_launch_policy *policy, uint32_t room_bit,
                       const char *app_name, uid_t uid, pid_t pid,
                       uint64_t now_sec, sipahi_audit_log *audit)
{
    if (!policy || !room_bit || (room_bit & ~SIPAHI_ROOM_ALL) != 0u)
        return -EINVAL;
    const char *target = (app_name && *app_name) ? app_basename(app_name) : room_name(room_bit);

    if ((policy->allowed_rooms & room_bit) != room_bit) {
        if (audit) {
            char detail[SIPAHI_DETAIL_MAX];
            snprintf(detail, sizeof(detail), "yasaklı oda başlatma reddedildi: %s", room_name(room_bit));
            (void)sipahi_audit_append(audit, now_sec, SIPAHI_AUDIT_LAUNCH_DENY, -EACCES,
                                      uid, pid, "bekci", target, detail);
        }
        return -EACCES;
    }

    if (app_name && *app_name) {
        for (uint32_t i = 0; i < policy->denied_app_count; ++i) {
            if (ascii_ieq(policy->denied_apps[i], target)) {
                if (audit) {
                    char detail[SIPAHI_DETAIL_MAX];
                    snprintf(detail, sizeof(detail), "yasaklı uygulama reddedildi (%s)", room_name(room_bit));
                    (void)sipahi_audit_append(audit, now_sec, SIPAHI_AUDIT_LAUNCH_DENY, -EACCES,
                                              uid, pid, "bekci", target, detail);
                }
                return -EACCES;
            }
        }
    }
    return 0;
}
