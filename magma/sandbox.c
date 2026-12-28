#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define APP_CGROUP "/sys/fs/cgroup"
#define APP_POOL APP_CGROUP "/MagmaApps"

static int write_value(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    size_t size = strlen(value);
    ssize_t bytes;
    do bytes = write(fd, value, size); while (bytes < 0 && errno == EINTR);
    int result = bytes == (ssize_t)size ? 0 : bytes < 0 ? -errno : -EIO;
    close(fd);
    return result;
}

static void app_path(char path[96], uid_t uid, const char *file)
{
    snprintf(path, 96, APP_POOL "/%u%s%s", (unsigned)uid, file ? "/" : "", file ? file : "");
}

int magma_oom_score(int value)
{
    char number[16];
    snprintf(number, sizeof(number), "%d", value);
    return write_value("/proc/self/oom_score_adj", number);
}

int magma_app_cgroup_create(uid_t uid)
{
    struct statfs fs;
    if ((statfs(APP_CGROUP, &fs) < 0 || (unsigned long)fs.f_type != CGROUP2_SUPER_MAGIC) &&
        mount("cgroup2", APP_CGROUP, "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
        return -errno;
    int status = write_value(APP_CGROUP "/cgroup.subtree_control", "+pids +memory");
    if (status)
        return status;
    if (mkdir(APP_POOL, 0755) < 0 && errno != EEXIST)
        return -errno;
    status = write_value(APP_POOL "/cgroup.subtree_control", "+pids +memory");
    if (status)
        return status;
    char path[96];
    app_path(path, uid, NULL);
    if (mkdir(path, 0755) < 0)
        return -errno;
    app_path(path, uid, "pids.max");
    status = write_value(path, "64");
    if (!status) {
        app_path(path, uid, "memory.max");
        status = write_value(path, "268435456");
    }
    if (status)
        magma_app_cgroup_remove(uid);
    return status;
}

int magma_app_cgroup_join(uid_t uid)
{
    char path[96];
    app_path(path, uid, "cgroup.procs");
    return write_value(path, "0");
}

int magma_app_cgroup_freeze(uid_t uid, bool freeze)
{
    char path[96];
    app_path(path, uid, "cgroup.freeze");
    return write_value(path, freeze ? "1" : "0");
}

void magma_app_cgroup_remove(uid_t uid)
{
    if (!uid)
        return;
    char path[96];
    app_path(path, uid, "cgroup.kill");
    (void)write_value(path, "1");
    app_path(path, uid, NULL);
    (void)rmdir(path);
}

#if defined(__x86_64__)
#define MAGMA_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define MAGMA_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

int magma_sandbox_filter(enum magma_profile profile)
{
    if (profile != MAGMA_PROFILE_A && profile != MAGMA_PROFILE_B)
        return -EINVAL;
#ifndef MAGMA_AUDIT_ARCH
    return -EOPNOTSUPP;
#else
#define LOAD_WORD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define ERROR_RETURN(error) BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (error))
#define REJECT(call, error) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##call, 0, 1), ERROR_RETURN(error)
    static const struct sock_filter instructions[] = {
        LOAD_WORD(arch),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MAGMA_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        LOAD_WORD(nr),
#ifdef __x86_64__
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000u, 0, 1),
        ERROR_RETURN(EPERM),
#endif
        REJECT(memfd_create, EPERM),
        REJECT(io_uring_setup, EPERM),
        REJECT(userfaultfd, EPERM),
        REJECT(perf_event_open, EPERM),
        REJECT(open_by_handle_at, EPERM),
        REJECT(add_key, EPERM),
        REJECT(keyctl, EPERM),
        REJECT(request_key, EPERM),
        REJECT(setns, EPERM),
        REJECT(unshare, EPERM),
        REJECT(clone3, ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        LOAD_WORD(args[0]),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
                 CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC |
                 CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWCGROUP, 0, 1),
        ERROR_RETURN(EPERM),
        LOAD_WORD(nr),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socketpair, 0, 5),
        LOAD_WORD(args[0]),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_PACKET, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_XDP, 0, 1),
        ERROR_RETURN(EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
#undef REJECT
#undef ERROR_RETURN
#undef LOAD_WORD
    struct sock_fprog filter = {
        .len = sizeof(instructions) / sizeof(*instructions),
        .filter = (struct sock_filter *)instructions
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) < 0)
        return -errno;
    return 0;
#endif
}

int magma_sandbox_enter(uid_t uid, bool network, enum magma_profile profile)
{
    if (uid < MAGMA_APP_UID_FIRST || uid > MAGMA_APP_UID_LAST)
        return -EINVAL;
    int status = magma_app_cgroup_join(uid);
    if (status)
        return status;
    status = magma_oom_score(0);
    if (status)
        return status;
    if ((!network && unshare(CLONE_NEWNET) < 0) ||
        setgroups(0, NULL) < 0 || setresgid(uid, uid, uid) < 0 ||
        setresuid(uid, uid, uid) < 0)
        return -errno;
    return magma_sandbox_filter(profile);
}
