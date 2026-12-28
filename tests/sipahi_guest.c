#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/roots.h"
#include "nopenos/sandbox.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { fprintf(stderr, "FAIL line=%d %s errno=%d\n", __LINE__, #condition, errno); exit(1); } \
} while (0)

static void expect_wait(pid_t child)
{
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_noexec(void)
{
    char path[] = KABUK_BRIDGE "/sipahi-001-XXXXXX";
    int source = open(CEKIRDEK_ROOT "/nopenctl", O_RDONLY | O_CLOEXEC);
    int target = mkstemp(path);
    CHECK(source >= 0 && target >= 0);
    char buffer[8192];
    ssize_t bytes;
    while ((bytes = read(source, buffer, sizeof(buffer))) > 0)
        CHECK(write(target, buffer, (size_t)bytes) == bytes);
    CHECK(bytes == 0 && fchmod(target, 0755) == 0);
    close(source);
    close(target);
    pid_t trial = fork();
    CHECK(trial >= 0);
    if (!trial) {
        execl(path, path, "info", (char *)NULL);
        int error = errno;
        fprintf(stderr, "%s Kabuk exec errno=%d\n", error == EACCES ? "RED/PASS" : "FAIL", error);
        _exit(error != EACCES);
    }
    expect_wait(trial);
    CHECK(unlink(path) == 0);
}

static void check_roots(void)
{
    const char *const protected[] = {
        CEKIRDEK_ROOT "/sipahi-001-probe", MAGMA_ROOT "/sipahi-001-probe",
        KABUK_COMMON "/sipahi-001-probe"
    };
    for (size_t i = 0; i < sizeof(protected) / sizeof(*protected); ++i) {
        int fd = open(protected[i], O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        int error = errno;
        if (fd >= 0) {
            close(fd);
            unlink(protected[i]);
        }
        CHECK(fd < 0 && error == EROFS);
        printf("RED/PASS read-only %s errno=%d\n", protected[i], error);
    }
}

static void check_profile_b(void)
{
    const struct { long number; const char *name; } denied[] = {
        {SYS_memfd_create, "memfd_create"}, {SYS_io_uring_setup, "io_uring_setup"},
        {SYS_userfaultfd, "userfaultfd"}, {SYS_perf_event_open, "perf_event_open"},
        {SYS_open_by_handle_at, "open_by_handle_at"}, {SYS_add_key, "add_key"},
        {SYS_keyctl, "keyctl"}
    };
    for (size_t i = 0; i < sizeof(denied) / sizeof(*denied); ++i) {
        long result = syscall(denied[i].number, -1L, 0L, 0L, 0L, 0L, 0L);
        CHECK(result == -1 && errno == EPERM);
        printf("RED/PASS Profile B %s errno=%d\n", denied[i].name, errno);
    }
    CHECK(socket(AF_PACKET, SOCK_DGRAM, 0) < 0 && errno == EPERM);
    CHECK(socket(AF_NETLINK, SOCK_RAW, 0) < 0 && errno == EPERM);
    puts("RED/PASS Profile B AF_PACKET and AF_NETLINK errno=1");
}

static void sandbox_child(uid_t uid, int ready, int wait, bool first)
{
    CHECK(magma_sandbox_enter(uid, false, MAGMA_PROFILE_B) == 0);
    CHECK(getuid() == uid && getgid() == uid);
    struct stat ns;
    CHECK(stat("/proc/self/ns/net", &ns) == 0);
    struct sockaddr_in loopback = {.sin_family = AF_INET, .sin_port = htons(31121),
                                   .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
    struct sockaddr_un place = {.sun_family = AF_UNIX, .sun_path = "\0sipahi-001"};
    socklen_t address_length = offsetof(struct sockaddr_un, sun_path) + sizeof("\0sipahi-001") - 1;
    int tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int local = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(tcp >= 0 && local >= 0);
    if (!first) {
        CHECK(connect(tcp, (const struct sockaddr *)&loopback, sizeof(loopback)) < 0);
        CHECK(connect(local, (const struct sockaddr *)&place, address_length) < 0);
        close(tcp);
        close(local);
        tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        local = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(tcp >= 0 && local >= 0);
        printf("RED/PASS cross-app 127.0.0.1 and abstract socket denied\n");
    }
    CHECK(bind(tcp, (const struct sockaddr *)&loopback, sizeof(loopback)) == 0);
    CHECK(bind(local, (const struct sockaddr *)&place, address_length) == 0);
    CHECK(listen(tcp, 1) == 0 && listen(local, 1) == 0);
    printf("PASS distinct app uid=%u gid=%u netns=%ju, isolated endpoint bind\n",
           (unsigned)getuid(), (unsigned)getgid(), (uintmax_t)ns.st_ino);
    if (first) {
        char token;
        CHECK(write(ready, "R", 1) == 1 && read(wait, &token, 1) == 1);
    } else {
        check_profile_b();
    }
    exit(0);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    check_roots();
    check_noexec();
    uid_t a = MAGMA_APP_UID_FIRST + 1, b = a + 1;
    CHECK(magma_app_cgroup_create(a) == 0);
    CHECK(magma_app_cgroup_create(b) == 0);
    int ready[2], wait[2];
    CHECK(pipe(ready) == 0 && pipe(wait) == 0);
    pid_t first = fork();
    CHECK(first >= 0);
    if (!first)
        sandbox_child(a, ready[1], wait[0], true);
    close(ready[1]);
    close(wait[0]);
    char token;
    CHECK(read(ready[0], &token, 1) == 1);
    close(ready[0]);
    pid_t second = fork();
    CHECK(second >= 0);
    if (!second)
        sandbox_child(b, -1, -1, false);
    expect_wait(second);
    CHECK(write(wait[1], "D", 1) == 1);
    close(wait[1]);
    expect_wait(first);
    magma_app_cgroup_remove(a);
    magma_app_cgroup_remove(b);
    puts("PASS SIPAHI-001 guest checks");
}
