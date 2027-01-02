#include "app.h"
#include "nopen_shell_api4.h"
#include "nopenos/identity.h"
#include "nopenos/system.h"
#include "nopenos/roots.h"
#include "nopenos/sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BOOT_APP MAGMA_ROOT "/boot.app"

static const int init_signals[] = {SIGCHLD, SIGTERM, SIGUSR1};

/* PID 1 must install a handler to accept signals from its namespace. */
static void init_signal_handler(int signal)
{
    (void)signal;
}

static int prepare_signals(sigset_t *signals, sigset_t *previous)
{
    sigemptyset(signals);
    for (size_t i = 0; i < sizeof(init_signals) / sizeof(init_signals[0]); ++i)
        sigaddset(signals, init_signals[i]);
    if (sigprocmask(SIG_BLOCK, signals, previous) == -1)
        return -1;

    struct sigaction action = {.sa_handler = init_signal_handler};
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof(init_signals) / sizeof(init_signals[0]); ++i) {
        if (sigaction(init_signals[i], &action, NULL) == -1)
            return -1;
    }
    return 0;
}

static bool mount_filesystems(void)
{
    const unsigned long noexec = MS_NOSUID | MS_NOEXEC;
    const struct {
        const char *type;
        const char *target;
        unsigned long flags;
        const char *options;
    } mounts[] = {
        {"devtmpfs", "/dev", noexec, "mode=0755"},
        {"proc", "/proc", noexec | MS_NODEV, NULL},
        {"sysfs", "/sys", noexec | MS_NODEV | MS_RDONLY, NULL},
        {"tmpfs", "/run", noexec | MS_NODEV, "mode=0755"},
    };
    bool ready = true;
    for (size_t i = 0; i < sizeof(mounts) / sizeof(mounts[0]); ++i) {
        if (mount(mounts[i].type, mounts[i].target, mounts[i].type,
                  mounts[i].flags, mounts[i].options) == -1) {
            fprintf(stderr, "nopenruntime: mount %s: %s\n",
                    mounts[i].target, strerror(errno));
            ready = false;
        }
    }
    return ready;
}

static void count_device(const char *name, void *context)
{
    (void)name;
    size_t *count = context;
    ++*count;
}

static void report_hardware(void)
{
    struct nopenos_system_info info;
    int status = nopenos_get_system_info(&info);
    if (status == 0) {
        fprintf(stderr, "nopenruntime: kernel=%s arch=%s cpus=%" PRIu32
                " ram=%" PRIu64 "\n", info.kernel_release, info.architecture,
                info.online_cpus, info.memory_bytes);
    } else {
        fprintf(stderr, "nopenruntime: system info: %s\n", strerror(-status));
    }

    const struct {
        enum nopenos_device_class device_class;
        const char *name;
    } classes[] = {
        {NOPENOS_DEVICE_BLOCK, "block"},
        {NOPENOS_DEVICE_NETWORK, "net"},
        {NOPENOS_DEVICE_INPUT, "input"},
    };
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); ++i) {
        size_t count = 0;
        status = nopenos_list_devices(classes[i].device_class, count_device, &count);
        if (status == 0)
            fprintf(stderr, "nopenruntime: devices %s=%zu\n", classes[i].name, count);
        else
            fprintf(stderr, "nopenruntime: devices %s: %s\n",
                    classes[i].name, strerror(-status));
    }
}

static void run_boot_app(const sigset_t *previous, uid_t uid)
{
    struct sigaction action = {.sa_handler = SIG_DFL};
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof(init_signals) / sizeof(init_signals[0]); ++i) {
        if (sigaction(init_signals[i], &action, NULL) == -1) {
            perror("nopenruntime: reset app signal handler");
            _exit(EXIT_FAILURE);
        }
    }
    if (sigprocmask(SIG_SETMASK, previous, NULL) == -1) {
        perror("nopenruntime: reset app signal mask");
        _exit(EXIT_FAILURE);
    }
    int status = magma_sandbox_enter(uid, false, MAGMA_PROFILE_A);
    if (status < 0) {
        fprintf(stderr, "SIPAHI-001: prepare boot app: %s\n", strerror(-status));
        _exit(EXIT_FAILURE);
    }

    fprintf(stderr, "nopenruntime: running boot app uid=%ju gid=%ju\n",
            (uintmax_t)geteuid(), (uintmax_t)getegid());
    _exit(nopenos_run_app(BOOT_APP, NULL));
}

static pid_t start_boot_app(const sigset_t *previous, uid_t *next, uid_t *active)
{
    struct stat file;
    if (lstat(BOOT_APP, &file) == -1) {
        if (errno == ENOENT)
            fputs("nopenruntime: no boot app\n", stderr);
        else
            perror("nopenruntime: stat boot app");
        return 0;
    }
    if (!S_ISREG(file.st_mode)) {
        fputs("nopenruntime: boot app must be a regular file\n", stderr);
        return 0;
    }

    if (*next > MAGMA_BOOT_UID_LAST)
        return 0;
    uid_t uid = (*next)++;
    int status = magma_app_cgroup_create(uid);
    if (status < 0) {
        fprintf(stderr, "SIPAHI-001: app cgroup: %s\n", strerror(-status));
        return 0;
    }
    pid_t child = fork();
    if (child == -1) {
        perror("nopenruntime: fork boot app");
        magma_app_cgroup_remove(uid);
        return 0;
    }
    if (child == 0)
        run_boot_app(previous, uid);
    *active = uid;
    return child;
}

/* The optional graphical image is enabled by an exact boot argument. PID 1
 * keeps the original console/reboot path independent of this service. */
static pid_t start_nopenium(const sigset_t *previous, int health_fd, bool data_mounted)
{
    char command[4096];
    FILE *file = fopen("/proc/cmdline", "r");
    if (!file)
        return 0;
    bool read = fgets(command, sizeof(command), file) != NULL;
    fclose(file);
    if (!read)
        return 0;
    const char *layout = NULL, *mode = NULL, *scale = "1.00";
    char *save = NULL;
    for (char *word = strtok_r(command, " \t\r\n", &save); word;
         word = strtok_r(NULL, " \t\r\n", &save)) {
        if (strcmp(word, "nopenium=1") == 0)
            layout = "us";
        if (strcmp(word, "nopenium=tr") == 0)
            layout = "tr";
        if (strcmp(word, "nopenium=orbit") == 0) {
            layout = "tr";
            mode = "orbit";
        }
        if (strcmp(word, "nopenium.scale=1.25") == 0)
            scale = "1.25";
        if (strcmp(word, "nopenium.scale=1.50") == 0)
            scale = "1.50";
        if (strcmp(word, "nopenium=off") == 0)
            return 0;
    }
    if (!layout)
        return 0;
    pid_t child = fork();
    if (child == 0) {
        if (sigprocmask(SIG_SETMASK, previous, NULL) == -1)
            _exit(125);
        if (health_fd >= 0) {
            char descriptor[24];
            snprintf(descriptor, sizeof(descriptor), "%d", health_fd);
            if (fcntl(health_fd, F_SETFD, 0) < 0 ||
                setenv("NOPEN_OTA_HEALTH_FD", descriptor, 1) < 0)
                _exit(125);
        }
        if (data_mounted &&
            (setenv("NOPENIUM_NOTES_FILE", KABUK_ORBIT_HOME "/notes.db", 1) < 0 ||
             setenv("NOPENIUM_DATA_PATH", KABUK_ROOT, 1) < 0))
            _exit(125);
        if (setenv("NOPENIUM_SCALE", scale, 1) < 0)
            _exit(125);
        execl(MAGMA_ROOT "/nopenium-start", "nopenium-start", layout, mode, (char *)NULL);
        perror("nopenruntime: nopenium start");
        _exit(126);
    }
    if (child < 0) {
        perror("nopenruntime: fork nopenium");
        return 0;
    }
    return child;
}

static bool ota_mount(void)
{
    if (access("/sbin/nopen-ota", X_OK) < 0)
        return false;
    pid_t child = fork();
    if (child == 0) {
        execl("/sbin/nopen-ota", "nopen-ota", "mount", (char *)NULL);
        _exit(126);
    }
    if (child < 0)
        return false;
    int status;
    pid_t done;
    do {
        done = waitpid(child, &status, 0);
    } while (done < 0 && errno == EINTR);
    return done == child && WIFEXITED(status) && !WEXITSTATUS(status);
}

static void ota_commit_after_present(int health_fd)
{
    pid_t child = fork();
    if (child == 0) {
        char descriptor[24];
        snprintf(descriptor, sizeof(descriptor), "%d", health_fd);
        if (fcntl(health_fd, F_SETFD, 0) < 0)
            _exit(125);
        execl("/sbin/nopen-ota", "nopen-ota", "commit", descriptor, (char *)NULL);
        _exit(126);
    }
    if (child < 0)
        perror("nopenruntime: start OTA health monitor");
}

static void reap_children(pid_t *boot_app, pid_t *nopenium, uid_t *app_uid)
{
    int status;
    pid_t child;
    for (;;) {
        child = waitpid(-1, &status, WNOHANG);
        if (child == -1 && errno == EINTR)
            continue;
        if (child <= 0)
            break;
        if (child == *nopenium) {
            *nopenium = 0;
            if (WIFEXITED(status))
                fprintf(stderr, "nopenruntime: nopenium exited status=%d, console remains available\n", WEXITSTATUS(status));
            else if (WIFSIGNALED(status))
                fprintf(stderr, "nopenruntime: nopenium signal=%d, console remains available\n", WTERMSIG(status));
        }
        if (child != *boot_app)
            continue;
        *boot_app = 0;
        magma_app_cgroup_remove(*app_uid);
        *app_uid = 0;
        if (WIFEXITED(status))
            fprintf(stderr, "nopenruntime: boot app exited status=%d\n", WEXITSTATUS(status));
        else if (WIFSIGNALED(status))
            fprintf(stderr, "nopenruntime: boot app terminated signal=%d\n", WTERMSIG(status));
    }
}

static void stop_nopenium(pid_t child)
{
    if (child <= 0)
        return;
    if (kill(child, SIGTERM) < 0 && errno != ESRCH)
        perror("nopenruntime: stop nopenium");
    for (unsigned attempt = 0; attempt < 20; ++attempt) {
        pid_t result = waitpid(child, NULL, WNOHANG);
        if (result == child || (result < 0 && errno == ECHILD))
            return;
        nanosleep(&(const struct timespec){.tv_nsec = 50000000L}, NULL);
    }
    if (kill(child, SIGKILL) < 0 && errno != ESRCH)
        perror("nopenruntime: force stop nopenium");
}

static void shut_down(pid_t *boot_app, pid_t nopenium, int signal, uid_t app_uid)
{
    if (*boot_app > 0) {
        if (kill(*boot_app, SIGKILL) == -1 && errno != ESRCH)
            perror("nopenruntime: stop boot app");
        while (waitpid(*boot_app, NULL, 0) == -1 && errno == EINTR)
            continue;
        *boot_app = 0;
    }
    magma_app_cgroup_remove(app_uid);
    stop_nopenium(nopenium);
    sync();
    if (reboot(signal == SIGTERM ? RB_POWER_OFF : RB_AUTOBOOT) == -1)
        perror("nopenruntime: reboot");
}

static void init_system(void)
{
    fprintf(stderr, "nopenruntime: pid=1 api=%" PRIu32 "\n", nopenos_api_version());
    nopenium_identity identity;
    if (nopenium_identity_load(&identity) == 0) {
        fprintf(stderr, "nopenruntime: os=%s version=%s core_api=%s API %s (providers=%" PRIu32
                " verbs=%" PRIu32 ") arch=%s\n",
                identity.os_name, identity.os_version, identity.api_name, identity.api_version,
                identity.api_providers, identity.api_verbs, identity.architecture);
    }

    sigset_t signals, previous;
    if (prepare_signals(&signals, &previous) == -1) {
        perror("nopenruntime: prepare init signals");
        for (;;)
            pause();
    }

    bool ready = mount_filesystems();
    if (ready) {
        int lock = magma_lock_roots();
        if (lock < 0) {
            fprintf(stderr, "SIPAHI-001: system mounts: %s\n", strerror(-lock));
            ready = false;
        }
    }
    pid_t boot_app = 0, nopenium = 0;
    uid_t next_app_uid = MAGMA_APP_UID_FIRST, boot_app_uid = 0;
    if (ready) {
        int oom = magma_oom_score(-1000);
        if (oom < 0)
            fprintf(stderr, "SIPAHI-001: Magma oom_score_adj: %s\n", strerror(-oom));
        report_hardware();
        fputs("nopenruntime: ready\n", stderr);
        int health[2] = {-1, -1};
        bool ota_ready = ota_mount();
        int data = ota_ready ? 0 : magma_mount_data();
        bool data_mounted = data == 0;
        if (!data_mounted && data != -ENODEV)
            fprintf(stderr, "SIPAHI-001: NOPEN_DATA: %s\n", strerror(-data));
        if (!data_mounted) {
            const unsigned long flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
            int kabuk = mount("tmpfs", KABUK_ROOT, "tmpfs", flags, "mode=0755") < 0
                ? -errno : magma_prepare_kabuk();
            if (kabuk < 0)
                fprintf(stderr, "SIPAHI-001: Kabuk: %s\n", strerror(-kabuk));
        }
        if (ota_ready && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, health) < 0)
            perror("nopenruntime: create OTA health socket");
        nopenium = start_nopenium(&previous, health[1], data_mounted);
        if (health[1] >= 0) {
            close(health[1]);
            ota_commit_after_present(health[0]);
            close(health[0]);
        }
        boot_app = start_boot_app(&previous, &next_app_uid, &boot_app_uid);
    } else {
        fputs("nopenruntime: early boot failed\n", stderr);
    }

    for (;;) {
        int signal = sigwaitinfo(&signals, NULL);
        if (signal == SIGCHLD)
            reap_children(&boot_app, &nopenium, &boot_app_uid);
        else if (signal == SIGTERM || signal == SIGUSR1)
            shut_down(&boot_app, nopenium, signal, boot_app_uid);
        else if (signal == -1 && errno != EINTR) {
            perror("nopenruntime: wait for init signal");
            sleep(1);
        }
    }
}

int main(int argc, char **argv)
{
    if (getpid() == 1)
        init_system();

    if (argc < 3 || strcmp(argv[1], "run") != 0)
        goto usage;
    const char *libraries[64];
    const char *net_allow[64];
    const char *exec_allow[64];
    nopenos_app_options options = {.libraries = libraries, .net_allow = net_allow, .exec_allow = exec_allow};
    int index = 2;
    while (index < argc && strncmp(argv[index], "--", 2) == 0) {
        const char *flag = argv[index++];
        if (strcmp(flag, "--") == 0)
            break;
        if (strcmp(flag, "--console") == 0) {
            options.console = true;
        } else if (strcmp(flag, "--shell") == 0) {
            options.console = true;
            options.shell_grants |= NPA4_FS | NPA4_PROCESS | NPA4_TERMINAL;
        } else if (strcmp(flag, "--fs") == 0) {
            options.shell_grants |= NPA4_FS;
        } else if (strcmp(flag, "--process") == 0) {
            options.shell_grants |= NPA4_PROCESS;
        } else if (strcmp(flag, "--terminal") == 0) {
            options.shell_grants |= NPA4_TERMINAL;
        } else if (strcmp(flag, "--us") == 0) {
            options.shell_grants |= NPA4_ADMIN;
        } else if (index < argc && !strcmp(flag, "--fs-root")) {
            options.fs_root = argv[index++];
            options.shell_grants |= NPA4_FS;
        } else if (index < argc && !strcmp(flag, "--exec-allow") &&
                   options.exec_allow_count < sizeof(exec_allow)/sizeof(*exec_allow)) {
            exec_allow[options.exec_allow_count++] = argv[index++];
            options.shell_grants |= NPA4_PROCESS;
        } else if (strcmp(flag, "--random") == 0) {
            options.random = true;
        } else if (index < argc && strcmp(flag, "--assets") == 0) {
            options.assets = argv[index++];
        } else if (index < argc && strcmp(flag, "--save") == 0) {
            options.save = argv[index++];
        } else if (index < argc && strcmp(flag, "--net-ca") == 0) {
            options.net_ca = argv[index++];
        } else if (index < argc && strcmp(flag, "--net-allow") == 0 &&
                   options.net_allow_count < sizeof(net_allow) / sizeof(*net_allow)) {
            net_allow[options.net_allow_count++] = argv[index++];
        } else if (index < argc && strcmp(flag, "--lib") == 0 &&
                   options.library_count < sizeof(libraries) / sizeof(*libraries)) {
            libraries[options.library_count++] = argv[index++];
        } else {
            goto usage;
        }
    }
    if (index == argc)
        goto usage;
    /* Existing unprivileged runtime rule, with an explicit root-admin entry.
       Elevated scripts cannot acquire the ordinary spawn/filesystem APIs. */
    if ((getuid() == 0 || geteuid() == 0) &&
        (!(options.shell_grants & NPA4_ADMIN) || (options.shell_grants & (NPA4_PROCESS | NPA4_FS)) ||
         options.assets || options.save || options.net_allow_count || options.library_count)) {
        fputs("nopenruntime: run requires an unprivileged user or a restricted root --us session\n", stderr);
        return EXIT_FAILURE;
    }
    options.args = (const char *const *)(argv + index + 1);
    options.arg_count = (size_t)(argc - index - 1);
    return nopenos_run_app(argv[index], &options);

usage:
    fputs("usage: nopenruntime run [--console] [--random] [--assets DIR] [--save DIR] [--net-allow HOST:PORT] [--net-ca FILE] [--lib FILE] [--shell|--fs|--process|--terminal] [--fs-root DIR] [--exec-allow ELF] [--us] package.app [ARG ...]\n",
          stderr);
    return 2;
}
