#include "nopen_shell_api4.h"
#include "nopenos/roots.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linked only into the QEMU probe runtime. Run the kernel probes with
 * the real Üs handle open, after its Magma status request has succeeded. */
npa_status __real_npa4_admin(nopen_api_ctx_t *, npa_handle, enum npa4_admin_operation,
                           uint32_t, uint32_t, npa_buf *, uint32_t *);

static void test_kernel_boundary(void)
{
    const char *const paths[] = {
        CEKIRDEK_ROOT "/sipahi-001-us-probe",
        MAGMA_ROOT "/sipahi-001-us-probe",
        KABUK_COMMON "/sipahi-001-us-probe"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        int fd = open(paths[i], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        int error = fd < 0 ? errno : 0;
        if (fd >= 0) {
            close(fd);
            unlink(paths[i]);
        }
        fprintf(stderr, "%s SIPAHI-001 Us pid=%ld write %s errno=%d%s\n",
                error == EROFS ? "RED/PASS" : "FAIL", (long)getpid(), paths[i], error,
                error == EROFS ? " EROFS" : "");
        if (error != EROFS)
            exit(EXIT_FAILURE);
    }
    pid_t child = fork();
    if (child == 0) {
        const char path[] = KABUK_BRIDGE "/sipahi-001-us-elf";
        execl(path, path, "info", (char *)NULL);
        int error = errno;
        fprintf(stderr, "%s SIPAHI-001 Us pid=%ld exec %s errno=%d%s\n",
                error == EACCES ? "RED/PASS" : "FAIL", (long)getppid(), path, error,
                error == EACCES ? " EACCES" : "");
        _exit(error == EACCES ? 23 : 1);
    }
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 23)
        exit(EXIT_FAILURE);
    fputs("PASS SIPAHI-001 separate Us session\n", stderr);
}

npa_status __wrap_npa4_admin(nopen_api_ctx_t *ctx, npa_handle handle, enum npa4_admin_operation op,
                           uint32_t target, uint32_t value, npa_buf *text, uint32_t *number)
{
    npa_status result = __real_npa4_admin(ctx, handle, op, target, value, text, number);
    if (result == NPA_OK && op == NPA4_US_REALMS && text->len)
        test_kernel_boundary();
    return result;
}
