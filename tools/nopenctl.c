#include "nopenos/system.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_name(const char *name, void *context)
{
    (void)context;
    puts(name);
}

static int print_info(void)
{
    struct nopenos_system_info info;
    int status = nopenos_get_system_info(&info);
    if (status == 0) {
        printf("api_version=%" PRIu32 "\n"
               "kernel_release=%s\n"
               "architecture=%s\n"
               "online_cpus=%" PRIu32 "\n"
               "memory_bytes=%" PRIu64 "\n",
               nopenos_api_version(), info.kernel_release, info.architecture,
               info.online_cpus, info.memory_bytes);
    }
    return status;
}

static int show_result(int status)
{
    if (status != 0) {
        fprintf(stderr, "nopenctl: %s\n", strerror(-status));
        return EXIT_FAILURE;
    }
    if (fflush(stdout) == EOF) {
        perror("nopenctl: stdout");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "info") == 0)
        return show_result(print_info());

    if (argc == 3 && strcmp(argv[1], "devices") == 0) {
        const struct {
            const char *name;
            enum nopenos_device_class device_class;
        } commands[] = {
            {"block", NOPENOS_DEVICE_BLOCK},
            {"net", NOPENOS_DEVICE_NETWORK},
            {"input", NOPENOS_DEVICE_INPUT},
        };
        for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
            if (strcmp(argv[2], commands[i].name) == 0)
                return show_result(nopenos_list_devices(commands[i].device_class, print_name, NULL));
        }
    }

    fputs("usage: nopenctl info | nopenctl devices {block|net|input}\n", stderr);
    return 2;
}
