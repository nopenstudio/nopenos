#include "nopenos/identity.h"
#include "nopenos/system.h"
#include "nopenos/orbit_admin.h"

#include <errno.h>
#include <unistd.h>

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
        nopenium_identity identity;
        (void)nopenium_identity_load(&identity);
        printf("os_name=%s\n"
               "os_id=%s\n"
               "os_version=%s\n"
               "core_api_name=%s\n"
               "core_api_version=%s\n"
               "api_version=%" PRIu32 "\n"
               "kernel_release=%s\n"
               "architecture=%s\n"
               "online_cpus=%" PRIu32 "\n"
               "memory_bytes=%" PRIu64 "\n",
               identity.os_name, identity.os_id, identity.os_version,
               identity.api_name, identity.api_version,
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

    if (argc>=3 && !strcmp(argv[1],"us") && geteuid()==0) {
        orbit_admin_request request={.op=ORBIT_ADMIN_STATUS};
        if (argc==4 && !strcmp(argv[2],"onay")) {
            char *end;
            errno=0;
            unsigned long ticket=strtoul(argv[3],&end,10);
            if (errno || end==argv[3] || *end || ticket<1 || ticket>UINT32_MAX)
                return show_result(-EINVAL);
            request.op=ORBIT_ADMIN_APPROVE;
            request.ticket=(uint32_t)ticket;
        } else if (argc!=3 || strcmp(argv[2],"durum"))
            return show_result(-EINVAL);
        orbit_admin_reply reply={0};
        int result=orbit_admin_call(request,&reply);
        if (!result && request.op==ORBIT_ADMIN_STATUS)
            printf("istek=%" PRIu32 " işlem=%" PRIu32 "\n",reply.ticket,reply.action);
        return show_result(result);
    }

    fputs("usage: nopenctl info | nopenctl devices {block|net|input} | nopenctl us {durum|onay ID}\n", stderr);
    return 2;
}
