#define _GNU_SOURCE
#include "disk_guard.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/sysmacros.h>

int main(int argc, char **argv)
{
    assert(argc == 5);
    int status = ota_disk_guard(makedev(8, 16), argv[1], argv[2], argv[3]);
    int expected = atoi(argv[4]);
    assert(status == -expected);
    printf("PASS disk guard result=%d expected=%d\n", status, -expected);
    return 0;
}
