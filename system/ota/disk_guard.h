#ifndef NOPEN_OTA_DISK_GUARD_H
#define NOPEN_OTA_DISK_GUARD_H

#include <sys/types.h>

int ota_disk_guard(dev_t disk, const char *sys_block, const char *mountinfo, const char *swaps);

#endif
