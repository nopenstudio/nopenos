#ifndef NOPEN_OTA_BOOT_H
#define NOPEN_OTA_BOOT_H

#include "ota.h"

/* The caller serializes changes to the same mounted NOPEN_EFI partition. */
npa_status ota_publish_trial(nopen_api_ctx_t *ctx, EVP_PKEY *key, const ota_manifest *manifest,
                             int image, int active_partition, int passive_partition, int esp,
                             char active_slot, const char *active_version);
npa_status ota_commit_trial(int esp, char running_slot, const char *running_version);

#endif
