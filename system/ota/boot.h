#ifndef NOPEN_OTA_BOOT_H
#define NOPEN_OTA_BOOT_H

#include "ota.h"

typedef struct {
    char active_slot;
    char passive_slot;
    bool active_healthy;
    bool passive_has_rollback;
    bool passive_has_trial;
    char passive_version[32];
} ota_slot_state;

/* The caller serializes changes to the same mounted NOPEN_EFI partition. */
npa_status ota_publish_trial(nopen_api_ctx_t *ctx, EVP_PKEY *key, const ota_manifest *manifest,
                             int image, int active_partition, int passive_partition, int esp,
                             char active_slot, const char *active_version);
npa_status ota_publish_trial_progress(nopen_api_ctx_t *ctx, EVP_PKEY *key, const ota_manifest *manifest,
                                      int image, int active_partition, int passive_partition, int esp,
                                      char active_slot, const char *active_version,
                                      ota_progress progress, void *user);
npa_status ota_commit_trial(int esp, char running_slot, const char *running_version);
npa_status ota_inspect_slots(int esp, char running_slot, const char *running_version,
                             ota_slot_state *out);
npa_status ota_rollback_slot(int esp, char running_slot, const char *running_version);

#endif
