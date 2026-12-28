#ifndef NOPENOS_SANDBOX_H
#define NOPENOS_SANDBOX_H

#include <stdbool.h>
#include <sys/types.h>

#define MAGMA_APP_UID_FIRST 61000u
#define MAGMA_APP_UID_LAST 64999u
#define MAGMA_BOOT_UID_LAST 61999u
#define MAGMA_ORBIT_UID_FIRST 62000u

enum magma_profile { MAGMA_PROFILE_A, MAGMA_PROFILE_B };

/* Return 0 or negative errno. Each no-network launch creates its own netns. */
int magma_sandbox_enter(uid_t uid, bool network, enum magma_profile profile);
int magma_sandbox_filter(enum magma_profile profile);
int magma_oom_score(int value);
int magma_app_cgroup_create(uid_t uid);
int magma_app_cgroup_join(uid_t uid);
int magma_app_cgroup_freeze(uid_t uid, bool freeze);
void magma_app_cgroup_remove(uid_t uid);

#endif
