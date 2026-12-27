#ifndef NOPENOS_ORBIT_ADMIN_H
#define NOPENOS_ORBIT_ADMIN_H
#include <stdint.h>
#include <sys/types.h>

enum orbit_admin_op {
    ORBIT_ADMIN_STATUS=1, ORBIT_ADMIN_REQUEST, ORBIT_ADMIN_APPROVE, ORBIT_ADMIN_CANCEL,
    ORBIT_ADMIN_SESSION, ORBIT_ADMIN_CHILD, ORBIT_ADMIN_FREEZE, ORBIT_ADMIN_THAW,
    ORBIT_ADMIN_AFFINITY, ORBIT_ADMIN_TERMINATE
};
enum orbit_admin_action { ORBIT_ADMIN_STOP_GRAPHICS=1, ORBIT_ADMIN_REBOOT, ORBIT_ADMIN_POWEROFF };
typedef struct {
    uint32_t version, op, action, ticket;
} orbit_admin_request;
typedef struct {
    int32_t error;
    uint32_t ticket, action;
} orbit_admin_reply;

int orbit_admin_call(orbit_admin_request, orbit_admin_reply *);
int orbit_admin_start(pid_t graphics_client);
#endif
