#ifndef NOPENOS_ORBIT_ADMIN_H
#define NOPENOS_ORBIT_ADMIN_H
#include <stdint.h>
#include <sys/types.h>

enum orbit_admin_op {
    ORBIT_ADMIN_STATUS=1, ORBIT_ADMIN_REQUEST, ORBIT_ADMIN_APPROVE, ORBIT_ADMIN_CANCEL,
    ORBIT_ADMIN_SESSION, ORBIT_ADMIN_CHILD, ORBIT_ADMIN_FREEZE, ORBIT_ADMIN_THAW,
    ORBIT_ADMIN_AFFINITY, ORBIT_ADMIN_TERMINATE,
    ORBIT_WORKER_START, ORBIT_WORKER_FREEZE, ORBIT_WORKER_THAW, ORBIT_WORKER_AFFINITY, ORBIT_WORKER_KILL,
    ORBIT_WORKER_RESIZE
};
enum orbit_admin_action { ORBIT_ADMIN_STOP_GRAPHICS=1, ORBIT_ADMIN_REBOOT, ORBIT_ADMIN_POWEROFF };
typedef struct {
    uint32_t version, op, action, ticket;
} orbit_admin_request;
typedef struct {
    int32_t error;
    uint32_t ticket, action;
} orbit_admin_reply;

enum { ORBIT_WORKER_COUNT = 5, ORBIT_WORKER_WIDTH = 512, ORBIT_WORKER_HEIGHT = 320 };
#define ORBIT_WORKER_BYTES (ORBIT_WORKER_WIDTH * ORBIT_WORKER_HEIGHT * 4u)
/* Launch returns a pre-authenticated channel and a read-only pixel buffer. */
int orbit_admin_launch(unsigned slot, orbit_admin_reply *, int fds[2]);
int orbit_admin_resize(uint32_t uid,uint32_t width,uint32_t height,orbit_admin_reply *,int *fd);
int orbit_frame_valid(int fd,int writable,uint32_t width,uint32_t height);
int orbit_worker_buffers(int channel, unsigned slot, int *readfd);
int orbit_worker_surface(int channel,unsigned slot,uint32_t serial,uint32_t width,uint32_t height,int *readfd);
int orbit_worker_arena_valid(int fd);

int orbit_admin_call(orbit_admin_request, orbit_admin_reply *);
int orbit_admin_start(pid_t graphics_client);
#endif
