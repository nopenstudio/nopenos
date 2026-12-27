#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/orbit_admin.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define ADMIN_DIR "/run/nopenium"
#define ADMIN_SOCKET ADMIN_DIR "/admin"
#define SHELL_UID 2100u
#define ADMIN_VERSION 1u
#define CONFIRM_SECONDS 45

static const struct sockaddr_un address={.sun_family=AF_UNIX,.sun_path=ADMIN_SOCKET};

static int ready(int fd,int timeout)
{
    struct pollfd wait={.fd=fd,.events=POLLIN};
    return poll(&wait,1,timeout)>0 && (wait.revents&POLLIN);
}

int orbit_admin_call(orbit_admin_request msg,orbit_admin_reply *reply)
{
    if (!reply)
        return -EINVAL;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if (fd<0)
        return -errno;
    msg.version=ADMIN_VERSION;
    struct ucred server;
    socklen_t size=sizeof(server);
    int result=-EIO;
    if (connect(fd,(const struct sockaddr *)&address,sizeof(address))<0)
        result=-errno;
    else if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&server,&size)<0 || server.uid!=0)
        result=-EACCES;
    else if (send(fd,&msg,sizeof(msg),MSG_NOSIGNAL)==sizeof(msg) &&
             ready(fd,500) && recv(fd,reply,sizeof(*reply),MSG_TRUNC)==sizeof(*reply))
        result=reply->error;
    close(fd);
    return result;
}

static int boot_supervisor(void)
{
    if (getppid()!=1 || geteuid()!=0)
        return 0;
    char path[64];
    ssize_t bytes=readlink("/proc/1/exe",path,sizeof(path)-1);
    if (bytes<0)
        return 0;
    path[bytes]=0;
    return !strcmp(path,"/sbin/nopenruntime");
}

static int private_notes_dir(void)
{
    if (mkdir(ADMIN_DIR,0755)<0 && errno!=EEXIST)
        return -1;
    struct stat directory;
    if (lstat(ADMIN_DIR,&directory)<0 || !S_ISDIR(directory.st_mode) || directory.st_uid!=0 ||
        directory.st_mode&0022)
        return -1;
    const char *notes=ADMIN_DIR "/user-2100";
    if (mkdir(notes,0700)==0)
        return chown(notes,SHELL_UID,SHELL_UID);
    if (errno!=EEXIST || lstat(notes,&directory)<0 || !S_ISDIR(directory.st_mode) || directory.st_uid!=SHELL_UID)
        return -1;
    return 0;
}

static time_t monotonic_seconds(void)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC,&now)==0?now.tv_sec:0;
}

static void serve(int fd,pid_t client,pid_t graphics)
{
    uint32_t pending=0, action=0, serial=(uint32_t)monotonic_seconds();
    time_t expires=0;
    for (;;) {
        int connection=accept4(fd,NULL,NULL,SOCK_CLOEXEC);
        if (connection<0) {
            if (errno==EINTR) continue;
            break;
        }
        orbit_admin_request msg;
        orbit_admin_reply reply={.error=-EACCES};
        struct ucred peer;
        socklen_t peer_bytes=sizeof(peer);
        uint32_t execute=0;
        if (pending && monotonic_seconds()>=expires)
            pending=action=0;
        if (getsockopt(connection,SOL_SOCKET,SO_PEERCRED,&peer,&peer_bytes)==0 &&
            (peer.uid==0 || (peer.uid==SHELL_UID && peer.pid==client)) &&
            ready(connection,250) && recv(connection,&msg,sizeof(msg),MSG_TRUNC)==sizeof(msg) &&
            msg.version==ADMIN_VERSION) {
            switch (msg.op) {
            case ORBIT_ADMIN_STATUS:
                reply.error=0;
                break;
            case ORBIT_ADMIN_REQUEST:
                if (msg.action<ORBIT_ADMIN_STOP_GRAPHICS || msg.action>ORBIT_ADMIN_POWEROFF)
                    reply.error=-EINVAL;
                else if (pending)
                    reply.error=-EBUSY;
                else {
                    if (++serial==0) ++serial;
                    pending=serial;
                    action=msg.action;
                    expires=monotonic_seconds()+CONFIRM_SECONDS;
                    reply.error=0;
                    fputs("Orbit admin: critical request awaits root confirmation\n",stderr);
                }
                break;
            case ORBIT_ADMIN_CANCEL:
                if (pending)
                    fputs("Orbit admin: pending request cancelled\n",stderr);
                pending=action=0;
                reply.error=0;
                break;
            case ORBIT_ADMIN_APPROVE:
                if (peer.uid==0) {
                    if (!pending || msg.ticket!=pending)
                        reply.error=-ENOENT;
                    else {
                        execute=action;
                        pending=action=0;
                        reply.error=0;
                    }
                }
                break;
            default: reply.error=-EINVAL; break;
            }
        }
        reply.ticket=pending;
        reply.action=action;
        send(connection,&reply,sizeof(reply),MSG_NOSIGNAL);
        close(connection);
        if (execute==ORBIT_ADMIN_STOP_GRAPHICS && getppid()==graphics)
            kill(graphics,SIGTERM);
        else if (execute==ORBIT_ADMIN_REBOOT)
            kill(1,SIGUSR1);
        else if (execute==ORBIT_ADMIN_POWEROFF)
            kill(1,SIGTERM);
    }
}

int orbit_admin_start(pid_t graphics_client)
{
    if (!boot_supervisor() || graphics_client<=1 || private_notes_dir()<0)
        return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if (fd<0)
        return -1;
    unlink(ADMIN_SOCKET);
    mode_t mask=umask(0177);
    int result=bind(fd,(const struct sockaddr *)&address,sizeof(address));
    umask(mask);
    if (result<0 || chown(ADMIN_SOCKET,0,SHELL_UID)<0 || chmod(ADMIN_SOCKET,0660)<0 || listen(fd,4)<0) {
        close(fd);
        unlink(ADMIN_SOCKET);
        return -1;
    }
    pid_t broker=getpid();
    pid_t helper=fork();
    if (helper==0) {
        if (prctl(PR_SET_PDEATHSIG,SIGKILL)<0 || getppid()!=broker)
            _exit(1);
        /* Retain only the socket. Neither evdev nor KMS are inherited. */
        int low=fd<=3?0:close_range(3,(unsigned)fd-1,0);
        int high=close_range((unsigned)fd+1,UINT_MAX,0);
        if (low || high) {
            long max=sysconf(_SC_OPEN_MAX);
            for (int i=3;i<max;++i)
                if (i!=fd)
                    close(i);
        }
        serve(fd,graphics_client,broker);
        _exit(0);
    }
    close(fd);
    if (helper<0) {
        unlink(ADMIN_SOCKET);
        return -1;
    }
    return 0;
}
