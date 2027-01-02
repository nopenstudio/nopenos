#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/orbit_admin.h"
#include "nopenos/ota_ipc.h"
#include "nopenos/perm.h"
#include "nopenos/roots.h"
#include "nopenos/sandbox.h"
#include "nopenos/sipahi.h"
#include "nopenos/nopenium.h"

#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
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
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

static const struct sockaddr_un address={.sun_family=AF_UNIX,.sun_path=ADMIN_SOCKET};

static int ready(int fd,int timeout)
{
    struct pollfd wait={.fd=fd,.events=POLLIN};
    return poll(&wait,1,timeout)>0 && (wait.revents&POLLIN);
}

static int receive_reply(int fd, orbit_admin_reply *reply, int *fds, unsigned expected)
{
    union { struct cmsghdr align; char bytes[CMSG_SPACE(2 * sizeof(int))]; } ancillary = {0};
    struct iovec payload = {reply, sizeof(*reply)};
    struct msghdr msg = {.msg_iov=&payload,.msg_iovlen=1,.msg_control=ancillary.bytes,
                         .msg_controllen=sizeof(ancillary.bytes)};
    ssize_t bytes = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    int received[2] = {-1,-1};
    unsigned count = 0;
    bool valid = bytes == sizeof(*reply) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
    if (bytes > 0) for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) {
            valid = false;
            continue;
        }
        unsigned n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (unsigned i = 0; i < n; ++i) {
            int value;
            memcpy(&value, CMSG_DATA(c) + i * sizeof(int), sizeof(value));
            if (count < 2)
                received[count++] = value;
            else {
                close(value);
                valid = false;
            }
        }
    }
    if (valid && count == (reply->error ? 0u : expected)) {
        for (unsigned i = 0; i < count; ++i)
            fds[i] = received[i];
        return reply->error;
    }
    for (unsigned i = 0; i < count; ++i)
        close(received[i]);
    return -EPROTO;
}

static int admin_exchange(orbit_admin_request msg, orbit_admin_reply *reply, int *fds, unsigned expected)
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
    else if (send(fd,&msg,sizeof(msg),MSG_NOSIGNAL)==sizeof(msg) && ready(fd,expected?3000:500))
        result=receive_reply(fd,reply,fds,expected);
    close(fd);
    return result;
}

int orbit_admin_call(orbit_admin_request msg,orbit_admin_reply *reply)
{
    return admin_exchange(msg, reply, NULL, 0);
}

int orbit_admin_launch(unsigned slot, orbit_admin_reply *reply, int fds[2])
{
    if (!fds || slot >= ORBIT_WORKER_COUNT)
        return -EINVAL;
    return admin_exchange((orbit_admin_request){.op=ORBIT_WORKER_START,.action=slot}, reply, fds, 2);
}

int orbit_admin_resize(uint32_t uid,uint32_t width,uint32_t height,orbit_admin_reply *reply,int *fd)
{
    if (!fd || width>ORBIT_WORKER_WIDTH || height>ORBIT_WORKER_HEIGHT)
        return -EINVAL;
    return admin_exchange((orbit_admin_request){.op=ORBIT_WORKER_RESIZE,.ticket=uid,
                                                .action=width | (height<<16)},reply,fd,1);
}

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
#define DATA_SEALS (F_SEAL_SEAL | F_SEAL_EXEC)
#define FRAME_SEALS (DATA_SEALS | F_SEAL_GROW | F_SEAL_SHRINK)

static int buffer_valid(int fd,int writable,int required,off_t bytes)
{
    struct stat info;
    int flags = fcntl(fd,F_GETFL), seals = fcntl(fd,F_GET_SEALS);
    return flags >= 0 && (flags & O_ACCMODE) == (writable ? O_RDWR : O_RDONLY) &&
        seals >= 0 && (seals & required) == required &&
        fstat(fd,&info) == 0 && S_ISREG(info.st_mode) && (info.st_mode & 0777) == 0600 &&
        (bytes < 0 || info.st_size == bytes);
}

static bool surface_size(uint32_t width,uint32_t height)
{
    return width>=ORBIT_WORKER_WIDTH/2 && width<=ORBIT_WORKER_WIDTH &&
           height>=ORBIT_WORKER_HEIGHT/2 && height<=ORBIT_WORKER_HEIGHT &&
           width*ORBIT_WORKER_HEIGHT==height*ORBIT_WORKER_WIDTH;
}

int orbit_frame_valid(int fd,int writable,uint32_t width,uint32_t height)
{
    return surface_size(width,height) && buffer_valid(fd,writable,FRAME_SEALS,(off_t)width*height*4);
}

int orbit_worker_arena_valid(int fd)
{
    return buffer_valid(fd,1,DATA_SEALS,-1);
}

static int data_buffer(const char *name,off_t bytes,int seals)
{
    int fd = memfd_create(name,MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    if (fd < 0)
        return -errno;
    if (fchmod(fd,0600) == 0 && ftruncate(fd,bytes) == 0 &&
        fcntl(fd,F_ADD_SEALS,seals) == 0)
        return fd;
    int error = errno;
    close(fd);
    return -error;
}

static int orbit_frame_buffer(uint32_t width,uint32_t height,int fds[2])
{
    int writefd = data_buffer("orbit-pixels",(off_t)width*height*4,FRAME_SEALS);
    if (writefd < 0)
        return writefd;
    int readfd = -1, status = -EIO;
    char path[48];
    snprintf(path,sizeof(path),"/proc/self/fd/%d",writefd);
    readfd = open(path,O_RDONLY | O_CLOEXEC);
    if (orbit_frame_valid(writefd,1,width,height) && orbit_frame_valid(readfd,0,width,height)) {
        fds[0] = writefd;
        fds[1] = readfd;
        return 0;
    }
    if (readfd >= 0)
        close(readfd);
    close(writefd);
    return status;
}

int orbit_worker_surface(int channel,unsigned slot,uint32_t serial,uint32_t width,uint32_t height,int *readfd)
{
    if (!readfd || slot>=ORBIT_WORKER_COUNT || !serial || !surface_size(width,height))
        return -EINVAL;
    int pixels[2];
    int status = orbit_frame_buffer(width,height,pixels);
    if (status < 0)
        return status;
    struct npi_message configure = {.op=NPI_CONFIGURE,.id=slot,.serial=serial,.a=width,.b=height};
    status = npi_send(channel,&configure,pixels[0]) < 0 ? -errno : 0;
    close(pixels[0]);
    if (status < 0)
        close(pixels[1]);
    else
        *readfd = pixels[1];
    return status;
}

int orbit_worker_buffers(int channel,unsigned slot,int *readfd)
{
    /* The driver grows its private backing within the worker memory cgroup.
       This file is never mapped by the shell or attached to a frame. */
    int arena = data_buffer("orbit-vulkan",0,DATA_SEALS);
    if (arena < 0)
        return arena;
    struct npi_message backing = {.op=NPI_CONFIGURE,.id=slot};
    int status = npi_send(channel,&backing,arena) < 0 ? -errno :
        orbit_worker_surface(channel,slot,1,ORBIT_WORKER_WIDTH,ORBIT_WORKER_HEIGHT,readfd);
    close(arena);
    return status;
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
    return !strcmp(path,MAGMA_ROOT "/nopenruntime");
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

static int child_list(pid_t client,pid_t children[128],unsigned *count)
{
    char path[96];
    snprintf(path,sizeof(path),"/proc/%ld/task/%ld/children",(long)client,(long)client);
    FILE *file=fopen(path,"r");
    if (!file) return -errno;
    *count=0;
    long pid;
    while (*count<128 && fscanf(file,"%ld",&pid)==1)
        if (pid>1 && pid<=INT_MAX && getpgid((pid_t)pid)==pid)
            children[(*count)++]=(pid_t)pid;
    fclose(file);
    return 0;
}

static int group_operation(pid_t client,const orbit_admin_request *msg)
{
    if (msg->action<=1 || msg->action>INT_MAX)
        return -EPERM;
    pid_t children[128],target=(pid_t)msg->action;
    unsigned count=0;
    int rc=child_list(client,children,&count);
    if (rc<0) return rc;
    unsigned i=0;
    while (i<count && children[i]!=target) ++i;
    if (i==count) return -EPERM;
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
    int leader=(int)syscall(SYS_pidfd_open,target,0);
    if (leader<0) return -errno;
    rc=child_list(client,children,&count);
    i=0;
    while (i<count && children[i]!=target) ++i;
    if (rc<0 || i==count || ready(leader,0)) {
        close(leader);
        return -ESRCH;
    }
    if (msg->op==ORBIT_ADMIN_AFFINITY) {
        if (msg->ticket>=CPU_SETSIZE) {
            close(leader);
            return -EINVAL;
        }
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(msg->ticket,&set);
        rc=sched_setaffinity(target,sizeof(set),&set)==0?0:-errno;
        close(leader);
        return rc;
    }
    int signal=msg->op==ORBIT_ADMIN_FREEZE?SIGSTOP:msg->op==ORBIT_ADMIN_THAW?SIGCONT:SIGTERM;
    DIR *proc=opendir("/proc");
    if (!proc) {
        close(leader);
        return -errno;
    }
    // Send to members first. The live child leader pins the group identity.
    struct dirent *entry;
    while (!ready(leader,0) && (entry=readdir(proc))) {
        char *end;
        long pid=strtol(entry->d_name,&end,10);
        if (*end || pid<=1 || pid>INT_MAX || pid==target || getpgid((pid_t)pid)!=target)
            continue;
        int member=(int)syscall(SYS_pidfd_open,(pid_t)pid,0);
        if (member>=0) {
            if (!ready(leader,0) && getpgid((pid_t)pid)==target) {
                if (signal==SIGTERM) syscall(SYS_pidfd_send_signal,member,SIGCONT,NULL,0);
                syscall(SYS_pidfd_send_signal,member,signal,NULL,0);
            }
            close(member);
        }
    }
    closedir(proc);
    if (signal==SIGTERM) syscall(SYS_pidfd_send_signal,leader,SIGCONT,NULL,0);
    rc=syscall(SYS_pidfd_send_signal,leader,signal,NULL,0)==0?0:-errno;
    close(leader);
    return rc;
#else
    return -EOPNOTSUPP;
#endif
}

/* PID is a routing value. Both references must still name live tasks.
 * The expected pidfd was acquired before the broker could reap the shell. */
static bool authenticated_shell(int connection, const struct ucred *peer, pid_t client, int lifetime)
{
    if (peer->uid != SHELL_UID || peer->pid != client)
        return false;
    int peerfd = -1;
    socklen_t size = sizeof(peerfd);
    if (getsockopt(connection, SOL_SOCKET, SO_PEERPIDFD, &peerfd, &size) < 0)
        return false;
    struct pollfd tasks[] = {{lifetime, POLLIN, 0}, {peerfd, POLLIN, 0}};
    bool live = peerfd >= 0 && size == sizeof(peerfd) && poll(tasks, 2, 0) == 0;
    if (peerfd >= 0)
        close(peerfd);
    return live;
}

typedef struct { pid_t pid; uid_t uid; int channel; uint32_t serial; } launched_worker;

static void reap_workers(launched_worker workers[ORBIT_WORKER_COUNT])
{
    for (unsigned i = 0; i < ORBIT_WORKER_COUNT; ++i) {
        int status;
        if (workers[i].pid && waitpid(workers[i].pid,&status,WNOHANG) == workers[i].pid) {
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
                fprintf(stderr,"Magma: Orbit worker pid=%ld uid=%u wait_status=%d\n",
                        (long)workers[i].pid,(unsigned)workers[i].uid,status);
            close(workers[i].channel);
            magma_app_cgroup_remove(workers[i].uid);
            workers[i] = (launched_worker){0};
        }
    }
}

static uid_t reserve_worker_uid(uid_t *next)
{
    const char dir[] = ADMIN_DIR "/worker-ids";
    if (mkdir(dir,0700) < 0 && errno != EEXIST)
        return 0;
    int parent = open(dir,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent < 0)
        return 0;
    uid_t uid = 0;
    while (*next <= MAGMA_APP_UID_LAST) {
        uid_t candidate = (*next)++;
        char name[16];
        snprintf(name,sizeof(name),"%u",(unsigned)candidate);
        if (mkdirat(parent,name,0700) == 0) {
            uid = candidate;
            break;
        }
        if (errno != EEXIST)
            break;
    }
    close(parent);
    return uid;
}

static int launch_worker(unsigned slot, uid_t *next, launched_worker *worker, int fds[2])
{
    if (worker->pid)
        return -EBUSY;
    uid_t uid = reserve_worker_uid(next);
    if (!uid)
        return -ENOSPC;
    int rc = magma_app_cgroup_create(uid), pixels = -1, control = -1, ends[2] = {-1,-1};
    if (!rc && socketpair(AF_UNIX,SOCK_SEQPACKET | SOCK_CLOEXEC,0,ends) < 0)
        rc = -errno;
    if (!rc)
        rc = orbit_worker_buffers(ends[0],slot,&pixels);
    if (!rc) {
        control = fcntl(ends[0],F_DUPFD_CLOEXEC,3);
        if (control < 0)
            rc = -errno;
    }
    if (!rc) {
        pid_t supervisor = getpid();
        pid_t child = fork();
        if (!child) {
            close(ends[0]);
            close(pixels);
            close(control);
            int input = open("/dev/null",O_RDONLY | O_CLOEXEC);
            int output = open("/dev/console",O_WRONLY | O_NOCTTY | O_CLOEXEC);
            char channel[24], type[16];
            snprintf(channel,sizeof(channel),"%d",ends[1]);
            snprintf(type,sizeof(type),"%u",slot);
            sigset_t set;
            sigemptyset(&set);
            if (input < 0 || output < 0 || dup2(input,STDIN_FILENO) < 0 ||
                dup2(output,STDOUT_FILENO) < 0 || dup2(output,STDERR_FILENO) < 0 ||
                sigprocmask(SIG_SETMASK,&set,NULL) < 0 || setsid() < 0 ||
                magma_sandbox_enter(uid,false,MAGMA_PROFILE_B) < 0 ||
                prctl(PR_SET_PDEATHSIG,SIGKILL) < 0 || getppid() != supervisor ||
                fcntl(ends[1],F_SETFD,0) < 0)
                _exit(125);
            execl(MAGMA_ROOT "/nopenium-orbit","nopenium-orbit","--worker",channel,type,
                  "/usr/share/nopenium/launch.app",(char *)NULL);
            _exit(126);
        }
        if (child > 0) {
            close(ends[1]);
            fds[0] = ends[0];
            fds[1] = pixels;
            *worker = (launched_worker){child,uid,control,1};
            return 0;
        }
        rc = -errno;
    }
    if (pixels >= 0)
        close(pixels);
    if (control >= 0)
        close(control);
    for (unsigned i = 0; i < 2; ++i) {
        if (ends[i] >= 0) close(ends[i]);
    }
    magma_app_cgroup_remove(uid);
    return rc;
}

static int resize_worker(launched_worker workers[ORBIT_WORKER_COUNT], const orbit_admin_request *msg,
                         orbit_admin_reply *reply,int *fd)
{
    for (unsigned i = 0; i < ORBIT_WORKER_COUNT; ++i) {
        launched_worker *worker=&workers[i];
        if (!worker->pid || worker->uid!=msg->ticket)
            continue;
        uint32_t serial=worker->serial+1;
        int status=orbit_worker_surface(worker->channel,i,serial,msg->action & 0xffffu,msg->action>>16,fd);
        if (!status)
            reply->action=worker->serial=serial;
        return status;
    }
    return -ESRCH;
}

static int worker_command(launched_worker workers[ORBIT_WORKER_COUNT], const orbit_admin_request *msg)
{
    for (unsigned i = 0; i < ORBIT_WORKER_COUNT; ++i) {
        launched_worker *w = &workers[i];
        if (!w->pid || w->uid != msg->ticket)
            continue;
        if (msg->op == ORBIT_WORKER_KILL)
            return kill(w->pid,SIGKILL) < 0 ? -errno : 0;
        if (msg->op == ORBIT_WORKER_AFFINITY) {
            if (msg->action >= CPU_SETSIZE)
                return -EINVAL;
            cpu_set_t cpus;
            CPU_ZERO(&cpus);
            CPU_SET(msg->action,&cpus);
            return sched_setaffinity(w->pid,sizeof(cpus),&cpus) < 0 ? -errno : 0;
        }
        return magma_app_cgroup_freeze(w->uid,msg->op==ORBIT_WORKER_FREEZE);
    }
    return -ESRCH;
}

static void send_admin_reply(int fd, orbit_admin_reply *reply, int fds[2])
{
    if (fds[0] < 0) {
        (void)send(fd,reply,sizeof(*reply),MSG_NOSIGNAL);
        return;
    }
    union { struct cmsghdr align; char bytes[CMSG_SPACE(2 * sizeof(int))]; } control = {0};
    struct iovec payload = {reply,sizeof(*reply)};
    struct msghdr msg = {.msg_iov=&payload,.msg_iovlen=1,.msg_control=control.bytes,
                         .msg_controllen=sizeof(control.bytes)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    size_t bytes=(fds[1]>=0?2u:1u)*sizeof(int);
    msg.msg_controllen=CMSG_SPACE(bytes);
    c->cmsg_len = CMSG_LEN(bytes);
    memcpy(CMSG_DATA(c),fds,bytes);
    (void)sendmsg(fd,&msg,MSG_NOSIGNAL);
    close(fds[0]);
    if (fds[1]>=0)
        close(fds[1]);
}

static void serve(int fd,pid_t client,pid_t graphics,int lifetime)
{
    uint32_t pending=0, action=0, serial=(uint32_t)monotonic_seconds();
    time_t expires=0;
    uid_t next_uid = MAGMA_ORBIT_UID_FIRST;
    launched_worker workers[ORBIT_WORKER_COUNT] = {0};
    sigset_t children;
    sigemptyset(&children);
    sigaddset(&children,SIGCHLD);
    if (sigprocmask(SIG_BLOCK,&children,NULL)<0)
        return;
    int child_events=signalfd(-1,&children,SFD_CLOEXEC | SFD_NONBLOCK);
    if (child_events<0)
        return;
    for (;;) {
        reap_workers(workers);
        struct pollfd signals[] = {{fd,POLLIN,0},{lifetime,POLLIN,0},{child_events,POLLIN,0}};
        int events = poll(signals,3,-1);
        if (events < 0 && errno == EINTR)
            continue;
        if (events < 0 || signals[1].revents)
            break;
        if (signals[2].revents & POLLIN) {
            struct signalfd_siginfo info;
            ssize_t bytes=read(child_events,&info,sizeof(info));
            if (bytes==(ssize_t)sizeof(info))
                reap_workers(workers);
            else if (bytes<0 && errno!=EAGAIN && errno!=EINTR)
                break;
        }
        if (!(signals[0].revents & POLLIN))
            continue;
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
        int fds[2] = {-1,-1};
        bool extended=false;
        if (pending && monotonic_seconds()>=expires)
            pending=action=0;
        if (getsockopt(connection,SOL_SOCKET,SO_PEERCRED,&peer,&peer_bytes)==0 &&
            (peer.uid==0 || authenticated_shell(connection, &peer, client, lifetime)) &&
            ready(connection,250) && recv(connection,&msg,sizeof(msg),MSG_TRUNC)==sizeof(msg) &&
            msg.version==ADMIN_VERSION) {
            switch (msg.op) {
            case ORBIT_WORKER_START:
                if (peer.uid == SHELL_UID && msg.action < ORBIT_WORKER_COUNT && !msg.ticket) {
                    launched_worker *w = &workers[msg.action];
                    reply.error = launch_worker(msg.action,&next_uid,w,fds);
                    if (!reply.error) {
                        reply.action = (uint32_t)w->pid;
                        reply.ticket = w->uid;
                        extended = true;
                    }
                }
                break;
            case ORBIT_WORKER_RESIZE:
                if (peer.uid==SHELL_UID) {
                    reply.error=resize_worker(workers,&msg,&reply,&fds[0]);
                    extended=!reply.error;
                }
                break;
            case ORBIT_WORKER_FREEZE: case ORBIT_WORKER_THAW:
            case ORBIT_WORKER_KILL: case ORBIT_WORKER_AFFINITY:
                if (peer.uid == SHELL_UID || peer.uid == 0)
                    reply.error = worker_command(workers,&msg);
                break;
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
                if (msg.ticket && msg.ticket!=pending) {
                    reply.error=-ENOENT;
                    break;
                }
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
            case ORBIT_ADMIN_SESSION:
                extended=true;
                reply.ticket=(uint32_t)client;
                reply.action=(uint32_t)graphics;
                reply.error=0;
                break;
            case ORBIT_ADMIN_CHILD: {
                extended=true;
                unsigned number = 0;
                reply.error = -ENOENT;
                for (unsigned i = 0; i < ORBIT_WORKER_COUNT; ++i)
                    if (workers[i].pid && number++ == msg.ticket) {
                        reply.ticket = (uint32_t)workers[i].pid;
                        reply.error = 0;
                        break;
                    }
                break;
            }
            case ORBIT_ADMIN_FREEZE: case ORBIT_ADMIN_THAW:
            case ORBIT_ADMIN_AFFINITY: case ORBIT_ADMIN_TERMINATE:
                if (peer.uid==0) {
                    unsigned slot = 0;
                    while (slot < ORBIT_WORKER_COUNT && (!workers[slot].pid || (uint32_t)workers[slot].pid != msg.action))
                        ++slot;
                    if (slot < ORBIT_WORKER_COUNT) {
                        static const unsigned actions[] = {ORBIT_WORKER_FREEZE, ORBIT_WORKER_THAW,
                                                           ORBIT_WORKER_AFFINITY, ORBIT_WORKER_KILL};
                        orbit_admin_request command = {.op=actions[msg.op-ORBIT_ADMIN_FREEZE],
                                                         .ticket=workers[slot].uid,.action=msg.ticket};
                        reply.error = worker_command(workers,&command);
                    } else {
                        reply.error = group_operation(client,&msg);
                    }
                }
                break;
            default: reply.error=-EINVAL; break;
            }
        }
        if (!extended) {
            reply.ticket=pending;
            reply.action=action;
        }
        send_admin_reply(connection,&reply,fds);
        close(connection);
        if (execute==ORBIT_ADMIN_STOP_GRAPHICS && getppid()==graphics)
            kill(graphics,SIGTERM);
        else if (execute==ORBIT_ADMIN_REBOOT)
            kill(1,SIGUSR1);
        else if (execute==ORBIT_ADMIN_POWEROFF)
            kill(1,SIGTERM);
    }
    close(child_events);
    for (unsigned i = 0; i < ORBIT_WORKER_COUNT; ++i)
        if (workers[i].pid) {
            close(workers[i].channel);
            magma_app_cgroup_remove(workers[i].uid);
            (void)kill(workers[i].pid,SIGKILL);
            while (waitpid(workers[i].pid,NULL,0) < 0 && errno == EINTR) {}
            magma_app_cgroup_remove(workers[i].uid);
        }
}

static void close_except_two(int a, int b)
{
    unsigned first = a < b ? (unsigned)a : (unsigned)b;
    unsigned last = a < b ? (unsigned)b : (unsigned)a;
    int closed = 0;
#ifdef SYS_close_range
    long low = first <= 3 ? 0 : syscall(SYS_close_range, 3u, first - 1, 0u);
    long middle = last <= first + 1 ? 0 : syscall(SYS_close_range, first + 1, last - 1, 0u);
    long high = syscall(SYS_close_range, last + 1, UINT_MAX, 0u);
    closed = !low && !middle && !high;
#endif
    if (!closed) {
        long max = sysconf(_SC_OPEN_MAX);
        for (int i = 3; i < max; ++i)
            if (i != a && i != b)
                close(i);
    }
}

static void start_ota_broker(pid_t graphics_client, pid_t broker)
{
    if (access("/sbin/nopen-ota", X_OK) != 0)
        return;
#ifdef SYS_pidfd_open
    int lifetime = (int)syscall(SYS_pidfd_open, graphics_client, 0);
#else
    int lifetime = -1;
#endif
    if (lifetime < 0)
        return;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        close(lifetime);
        return;
    }
    struct sockaddr_un ota_addr = {.sun_family = AF_UNIX};
    snprintf(ota_addr.sun_path, sizeof(ota_addr.sun_path), "%s", MAGMA_OTA_SOCKET);
    unlink(MAGMA_OTA_SOCKET);
    mode_t mask = umask(0177);
    int result = bind(fd, (const struct sockaddr *)&ota_addr, sizeof(ota_addr));
    umask(mask);
    if (result < 0 || chown(MAGMA_OTA_SOCKET, 0, SHELL_UID) < 0 ||
        chmod(MAGMA_OTA_SOCKET, 0660) < 0 || listen(fd, 4) < 0) {
        close(fd);
        close(lifetime);
        unlink(MAGMA_OTA_SOCKET);
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != broker)
            _exit(1);
        close_except_two(fd, lifetime);
        if (fcntl(fd, F_SETFD, 0) < 0 || fcntl(lifetime, F_SETFD, 0) < 0)
            _exit(1);
        char sock_arg[24], life_arg[24], pid_arg[24];
        snprintf(sock_arg, sizeof(sock_arg), "%d", fd);
        snprintf(life_arg, sizeof(life_arg), "%d", lifetime);
        snprintf(pid_arg, sizeof(pid_arg), "%ld", (long)graphics_client);
        execl("/sbin/nopen-ota", "nopen-ota", "serve", sock_arg, life_arg, pid_arg, (char *)NULL);
        _exit(126);
    }
    close(fd);
    close(lifetime);
    if (child < 0)
        unlink(MAGMA_OTA_SOCKET);
}

static void start_perm_broker(pid_t graphics_client, pid_t broker)
{
#ifdef SYS_pidfd_open
    int lifetime = (int)syscall(SYS_pidfd_open, graphics_client, 0);
#else
    int lifetime = -1;
#endif
    if (lifetime < 0)
        return;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        close(lifetime);
        return;
    }
    struct sockaddr_un perm_addr = {.sun_family = AF_UNIX};
    snprintf(perm_addr.sun_path, sizeof(perm_addr.sun_path), "%s", MAGMA_PERM_SOCKET);
    unlink(MAGMA_PERM_SOCKET);
    mode_t mask = umask(0177);
    int result = bind(fd, (const struct sockaddr *)&perm_addr, sizeof(perm_addr));
    umask(mask);
    if (result < 0 || chown(MAGMA_PERM_SOCKET, 0, SHELL_UID) < 0 ||
        chmod(MAGMA_PERM_SOCKET, 0660) < 0 || listen(fd, 8) < 0) {
        close(fd);
        close(lifetime);
        unlink(MAGMA_PERM_SOCKET);
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != broker)
            _exit(1);
        close_except_two(fd, lifetime);
        magma_perm_store store;
        magma_perm_store_init(&store, KABUK_ROOT);
        const char *policy_file = KABUK_BRIDGE "/izinler.conf";
        if (magma_perm_store_load(&store, policy_file) < 0)
            (void)magma_perm_store_save(&store, policy_file);
        magma_perm_auth auth = {
            .ui_uid = SHELL_UID,
            .ui_pid = graphics_client,
            .ui_lifetime_pidfd = lifetime,
            .kaptan_uid = SHELL_UID,
            .kaptan_pid = graphics_client,
            .kaptan_lifetime_pidfd = lifetime,
            .allow_root = true,
            .grant_os_us = true
        };
        fprintf(stderr, "nopen-perm: IPC broker ready landlock_abi=%d\n", magma_perm_landlock_abi());
        magma_perm_serve_loop(fd, lifetime, &store, &auth, policy_file);
        close(fd);
        close(lifetime);
        _exit(0);
    }
    close(fd);
    close(lifetime);
    if (child < 0)
        unlink(MAGMA_PERM_SOCKET);
}

static void start_sipahi_broker(pid_t graphics_client, pid_t broker)
{
#ifdef SYS_pidfd_open
    int lifetime = (int)syscall(SYS_pidfd_open, graphics_client, 0);
#else
    int lifetime = -1;
#endif
    if (lifetime < 0)
        return;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        close(lifetime);
        return;
    }
    struct sockaddr_un sipahi_addr = {.sun_family = AF_UNIX};
    snprintf(sipahi_addr.sun_path, sizeof(sipahi_addr.sun_path), "%s", SIPAHI_IPC_SOCKET);
    unlink(SIPAHI_IPC_SOCKET);
    mode_t mask = umask(0177);
    int result = bind(fd, (const struct sockaddr *)&sipahi_addr, sizeof(sipahi_addr));
    umask(mask);
    if (result < 0 || chown(SIPAHI_IPC_SOCKET, 0, SHELL_UID) < 0 ||
        chmod(SIPAHI_IPC_SOCKET, 0660) < 0 || listen(fd, 8) < 0) {
        close(fd);
        close(lifetime);
        unlink(SIPAHI_IPC_SOCKET);
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != broker)
            _exit(1);
        close_except_two(fd, lifetime);
        sipahi_broker_state *state = calloc(1, sizeof(*state));
        if (!state)
            _exit(1);
        sipahi_broker_init(state, MAGMA_APP_UID_FIRST + 100u, SHELL_UID,
                           "/sys/fs/cgroup/MagmaApps",
                           KABUK_BRIDGE "/sipahi.state",
                           KABUK_BRIDGE "/sipahi.audit");
        if (sipahi_broker_load(state) < 0)
            (void)sipahi_broker_save(state);
        sipahi_ipc_auth auth = {
            .parent_uid = SHELL_UID,
            .parent_pid = graphics_client,
            .parent_lifetime_pidfd = lifetime,
            .bekci_uid = SHELL_UID,
            .bekci_pid = 0,
            .bekci_lifetime_pidfd = -1,
            .child_uid = state->time_policy.child_uid,
            .allow_root = true
        };
        fprintf(stderr, "nopen-sipahi: SIPAHI-002 IPC broker ready dev_mode=%u\n",
                (unsigned)state->dev_mode);
        sipahi_ipc_serve_loop(fd, lifetime, state, &auth);
        sipahi_secure_zero(state, sizeof(*state));
        free(state);
        close(fd);
        close(lifetime);
        _exit(0);
    }
    close(fd);
    close(lifetime);
    if (child < 0)
        unlink(SIPAHI_IPC_SOCKET);
}

int orbit_admin_start(pid_t graphics_client)
{
    if (!boot_supervisor() || graphics_client<=1 || private_notes_dir()<0)
        return -1;
#ifdef SYS_pidfd_open
    int lifetime = (int)syscall(SYS_pidfd_open, graphics_client, 0);
#else
    int lifetime = -1;
#endif
    if (lifetime < 0)
        return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if (fd<0) {
        close(lifetime);
        return -1;
    }
    unlink(ADMIN_SOCKET);
    mode_t mask=umask(0177);
    int result=bind(fd,(const struct sockaddr *)&address,sizeof(address));
    umask(mask);
    if (result<0 || chown(ADMIN_SOCKET,0,SHELL_UID)<0 || chmod(ADMIN_SOCKET,0660)<0 || listen(fd,4)<0) {
        close(fd);
        close(lifetime);
        unlink(ADMIN_SOCKET);
        return -1;
    }
    pid_t broker=getpid();
    pid_t helper=fork();
    if (helper==0) {
        if (prctl(PR_SET_PDEATHSIG,SIGKILL)<0 || getppid()!=broker)
            _exit(1);
        /* Keep the lifetime reference and the listener. Neither evdev nor KMS are inherited. */
        close_except_two(fd, lifetime);
        serve(fd, graphics_client, broker, lifetime);
        _exit(0);
    }
    close(fd);
    close(lifetime);
    if (helper<0) {
        unlink(ADMIN_SOCKET);
        return -1;
    }
    start_ota_broker(graphics_client, broker);
    start_perm_broker(graphics_client, broker);
    start_sipahi_broker(graphics_client, broker);
    return 0;
}
