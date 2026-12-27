#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "internal4.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    shell4 *shell;
    pid_t pid;
    int input,output,error,pidfd,exit_code;
    bool done;
} child4;

static void close_fd(int *fd)
{
    if (*fd>=0) close(*fd);
    *fd=-1;
}

static void refresh(child4 *job)
{
    if (job->done) return;
    siginfo_t result={0};
    if (waitid(P_PID,(id_t)job->pid,&result,WEXITED|WNOWAIT|WNOHANG)<0) {
        if (errno==ECHILD) { job->done=true; job->exit_code=127; }
        return;
    }
    if (result.si_pid!=job->pid) return;
    /* Pin the process-group leader until remaining members are stopped. */
    kill(-job->pid,SIGKILL);
    int code;
    if (waitpid(job->pid,&code,WNOHANG)==job->pid) {
        job->done=true;
        job->exit_code=WIFEXITED(code)?WEXITSTATUS(code):128+WTERMSIG(code);
    }
}

static void drop_child(nopen_api_ctx_t *ctx,void *data)
{
    (void)ctx;
    child4 *job=data;
    if (job->shell->foreground==job) job->shell->foreground=NULL;
    refresh(job);
    if (!job->done) {
        kill(-job->pid,SIGTERM);
        if (job->pidfd>=0) {
            struct pollfd ready={.fd=job->pidfd,.events=POLLIN};
            poll(&ready,1,120);
        }
        refresh(job);
        if (!job->done) {
            kill(-job->pid,SIGKILL);
            if (job->pidfd<0) kill(job->pid,SIGKILL);
            while (waitpid(job->pid,NULL,0)<0 && errno==EINTR) {}
        }
    }
    close_fd(&job->input);
    close_fd(&job->output);
    close_fd(&job->error);
    close_fd(&job->pidfd);
    --job->shell->children;
    free(job);
}

static void free_args(char **items,size_t count)
{
    for (size_t i=0;i<count;++i) free(items[i]);
}

static npa_status clone_span(npa_span span,char **out)
{
    char text[NPA4_MAX_LINE+1];
    npa_status rc=npa4_text(span,text,sizeof(text));
    if (rc==NPA_OK) {
        *out=strdup(text);
        if (!*out) rc=NPA_NOMEM;
    }
    return rc;
}

static bool valid_key(npa_span key)
{
    return key.data && key.len && key.len<=128 && !memchr(key.data,'=',key.len) &&
           !memchr(key.data,'\0',key.len);
}

static npa_status env_entry(npa_span key,npa_span val,char **out)
{
    if (!valid_key(key) || val.len>NPA4_MAX_LINE || (val.len && !val.data))
        return NPA_INVALID;
    if ((key.len>=3 && !memcmp(key.data,"LD_",3)) ||
        (key.len==14 && !memcmp(key.data,"GLIBC_TUNABLES",14)))
        return NPA_DENIED;
    char literal[NPA4_MAX_LINE+130];
    npa_status rc=npa4_text(key,literal,sizeof(literal));
    if (rc==NPA_OK) rc=npa4_text(val,literal+key.len+1,sizeof(literal)-key.len-1);
    if (rc!=NPA_OK) return rc;
    literal[key.len]='=';
    *out=strdup(literal);
    return *out?NPA_OK:NPA_NOMEM;
}

static bool key_matches(const char *current,npa_span key)
{
    size_t size=strcspn(current,"=");
    return size==key.len && !memcmp(current,key.data,size);
}

static size_t env_find(char *const *table,size_t count,npa_span key)
{
    size_t index=0;
    while (index<count && !key_matches(table[index],key)) ++index;
    return index;
}

npa_status npa4_env_get(nopen_api_ctx_t *ctx,npa_handle h,npa_span key,npa_buf *out)
{
    if (!out || !valid_key(key)) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_PROCESS,h,&shell);
    if (rc!=NPA_OK) return rc;
    size_t at=env_find(shell->environment,shell->env_count,key);
    if (at==shell->env_count) return NPA_NOT_FOUND;
    const char *value=shell->environment[at]+key.len+1;
    size_t bytes=strlen(value);
    rc=npa_alloc_buf(bytes,out);
    if (rc==NPA_OK) memcpy(out->data,value,bytes);
    return rc;
}

npa_status npa4_env_set(nopen_api_ctx_t *ctx,npa_handle h,npa_span key,npa_span value)
{
    if (!valid_key(key)) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_PROCESS,h,&shell);
    if (rc!=NPA_OK) return rc;
    size_t at=env_find(shell->environment,shell->env_count,key);
    if (at==NPA4_MAX_ENV) return NPA_LIMIT;
    char *entry=NULL;
    rc=env_entry(key,value,&entry);
    if (rc==NPA_OK) {
        free(shell->environment[at]);
        shell->environment[at]=entry;
        if (at==shell->env_count) ++shell->env_count;
    }
    return rc;
}

npa_status npa4_env_remove(nopen_api_ctx_t *ctx,npa_handle h,npa_span key)
{
    if (!valid_key(key)) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_PROCESS,h,&shell);
    if (rc!=NPA_OK) return rc;
    size_t at=env_find(shell->environment,shell->env_count,key);
    if (at<shell->env_count) {
        free(shell->environment[at]);
        memmove(shell->environment+at,shell->environment+at+1,(shell->env_count-at)*sizeof(char *));
        --shell->env_count;
    }
    return NPA_OK;
}

npa_status npa4_env_list(nopen_api_ctx_t *ctx,npa_handle h,npa_value *out)
{
    if (!out) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_PROCESS,h,&shell);
    if (rc!=NPA_OK) return rc;
    npa_pair *pairs=calloc(shell->env_count?shell->env_count:1,sizeof(*pairs));
    if (!pairs) return NPA_NOMEM;
    size_t i=0;
    for (;i<shell->env_count && rc==NPA_OK;++i) {
        char *entry=shell->environment[i], *split=strchr(entry,'=');
        rc=npa_string((npa_span){entry,(size_t)(split-entry)},&pairs[i].key);
        if (rc==NPA_OK) rc=npa_string((npa_span){split+1,strlen(split+1)},&pairs[i].value);
    }
    if (rc==NPA_OK) rc=npa_object(pairs,i,out);
    if (rc!=NPA_OK) {
        for (size_t j=0;j<i;++j) {
            npa_drop(pairs[j].key);
            npa_drop(pairs[j].value);
        }
        free(pairs);
    }
    return rc;
}

static npa_status child_env(shell4 *shell,npa_value overrides,char **items,size_t *count)
{
    if ((overrides.tag!=NPA_NULL && overrides.tag!=NPA_OBJECT) || npa_count(overrides)>NPA4_MAX_ENV)
        return NPA_INVALID;
    for (size_t i=0;i<shell->env_count;++i) {
        items[i]=strdup(shell->environment[i]);
        if (!items[i]) return NPA_NOMEM;
        ++*count;
    }
    for (size_t i=0;i<npa_count(overrides);++i) {
        npa_span key;
        npa_value value;
        npa_status rc=npa_member_at(overrides,i,&key,&value);
        if (rc!=NPA_OK || value.tag!=NPA_TEXT) return NPA_INVALID;
        size_t at=env_find(items,*count,key);
        if (at>=NPA4_MAX_ENV) return NPA_LIMIT;
        char *entry;
        rc=env_entry(key,npa_string_view(value),&entry);
        if (rc!=NPA_OK) return rc;
        free(items[at]);
        items[at]=entry;
        if (at==*count) ++*count;
    }
    return NPA_OK;
}

static npa_status executable(shell4 *shell,npa_span input,char path[NPA4_PATH],int *out)
{
    char user[NPA4_PATH];
    npa_status rc=npa4_text(input,user,sizeof(user));
    if (rc!=NPA_OK) return rc;
    if (*user!='/') return NPA_INVALID;
    if (!realpath(user,path)) return npa4_errno(errno);
    size_t allowed=0;
    if (shell->allow_count) {
        while (allowed<shell->allow_count && strcmp(shell->allow[allowed],path)) ++allowed;
        if (allowed==shell->allow_count) return NPA_DENIED;
    }
    const char *basename=strrchr(path,'/')+1;
    const char *const interpreters[]={"sh","dash","bash","zsh","ash","ksh","mksh","fish","busybox","toybox"};
    for (size_t i=0;i<sizeof(interpreters)/sizeof(*interpreters);++i)
        if (!strcmp(basename,interpreters[i])) return NPA_DENIED;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return npa4_errno(errno);
    unsigned char magic[4];
    struct stat st;
    if (fstat(fd,&st)<0 || !S_ISREG(st.st_mode) || (st.st_mode&(S_ISUID|S_ISGID)) ||
        (shell->allow_count && (st.st_dev!=shell->allowed_identity[allowed].st_dev ||
                                st.st_ino!=shell->allowed_identity[allowed].st_ino)) ||
        pread(fd,magic,sizeof(magic),0)!=sizeof(magic) || memcmp(magic,"\177ELF",4)) {
        close(fd);
        return NPA_DENIED;
    }
    *out=fd;
    return NPA_OK;
}

static void close_pipes(int pipes[4][2])
{
    for (size_t i=0;i<4;++i) for (size_t j=0;j<2;++j) close_fd(&pipes[i][j]);
}

static void child_exec(int pipes[4][2],int exec,int directory,char **argv,char **env)
{
    struct sigaction reset={.sa_handler=SIG_DFL};
    sigset_t unblock;
    sigemptyset(&unblock);
    sigemptyset(&reset.sa_mask);
    if (sigprocmask(SIG_SETMASK,&unblock,NULL)==0 && sigaction(SIGINT,&reset,NULL)==0 &&
        sigaction(SIGTERM,&reset,NULL)==0 && sigaction(SIGPIPE,&reset,NULL)==0 &&
        prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0 && setpgid(0,0)==0 && fchdir(directory)==0 &&
        dup2(pipes[0][0],STDIN_FILENO)>=0 && dup2(pipes[1][1],STDOUT_FILENO)>=0 &&
        dup2(pipes[2][1],STDERR_FILENO)>=0) {
#ifdef SYS_close_range
        /* Original program and error fd stay usable until exec succeeds. */
        syscall(SYS_close_range,3u,UINT_MAX,4u); /* CLOSE_RANGE_CLOEXEC */
#endif
        fexecve(exec,argv,env);
    }
    int error=errno;
    ssize_t sent=write(pipes[3][1],&error,sizeof(error));
    (void)sent;
    _exit(127);
}

npa_status npa4_spawn(nopen_api_ctx_t *ctx,npa_handle grant,npa_span program,npa_value args,npa_span cwd,
                     npa_value environment,npa_handle *out)
{
    if (!out || args.tag!=NPA_LIST || npa_count(args)>NPA4_MAX_ARGS) return NPA_INVALID;
    *out=0;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_PROCESS,grant,&shell);
    if (rc!=NPA_OK) return rc;
    if (shell->children>=NPA4_MAX_CHILDREN) return NPA_LIMIT;

    int pipefds[4][2]={{-1,-1},{-1,-1},{-1,-1},{-1,-1}};
    int executable_fd=-1,directory=-1;
    char path[NPA4_PATH],working[NPA4_PATH];
    char *argv[NPA4_MAX_ARGS+2]={0}, *env[NPA4_MAX_ENV+1]={0};
    size_t env_count=0, arg_count=1+npa_count(args);
    rc=executable(shell,program,path,&executable_fd);
    if (rc==NPA_OK) rc=npa4_path(shell,cwd,working);
    if (rc==NPA_OK) rc=npa4_directory(shell,working,&directory);
    if (rc==NPA_OK) rc=child_env(shell,environment,env,&env_count);
    argv[0]=path;
    for (size_t i=1;rc==NPA_OK && i<arg_count;++i) {
        npa_value value;
        if (npa_at(args,i-1,&value)!=NPA_OK || value.tag!=NPA_TEXT) rc=NPA_INVALID;
        else rc=clone_span(npa_string_view(value),argv+i);
    }
    for (size_t i=0;rc==NPA_OK && i<4;++i)
        if (pipe2(pipefds[i],O_CLOEXEC)<0) rc=npa4_errno(errno);
    child4 *job=NULL;
    if (rc==NPA_OK) {
        job=calloc(1,sizeof(*job));
        if (!job) rc=NPA_NOMEM;
    }
    if (rc==NPA_OK) {
        pid_t pid=fork();
        if (!pid) child_exec(pipefds,executable_fd,directory,argv,env);
        if (pid<0) rc=npa4_errno(errno);
        else {
            setpgid(pid,pid);
            close_fd(&pipefds[0][0]);
            close_fd(&pipefds[1][1]);
            close_fd(&pipefds[2][1]);
            close_fd(&pipefds[3][1]);
            *job=(child4){.shell=shell,.pid=pid,.input=pipefds[0][1],.output=pipefds[1][0],
                          .error=pipefds[2][0],.pidfd=-1};
            pipefds[0][1]=pipefds[1][0]=pipefds[2][0]=-1;
            ++shell->children;
#ifdef SYS_pidfd_open
            job->pidfd=(int)syscall(SYS_pidfd_open,pid,0);
#endif
            int parent[]={job->input,job->output,job->error};
            for (size_t i=0;rc==NPA_OK && i<3;++i)
                if (fcntl(parent[i],F_SETFL,O_NONBLOCK)<0) rc=npa4_errno(errno);
            struct pollfd handshake={.fd=pipefds[3][0],.events=POLLIN};
            if (rc==NPA_OK) rc=npa4_poll(ctx,&handshake,1,2000);
            if (rc==NPA_OK) {
                int error=0;
                ssize_t n=read(pipefds[3][0],&error,sizeof(error));
                if (n!=0) rc=n==sizeof(error)?npa4_errno(error):NPA_IO;
            }
            if (rc==NPA_OK) rc=npa4_insert(ctx,shell,NPA4_CHILD_SLOT,job,drop_child,out);
            if (rc!=NPA_OK) drop_child(ctx,job);
            job=NULL;
        }
    }
    free(job);
    free_args(argv+1,arg_count-1);
    free_args(env,env_count);
    close_pipes(pipefds);
    close_fd(&executable_fd);
    close_fd(&directory);
    return rc;
}

static npa_status job_poll(nopen_api_ctx_t *ctx,child4 *job,int fd,short events,uint32_t ms)
{
    shell4 *shell=job->shell;
    struct pollfd watch[2]={{.fd=fd,.events=events},
                            {.fd=npa4_terminal_fd(shell),.events=POLLIN}};
    void *remember=shell->foreground;
    shell->foreground=job;
    npa_status rc=npa4_poll(ctx,watch,2,ms);
    if (rc==NPA_OK && watch[1].revents)
        npa4_terminal_input(ctx);
    shell->foreground=remember;
    if (rc!=NPA_OK) return rc;
    return watch[0].revents?NPA_OK:NPA_EMPTY;
}

npa_status npa4_receive(nopen_api_ctx_t *ctx,npa_handle h,bool error,uint32_t ms,npa_buf *out)
{
    if (!out) return NPA_INVALID;
    *out=(npa_buf){0};
    child4 *job=npa4_payload(ctx,h,NPA4_CHILD_SLOT);
    if (!job) return NPA_DENIED;
    if (npa_cancelled(ctx)) return NPA_CANCELLED;
    int *fd=error?&job->error:&job->output;
    if (*fd<0) return NPA_NOT_FOUND;
    npa_status rc=job_poll(ctx,job,*fd,POLLIN,ms);
    if (rc!=NPA_OK) return rc;
    char data[NPA4_IO_CHUNK];
    ssize_t count=read(*fd,data,sizeof(data));
    if (count==0) {
        close_fd(fd);
        return NPA_NOT_FOUND;
    }
    if (count<0) return errno==EAGAIN || errno==EINTR?NPA_EMPTY:npa4_errno(errno);
    rc=npa_alloc_buf((size_t)count,out);
    if (rc==NPA_OK) memcpy(out->data,data,(size_t)count);
    return rc;
}

static ssize_t send_safely(int fd,const char *text,size_t size)
{
    sigset_t mask,before,pending;
    sigemptyset(&mask);
    sigaddset(&mask,SIGPIPE);
    int error=pthread_sigmask(SIG_BLOCK,&mask,&before);
    if (error) { errno=error; return -1; }
    sigpending(&pending);
    ssize_t sent=write(fd,text,size);
    error=errno;
    if (sent<0 && error==EPIPE && !sigismember(&pending,SIGPIPE)) {
        struct timespec none={0};
        while (sigtimedwait(&mask,NULL,&none)<0 && errno==EINTR) {}
    }
    pthread_sigmask(SIG_SETMASK,&before,NULL);
    errno=error;
    return sent;
}

npa_status npa4_send(nopen_api_ctx_t *ctx,npa_handle h,npa_span text,uint32_t ms,size_t *sent)
{
    if (!sent || !npa_span_valid(text)) return NPA_INVALID;
    *sent=0;
    child4 *job=npa4_payload(ctx,h,NPA4_CHILD_SLOT);
    if (!job) return NPA_DENIED;
    if (job->input<0) return NPA_NOT_FOUND;
    npa_status rc=job_poll(ctx,job,job->input,POLLOUT,ms);
    if (rc==NPA_OK) {
        ssize_t n=send_safely(job->input,text.data,text.len);
        if (n>=0) *sent=(size_t)n;
        else if (errno==EAGAIN || errno==EINTR) rc=NPA_EMPTY;
        else rc=npa4_errno(errno);
    }
    return rc;
}

npa_status npa4_end_input(nopen_api_ctx_t *ctx,npa_handle h)
{
    child4 *job=npa4_payload(ctx,h,NPA4_CHILD_SLOT);
    if (!job) return NPA_DENIED;
    close_fd(&job->input);
    return NPA_OK;
}

npa_status npa4_running(nopen_api_ctx_t *ctx,npa_handle h,bool *running)
{
    if (!running) return NPA_INVALID;
    child4 *job=npa4_payload(ctx,h,NPA4_CHILD_SLOT);
    if (!job) return NPA_DENIED;
    refresh(job);
    *running=!job->done;
    return NPA_OK;
}

npa_status npa4_wait(nopen_api_ctx_t *ctx,npa_handle h,uint32_t ms,int *code)
{
    if (!code) return NPA_INVALID;
    child4 *job=npa4_payload(ctx,h,NPA4_CHILD_SLOT);
    if (!job) return NPA_DENIED;
    if (npa_cancelled(ctx)) return NPA_CANCELLED;
    refresh(job);
    if (!job->done) {
        npa_status rc;
        if (job->pidfd>=0) {
            rc=job_poll(ctx,job,job->pidfd,POLLIN,ms);
        } else {
            uint32_t remaining=ms;
            do {
                uint32_t interval=remaining>20?20:remaining;
                rc=job_poll(ctx,job,-1,0,interval);
                if (rc!=NPA4_TIMEOUT && rc!=NPA_EMPTY) break;
                refresh(job);
                if (ms!=UINT32_MAX) remaining-=interval;
            } while (remaining && !job->done);
        }
        if (rc==NPA_CANCELLED) return rc;
        refresh(job);
        if (!job->done) return rc==NPA_OK?NPA4_TIMEOUT:rc;
    }
    *code=job->exit_code;
    return NPA_OK;
}

npa_status npa4_signal(nopen_api_ctx_t *ctx,npa_handle h,bool terminate)
{
    child4 *job=npa4_payload(ctx,h,NPA4_CHILD_SLOT);
    if (!job) return NPA_DENIED;
    refresh(job);
    if (job->done) return NPA_NOT_FOUND;
    return kill(-job->pid,terminate?SIGTERM:SIGINT)<0?npa4_errno(errno):NPA_OK;
}

void npa4_interrupt(shell4 *shell)
{
    child4 *job=shell->foreground;
    if (job && !job->done) kill(-job->pid,SIGINT);
}
