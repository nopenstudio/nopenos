#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "internal4.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

npa_status npa4_errno(int error)
{
    switch (error) {
    case ENOENT: return NPA_NOT_FOUND;
    case EACCES: case EPERM: case ELOOP: return NPA_DENIED;
    case ENOMEM: return NPA_NOMEM;
    case ENAMETOOLONG: case EFBIG: case ENOSPC: return NPA_LIMIT;
    case ENOSYS: case EOPNOTSUPP: return NPA4_UNSUPPORTED;
    case EINVAL: case ENOTDIR: case EISDIR: return NPA_INVALID;
    default: return NPA_IO;
    }
}

npa_status npa4_text(npa_span text, char *dst, size_t capacity)
{
    size_t count;
    if (text.len>=capacity)
        return NPA_LIMIT;
    if (!npa_span_valid(text) || (text.len && memchr(text.data,0,text.len)) ||
        npa_text_length(text,&count)!=NPA_OK)
        return NPA_INVALID;
    if (text.len)
        memcpy(dst,text.data,text.len);
    dst[text.len]=0;
    return NPA_OK;
}

static void drop(nopen_api_ctx_t *ctx, void *opaque)
{
    (void)ctx;
    shell4 *shell=opaque;
    if (shell->admin_ticket) {
        npa_buf output={0};
        uint32_t number=0;
        npa4_admin_transport(shell,NPA4_US_CANCEL,shell->admin_ticket,0,&output,&number);
        npa_buf_free(&output);
    }
    if (shell->root>=0) close(shell->root);
    if (shell->wake[0]>=0) close(shell->wake[0]);
    if (shell->wake[1]>=0) close(shell->wake[1]);
    for (size_t i=0;i<shell->env_count;++i) free(shell->environment[i]);
    for (size_t i=0;i<shell->allow_count;++i) free(shell->allow[i]);
    free(shell);
}

static void wake(nopen_api_ctx_t *ctx)
{
    shell4 *shell=ctx->shell_state;
    ssize_t result=write(shell->wake[1],"*",1);
    (void)result;
}

npa_status npa4_configure(nopen_api_ctx_t *ctx, const npa4_config *config)
{
    if (!ctx || !config || ctx->shell_state || config->grants>15 || config->exec_count>NPA4_MAX_ARGS ||
        (config->exec_count && !config->exec_allow))
        return NPA_INVALID;
    if (!config->grants)
        return NPA_OK;
    shell4 *shell=calloc(1,sizeof(*shell));
    if (!shell)
        return NPA_NOMEM;
    shell->config=*config;
    shell->root=-1;
    shell->wake[0]=shell->wake[1]=-1;
    shell->confined=config->root!=NULL;
    npa_status status=NPA_OK;
    if (config->grants&(NPA4_FS|NPA4_PROCESS)) {
        shell->root=open(config->root?config->root:"/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if (shell->root<0)
            status=npa4_errno(errno);
        else if (shell->confined)
            strcpy(shell->cwd,"/");
        else if (!getcwd(shell->cwd,sizeof(shell->cwd)))
            status=npa4_errno(errno);
    }
    for (size_t i=0;status==NPA_OK && i<config->exec_count;++i) {
        char *path=config->exec_allow[i] && config->exec_allow[i][0]=='/'?realpath(config->exec_allow[i],NULL):NULL;
        struct stat identity;
        if (!path || stat(path,&identity)<0 || !S_ISREG(identity.st_mode)) {
            free(path);
            status=NPA_INVALID;
        } else {
            shell->allowed_identity[shell->allow_count]=identity;
            shell->allow[shell->allow_count++]=path;
        }
    }
    if (status==NPA_OK && pipe2(shell->wake,O_CLOEXEC|O_NONBLOCK)<0)
        status=npa4_errno(errno);
    if (status!=NPA_OK) {
        drop(ctx,shell);
        return status;
    }
    if (getrandom(&shell->token,sizeof(shell->token),0)!=sizeof(shell->token)) {
        struct timespec now;
        timespec_get(&now,TIME_UTC);
        shell->token=(uint32_t)npa_mix((uintptr_t)shell^(uint64_t)now.tv_nsec);
    }
    shell->token&=INT32_MAX;
    ctx->shell_state=shell;
    ctx->shell_drop=drop;
    atomic_store_explicit(&ctx->shell_wake,wake,memory_order_release);
    return NPA_OK;
}

static unsigned kind_for(unsigned grant)
{
    switch (grant) {
    case NPA4_FS: return NPA4_FS_SLOT;
    case NPA4_PROCESS: return NPA4_PROCESS_SLOT;
    case NPA4_TERMINAL: return NPA4_TERMINAL_SLOT;
    case NPA4_ADMIN: return NPA4_ADMIN_SLOT;
    default: return 0;
    }
}

npa_status npa4_insert(nopen_api_ctx_t *ctx,shell4 *shell,unsigned kind,void *obj,npa_slot_drop release,npa_handle *out)
{
    if (!out) return NPA_INVALID;
    npa_status rc=npa_insert_owned(ctx,kind,obj,release,out);
    if (rc==NPA_OK) {
        npa_slot *slot=npa_slot_for(ctx,*out);
        shell->token=(shell->token+1)&INT32_MAX;
        if (!shell->token) ++shell->token;
        slot->generation=shell->token;
        *out=((uint64_t)slot->generation<<32)|(uint32_t)*out;
    }
    return rc;
}

static void drop_grant(nopen_api_ctx_t *ctx,void *data)
{
    (void)ctx;
    (void)data;
}

npa_status npa4_open(nopen_api_ctx_t *ctx,unsigned grant,npa_handle *out)
{
    unsigned kind=kind_for(grant);
    if (!ctx || !kind || !out) return NPA_INVALID;
    *out=0;
    shell4 *shell=ctx->shell_state;
    if (!shell || !(shell->config.grants&grant)) return NPA_DENIED;
    if (npa_cancelled(ctx)) return NPA_CANCELLED;
    if (grant==NPA4_TERMINAL)
        return npa4_open_terminal(ctx,shell,out);
    if (grant==NPA4_ADMIN) {
        npa_buf unused={0};
        uint32_t ticket=0;
        npa_status rc=npa4_admin_transport(shell,NPA4_US_OPEN,0,0,&unused,&ticket);
        npa_buf_free(&unused);
        if (rc!=NPA_OK) return rc;
    }
    return npa4_insert(ctx,shell,kind,shell,drop_grant,out);
}

void *npa4_payload(nopen_api_ctx_t *ctx,npa_handle handle,unsigned type)
{
    npa_slot *slot=npa_slot_for(ctx,handle);
    return slot && slot->kind==type?slot->data:NULL;
}

npa_status npa4_ready(nopen_api_ctx_t *ctx,unsigned grant,npa_handle handle,shell4 **out)
{
    if (!ctx || !out || !kind_for(grant)) return NPA_INVALID;
    if (!npa4_payload(ctx,handle,kind_for(grant))) return NPA_DENIED;
    if (npa_cancelled(ctx)) return NPA_CANCELLED;
    *out=ctx->shell_state;
    return NPA_OK;
}

npa_status npa4_close(nopen_api_ctx_t *ctx,npa_handle handle,unsigned type)
{
    if (!npa4_payload(ctx,handle,type)) return NPA_DENIED;
    return npa_close(ctx,handle);
}

static uint64_t now_ms(void)
{
    struct timespec stamp;
    clock_gettime(CLOCK_MONOTONIC,&stamp);
    return (uint64_t)stamp.tv_sec*1000+(uint32_t)stamp.tv_nsec/1000000;
}

npa_status npa4_poll(nopen_api_ctx_t *ctx,struct pollfd *fds,nfds_t count,uint32_t ms)
{
    if (!ctx || !ctx->shell_state || count==0 || count>4)
        return NPA_INVALID;
    shell4 *shell=ctx->shell_state;
    uint64_t deadline=now_ms()+ms;
    for (;;) {
        if (npa_cancelled(ctx)) return NPA_CANCELLED;
        struct pollfd watch[5];
        for (nfds_t i=0;i<count;++i) watch[i]=fds[i];
        watch[count]=(struct pollfd){.fd=shell->wake[0],.events=POLLIN};
        uint64_t now=now_ms();
        int limit=ms==UINT32_MAX?-1:deadline<=now?0:deadline-now>INT_MAX?INT_MAX:(int)(deadline-now);
        /* Native VM cancellation has no fd. The host cancel path wakes immediately. */
        if (ctx->cancel_probe && (limit<0 || limit>200)) limit=200;
        int pending=poll(watch,count+1,limit);
        if (pending<0 && errno==EINTR) continue;
        if (pending<0) return npa4_errno(errno);
        if (watch[count].revents || npa_cancelled(ctx)) return NPA_CANCELLED;
        if (pending) {
            for (nfds_t i=0;i<count;++i) fds[i].revents=watch[i].revents;
            return NPA_OK;
        }
        if (ms!=UINT32_MAX && now_ms()>=deadline) return NPA4_TIMEOUT;
    }
}

npa_status npa4_record(const char *const *keys,const npa_value *values,size_t count,npa_value *out)
{
    npa_pair *pairs=calloc(count?count:1,sizeof(*pairs));
    if (!pairs) return NPA_NOMEM;
    npa_status rc=NPA_OK;
    size_t made=0;
    for (;made<count;++made) {
        rc=npa_string((npa_span){keys[made],strlen(keys[made])},&pairs[made].key);
        if (rc!=NPA_OK) break;
        pairs[made].value=npa_retain(values[made]);
    }
    if (rc==NPA_OK) rc=npa_object(pairs,count,out);
    if (rc!=NPA_OK) {
        for (size_t i=0;i<made;++i) {
            npa_drop(pairs[i].key);
            npa_drop(pairs[i].value);
        }
        free(pairs);
    }
    return rc;
}
