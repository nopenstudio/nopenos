#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "internal4.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

npa_status npa4_path(shell4 *shell,npa_span input,char output[NPA4_PATH])
{
    char path[NPA4_PATH];
    npa_status rc=npa4_text(input,path,sizeof(path));
    if (rc!=NPA_OK) return rc;
    size_t used=1;
    strcpy(output,"/");
    if (*path!='/') {
        strcpy(output,shell->cwd);
        used=strlen(output);
    }
    for (const char *at=path;*at;) {
        if (*at=='/') {
            ++at;
            continue;
        }
        const char *end=strchr(at,'/');
        if (!end) end=at+strlen(at);
        size_t length=(size_t)(end-at);
        if (length==2 && at[0]=='.' && at[1]=='.') {
            if (used<=1 && shell->confined) return NPA_DENIED;
            while (used>1 && output[used-1]!='/') --used;
            if (used>1) --used;
            output[used]=0;
        } else if (length!=1 || *at!='.') {
            if (length>NAME_MAX || used+length+1>=NPA4_PATH) return NPA_LIMIT;
            if (used>1) output[used++]='/';
            memcpy(output+used,at,length);
            used+=length;
            output[used]=0;
        }
        at=end;
    }
    return NPA_OK;
}

npa_status npa4_directory(shell4 *shell,const char *path,int *fd)
{
    int dir=openat(shell->root,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (dir<0) return npa4_errno(errno);
    const char *at=path+1;
    while (*at) {
        char name[NAME_MAX+1];
        const char *end=strchr(at,'/');
        size_t size=end?(size_t)(end-at):strlen(at);
        memcpy(name,at,size);
        name[size]=0;
        /* O_NOFOLLOW and fd-relative opens enforce the root even when a name
         * is replaced while another context traverses it. */
        int child=openat(dir,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        int error=errno;
        close(dir);
        if (child<0) return error==ENOTDIR?NPA_DENIED:npa4_errno(error);
        dir=child;
        at=end?end+1:at+size;
    }
    *fd=dir;
    return NPA_OK;
}

static npa_status parent(shell4 *shell,npa_span path,char name[NAME_MAX+1],int *fd)
{
    char full[NPA4_PATH];
    npa_status rc=npa4_path(shell,path,full);
    if (rc!=NPA_OK) return rc;
    char *slash=strrchr(full,'/');
    if (!slash[1]) return NPA_DENIED;
    strcpy(name,slash+1);
    if (slash==full) slash[1]=0;
    else *slash=0;
    return npa4_directory(shell,full,fd);
}

npa_status npa4_pwd(nopen_api_ctx_t *ctx,npa_handle grant,npa_buf *out)
{
    shell4 *shell;
    if (!out) return NPA_INVALID;
    npa_status rc=npa4_ready(ctx,NPA4_FS,grant,&shell);
    if (rc!=NPA_OK) return rc;
    size_t bytes=strlen(shell->cwd);
    rc=npa_alloc_buf(bytes,out);
    if (rc==NPA_OK) memcpy(out->data,shell->cwd,bytes);
    return rc;
}

npa_status npa4_cd(nopen_api_ctx_t *ctx,npa_handle grant,npa_span path)
{
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,grant,&shell);
    if (rc!=NPA_OK) return rc;
    char full[NPA4_PATH];
    int fd;
    rc=npa4_path(shell,path,full);
    if (rc==NPA_OK) rc=npa4_directory(shell,full,&fd);
    if (rc==NPA_OK) {
        close(fd);
        strcpy(shell->cwd,full);
    }
    return rc;
}

static const char *kind(mode_t mode)
{
    return S_ISDIR(mode)?"Dizin":S_ISREG(mode)?"Dosya":S_ISLNK(mode)?"Sembolik Bağ":"Özel";
}

static npa_status metadata(const char *name,int fd,const struct stat *st,npa_value *out)
{
    const char *type=kind(st->st_mode);
    const char *keys[]={"Ad","Tür","Boyut","Değiştirilme","Gizli Mi","İzin","Bağ Hedefi"};
    npa_value vals[7]={{0},{0},npa_int(st->st_size),npa_int(st->st_mtime),
                       npa_bool(*name=='.'),npa_int(st->st_mode&0777),{0}};
    npa_status rc=npa_string((npa_span){name,strlen(name)},&vals[0]);
    if (rc==NPA_OK) rc=npa_string((npa_span){type,strlen(type)},&vals[1]);
    if (rc==NPA_OK && S_ISLNK(st->st_mode)) {
        char link[NPA4_PATH];
        ssize_t size=readlinkat(fd,name,link,sizeof(link));
        rc=size<0?npa4_errno(errno):size==sizeof(link)?NPA_LIMIT:
            npa_string((npa_span){link,(size_t)size},&vals[6]);
    }
    if (rc==NPA_OK) rc=npa4_record(keys,vals,7,out);
    for (size_t i=0;i<7;++i) npa_drop(vals[i]);
    return rc;
}

npa_status npa4_list(nopen_api_ctx_t *ctx,npa_handle grant,npa_span path,npa_value *out)
{
    if (!out) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,grant,&shell);
    if (rc!=NPA_OK) return rc;
    char full[NPA4_PATH];
    int fd;
    rc=npa4_path(shell,path,full);
    if (rc==NPA_OK) rc=npa4_directory(shell,full,&fd);
    if (rc!=NPA_OK) return rc;
    DIR *dir=fdopendir(fd);
    if (!dir) {
        rc=npa4_errno(errno);
        close(fd);
        return rc;
    }
    npa_value *items=NULL;
    size_t count=0,capacity=0;
    while (rc==NPA_OK) {
        if (npa_cancelled(ctx)) { rc=NPA_CANCELLED; break; }
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) rc=npa4_errno(errno); break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        struct stat st;
        if (fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)<0) {
            if (errno==ENOENT) continue;
            rc=npa4_errno(errno);
            break;
        }
        if (count==4096) { rc=NPA_LIMIT; break; }
        if (count==capacity) {
            size_t grow=capacity?capacity*2:16;
            void *next=realloc(items,grow*sizeof(*items));
            if (!next) { rc=NPA_NOMEM; break; }
            items=next;
            capacity=grow;
        }
        rc=metadata(entry->d_name,fd,&st,items+count);
        if (rc==NPA_OK) ++count;
    }
    if (rc==NPA_OK) rc=npa_list(items,count,out);
    for (size_t i=0;i<count;++i) npa_drop(items[i]);
    free(items);
    closedir(dir);
    return rc;
}

static npa_status change(nopen_api_ctx_t *ctx,npa_handle grant,npa_span path,int operation)
{
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,grant,&shell);
    if (rc!=NPA_OK) return rc;
    char name[NAME_MAX+1];
    int dir;
    rc=parent(shell,path,name,&dir);
    if (rc!=NPA_OK) return rc;
    int result=operation==0?mkdirat(dir,name,0700):unlinkat(dir,name,operation==2?AT_REMOVEDIR:0);
    if (result<0) rc=npa4_errno(errno);
    close(dir);
    return rc;
}

npa_status npa4_mkdir(nopen_api_ctx_t *ctx,npa_handle h,npa_span path) { return change(ctx,h,path,0); }
npa_status npa4_remove(nopen_api_ctx_t *ctx,npa_handle h,npa_span path,bool isdir)
{
    return change(ctx,h,path,isdir?2:1);
}

npa_status npa4_info(nopen_api_ctx_t *ctx,npa_handle h,npa_span path,npa_value *out)
{
    if (!out) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,h,&shell);
    if (rc!=NPA_OK) return rc;
    int fd;
    char name[NAME_MAX+1],full[NPA4_PATH];
    rc=npa4_path(shell,path,full);
    if (rc!=NPA_OK) return rc;
    if (!strcmp(full,"/")) {
        fd=fcntl(shell->root,F_DUPFD_CLOEXEC,3);
        if (fd<0) return npa4_errno(errno);
        strcpy(name,".");
    } else {
        rc=parent(shell,path,name,&fd);
        if (rc!=NPA_OK) return rc;
    }
    struct stat st;
    if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)<0) rc=npa4_errno(errno);
    else rc=metadata(name,fd,&st,out);
    close(fd);
    return rc;
}

npa_status npa4_exists(nopen_api_ctx_t *ctx,npa_handle h,npa_span path,bool *out)
{
    if (!out) return NPA_INVALID;
    npa_value info={0};
    npa_status rc=npa4_info(ctx,h,path,&info);
    npa_drop(info);
    *out=rc==NPA_OK;
    return rc==NPA_NOT_FOUND?NPA_OK:rc;
}

npa_status npa4_read(nopen_api_ctx_t *ctx,npa_handle h,npa_span path,npa_buf *out)
{
    if (!out) return NPA_INVALID;
    *out=(npa_buf){0};
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,h,&shell);
    if (rc!=NPA_OK) return rc;
    char name[NAME_MAX+1];
    int dir;
    rc=parent(shell,path,name,&dir);
    if (rc!=NPA_OK) return rc;
    int fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    int error=errno;
    close(dir);
    if (fd<0) return npa4_errno(error);
    struct stat st;
    if (fstat(fd,&st)<0) rc=npa4_errno(errno);
    else if (!S_ISREG(st.st_mode)) rc=NPA_DENIED;
    else if (st.st_size>NPA4_MAX_FILE) rc=NPA_LIMIT;
    npa_builder builder={0};
    char bytes[NPA4_IO_CHUNK];
    while (rc==NPA_OK) {
        if (npa_cancelled(ctx)) { rc=NPA_CANCELLED; break; }
        ssize_t size=read(fd,bytes,sizeof(bytes));
        if (size<0 && errno==EINTR) continue;
        if (size<=0) {
            if (size<0) rc=npa4_errno(errno);
            break;
        }
        rc=npa_add(&builder,bytes,(size_t)size,NPA4_MAX_FILE);
    }
    if (rc==NPA_OK) rc=npa_finish(&builder,out);
    free(builder.data);
    close(fd);
    return rc;
}

npa_status npa4_write(nopen_api_ctx_t *ctx,npa_handle h,npa_span path,npa_span data)
{
    if (!npa_span_valid(data)) return NPA_INVALID;
    if (data.len>NPA4_MAX_FILE) return NPA_LIMIT;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,h,&shell);
    if (rc!=NPA_OK) return rc;
    char name[NAME_MAX+1],tmp[80];
    int dir;
    rc=parent(shell,path,name,&dir);
    if (rc!=NPA_OK) return rc;
    int fd=-1;
    for (unsigned i=0;i<32 && fd<0;++i) {
        snprintf(tmp,sizeof(tmp),".nopen-%016llx-%u",(unsigned long long)ctx->hash_seed,++shell->token);
        fd=openat(dir,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if (fd<0 && errno!=EEXIST) break;
    }
    if (fd<0) rc=npa4_errno(errno);
    else {
        for (size_t sent=0;rc==NPA_OK && sent<data.len;) {
            if (npa_cancelled(ctx)) { rc=NPA_CANCELLED; break; }
            ssize_t n=write(fd,data.data+sent,data.len-sent>NPA4_IO_CHUNK?NPA4_IO_CHUNK:data.len-sent);
            if (n<0 && errno==EINTR) continue;
            if (n<=0) rc=n==0?NPA_IO:npa4_errno(errno);
            else sent+=(size_t)n;
        }
        if (rc==NPA_OK && fsync(fd)<0) rc=npa4_errno(errno);
        if (close(fd)<0 && rc==NPA_OK) rc=npa4_errno(errno);
        if (rc==NPA_OK && npa_cancelled(ctx)) rc=NPA_CANCELLED;
        if (rc==NPA_OK && renameat(dir,tmp,dir,name)<0) rc=npa4_errno(errno);
        if (rc!=NPA_OK) unlinkat(dir,tmp,0);
    }
    close(dir);
    return rc;
}

npa_status npa4_copy(nopen_api_ctx_t *ctx,npa_handle h,npa_span from,npa_span to)
{
    npa_buf data={0};
    npa_status rc=npa4_read(ctx,h,from,&data);
    if (rc==NPA_OK) rc=npa4_write(ctx,h,to,(npa_span){data.data,data.len});
    npa_buf_free(&data);
    return rc;
}

npa_status npa4_move(nopen_api_ctx_t *ctx,npa_handle h,npa_span from,npa_span to)
{
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,h,&shell);
    if (rc!=NPA_OK) return rc;
    char old[NAME_MAX+1],name[NAME_MAX+1];
    int source,dest;
    rc=parent(shell,from,old,&source);
    if (rc!=NPA_OK) return rc;
    rc=parent(shell,to,name,&dest);
    if (rc==NPA_OK) {
        if (renameat(source,old,dest,name)<0) rc=npa4_errno(errno);
        close(dest);
    }
    close(source);
    return rc;
}

npa_status npa4_disk(nopen_api_ctx_t *ctx,npa_handle h,npa_value *out)
{
    if (!out) return NPA_INVALID;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_FS,h,&shell);
    if (rc!=NPA_OK) return rc;
    int fd;
    rc=npa4_directory(shell,shell->cwd,&fd);
    if (rc!=NPA_OK) return rc;
    struct statvfs st;
    if (fstatvfs(fd,&st)<0) rc=npa4_errno(errno);
    else {
        const char *keys[]={"Toplam Bayt","Boş Bayt","Blok Boyutu"};
        npa_value values[]={npa_int(st.f_frsize && st.f_blocks>(uint64_t)INT64_MAX/st.f_frsize?INT64_MAX:
                                   (int64_t)(st.f_blocks*st.f_frsize)),
                          npa_int(st.f_frsize && st.f_bavail>(uint64_t)INT64_MAX/st.f_frsize?INT64_MAX:
                                  (int64_t)(st.f_bavail*st.f_frsize)),npa_int((int64_t)st.f_frsize)};
        rc=npa4_record(keys,values,3,out);
    }
    close(fd);
    return rc;
}
