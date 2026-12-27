#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "internal4.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

typedef struct {
    shell4 *shell;
    int fd,out;
    bool raw,echo,eof,interrupted,overflow;
    struct termios saved;
    char queue[NPA4_MAX_LINE+1];
    size_t length;
} terminal4;

static void drop_terminal(nopen_api_ctx_t *ctx,void *data)
{
    (void)ctx;
    terminal4 *term=data;
    if (term->raw) {
        tcsetattr(term->fd,TCSANOW,&term->saved);
        flock(term->fd,LOCK_UN);
    }
    close(term->fd);
    if (term->out>=0) close(term->out);
    term->shell->terminal=NULL;
    free(term);
}

npa_status npa4_open_terminal(nopen_api_ctx_t *ctx,shell4 *shell,npa_handle *out)
{
    if (shell->terminal) return NPA_DENIED;
    if (shell->config.input_fd<0) return NPA4_UNSUPPORTED;
    char source[64];
    snprintf(source,sizeof(source),"/proc/self/fd/%d",shell->config.input_fd);
    int fd=open(source,O_RDONLY|O_NOCTTY|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return npa4_errno(errno);
    terminal4 *term=calloc(1,sizeof(*term));
    if (!term) {
        close(fd);
        return NPA_NOMEM;
    }
    term->shell=shell;
    term->fd=fd;
    term->out=shell->config.output_fd>=0?fcntl(shell->config.output_fd,F_DUPFD_CLOEXEC,3):-1;
    npa_status rc=NPA_OK;
    if (isatty(fd)) {
        if (flock(fd,LOCK_EX|LOCK_NB)<0 || tcgetattr(fd,&term->saved)<0) rc=NPA_DENIED;
        else {
            struct termios raw=term->saved;
            cfmakeraw(&raw);
            raw.c_oflag=term->saved.c_oflag;
            if (tcsetattr(fd,TCSANOW,&raw)<0) rc=npa4_errno(errno);
            else {
                term->raw=true;
                term->echo=term->out>=0 && isatty(term->out);
            }
        }
    }
    if (rc==NPA_OK) rc=npa4_insert(ctx,shell,NPA4_TERMINAL_SLOT,term,drop_terminal,out);
    if (rc!=NPA_OK) drop_terminal(ctx,term);
    else shell->terminal=term;
    return rc;
}

int npa4_terminal_fd(const shell4 *shell)
{
    const terminal4 *term=shell->terminal;
    return term && !term->eof?term->fd:-1;
}

static void echo(const terminal4 *term,const char *text,size_t size)
{
    if (!term->echo)
        return;
    ssize_t written=write(term->out,text,size);
    (void)written;
}

void npa4_terminal_input(nopen_api_ctx_t *ctx)
{
    shell4 *shell=ctx->shell_state;
    terminal4 *term=shell->terminal;
    if (!term || term->eof) return;
    char bytes[512];
    ssize_t count=read(term->fd,bytes,sizeof(bytes));
    if (count<0 && (errno==EAGAIN || errno==EINTR)) return;
    if (count<=0) { term->eof=true; return; }
    for (ssize_t i=0;i<count;++i) {
        unsigned char ch=(unsigned char)bytes[i];
        if (ch==3) {
            while (term->length && term->queue[term->length-1]!='\n') --term->length;
            term->overflow=false;
            term->interrupted=true;
            echo(term,"^C\n",3);
            npa4_interrupt(shell);
        } else if (term->raw && ch==4) {
            term->eof=true;
        } else if (term->raw && (ch==127 || ch==8)) {
            if (term->length && term->queue[term->length-1]!='\n') {
                do { --term->length; } while (term->length && ((unsigned char)term->queue[term->length]&0xc0)==0x80);
                echo(term,"\b \b",3);
            }
        } else if (term->length<NPA4_MAX_LINE) {
            if (term->raw && ch=='\r') ch='\n';
            if (ch!='\r') {
                char glyph=(char)ch;
                term->queue[term->length++]=glyph;
                if (ch>=32 || ch=='\n') echo(term,&glyph,1);
            }
        } else {
            term->overflow=true;
        }
    }
}

static npa_status await(nopen_api_ctx_t *ctx,terminal4 *term,uint32_t ms,unsigned *event)
{
    if (npa_cancelled(ctx)) return NPA_CANCELLED;
    for (;;) {
        if (term->interrupted) { *event=NPA4_INTERRUPT; return NPA_OK; }
        if (term->overflow) {
            term->length=0;
            term->overflow=false;
            return NPA_LIMIT;
        }
        if (memchr(term->queue,'\n',term->length)) { *event=NPA4_LINE; return NPA_OK; }
        if (term->length) { *event=NPA4_KEY; return NPA_OK; }
        if (term->eof) { *event=NPA4_EOF; return NPA_OK; }
        struct pollfd read_fd={.fd=term->fd,.events=POLLIN};
        npa_status rc=npa4_poll(ctx,&read_fd,1,ms);
        if (rc!=NPA_OK) return rc;
        npa4_terminal_input(ctx);
    }
}

npa_status npa4_terminal_wait(nopen_api_ctx_t *ctx,npa_handle h,uint32_t ms,unsigned *event)
{
    if (!event) return NPA_INVALID;
    terminal4 *term=npa4_payload(ctx,h,NPA4_TERMINAL_SLOT);
    if (!term) return NPA_DENIED;
    npa_status rc=await(ctx,term,ms,event);
    if (rc==NPA_OK && *event==NPA4_INTERRUPT)
        term->interrupted=false;
    return rc;
}

npa_status npa4_terminal_take(nopen_api_ctx_t *ctx,npa_handle h,bool line,npa_buf *out)
{
    if (!out) return NPA_INVALID;
    *out=(npa_buf){0};
    terminal4 *term=npa4_payload(ctx,h,NPA4_TERMINAL_SLOT);
    if (!term) return NPA_DENIED;
    for (;;) {
        if (npa_cancelled(ctx)) return NPA_CANCELLED;
        if (term->interrupted) { term->interrupted=false; return NPA_EMPTY; }
        if (term->overflow) {
            term->overflow=false;
            term->length=0;
            return NPA_LIMIT;
        }
        char *end=memchr(term->queue,'\n',term->length);
        if (term->length && (end || term->eof || !line)) {
            size_t bytes=line?(end?(size_t)(end-term->queue):term->length):1;
            if (!line) {
                size_t cursor=0;
                uint32_t cp;
                if (npa_utf8_next((npa_span){term->queue,term->length},&cursor,&cp)) bytes=cursor;
            }
            npa_status rc=npa_alloc_buf(bytes,out);
            if (rc!=NPA_OK) return rc;
            memcpy(out->data,term->queue,bytes);
            size_t used=bytes+(line && end?1:0);
            memmove(term->queue,term->queue+used,term->length-used);
            term->length-=used;
            return NPA_OK;
        }
        if (term->eof) return NPA_NOT_FOUND;
        struct pollfd input={.fd=term->fd,.events=POLLIN};
        npa_status rc=npa4_poll(ctx,&input,1,UINT32_MAX);
        if (rc!=NPA_OK) return rc;
        npa4_terminal_input(ctx);
    }
}

npa_status npa4_terminal_size(nopen_api_ctx_t *ctx,npa_handle h,npa_value *out)
{
    if (!out) return NPA_INVALID;
    terminal4 *term=npa4_payload(ctx,h,NPA4_TERMINAL_SLOT);
    if (!term) return NPA_DENIED;
    struct winsize size={.ws_row=24,.ws_col=80};
    if (term->raw && ioctl(term->fd,TIOCGWINSZ,&size)<0) return npa4_errno(errno);
    const char *keys[]={"Satır","Sütun"};
    npa_value values[]={npa_int(size.ws_row?size.ws_row:24),npa_int(size.ws_col?size.ws_col:80)};
    return npa4_record(keys,values,2,out);
}

npa_status npa4_terminal_clear(nopen_api_ctx_t *ctx,npa_handle h)
{
    terminal4 *term=npa4_payload(ctx,h,NPA4_TERMINAL_SLOT);
    if (!term) return NPA_DENIED;
    if (!term->echo) return NPA_OK;
    const char esc[]="\033[2J\033[H";
    return write(term->out,esc,sizeof(esc)-1)==sizeof(esc)-1?NPA_OK:NPA_IO;
}
