#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "internal4.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); exit(1); } } while (0)

static int fds(void)
{
    DIR *directory=opendir("/proc/self/fd");
    CHECK(directory);
    int count=0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}

static nopen_api_ctx_t *context(void)
{
    nopen_api_ctx_t *ctx=npa_create(NULL,0,NULL,4);
    CHECK(ctx);
    return ctx;
}

static bool equals(npa_buf buffer,const char *value)
{
    return buffer.len==strlen(value) && !memcmp(buffer.data,value,buffer.len);
}

static void files(const char *root)
{
    nopen_api_ctx_t *a=context(),*b=context();
    npa_handle grant=0, other=0;
    const npa4_config configuration={.grants=NPA4_FS,.root=root};
    CHECK(npa4_configure(a,&configuration)==NPA_OK && npa4_configure(b,&configuration)==NPA_OK);
    CHECK(npa4_open(a,NPA4_FS,&grant)==NPA_OK && npa4_open(b,NPA4_FS,&other)==NPA_OK && grant!=other);
    CHECK(npa_slot_for(a,grant)->kind==NPA4_FS_SLOT);
    CHECK(npa4_cd(b,grant,NPA_LITERAL("."))==NPA_DENIED);
    CHECK(npa4_mkdir(a,grant,NPA_LITERAL("Deneme"))==NPA_OK);
    CHECK(npa4_cd(a,grant,NPA_LITERAL("Deneme"))==NPA_OK);
    npa_buf output={0};
    CHECK(npa4_pwd(a,grant,&output)==NPA_OK && equals(output,"/Deneme"));
    npa_buf_free(&output);
    CHECK(npa4_pwd(b,other,&output)==NPA_OK && equals(output,"/"));
    npa_buf_free(&output);
    CHECK(npa4_cd(a,grant,NPA_LITERAL("../../"))==NPA_DENIED);
    CHECK(npa4_write(a,grant,NPA_LITERAL("not"),NPA_LITERAL("İzmir"))==NPA_OK);
    CHECK(npa4_write(a,grant,NPA_LITERAL("not"),NPA_LITERAL("Aydın"))==NPA_OK);
    CHECK(npa4_copy(a,grant,NPA_LITERAL("not"),NPA_LITERAL("kopya"))==NPA_OK);
    CHECK(npa4_move(a,grant,NPA_LITERAL("kopya"),NPA_LITERAL("taşındı"))==NPA_OK);
    CHECK(npa4_read(a,grant,NPA_LITERAL("taşındı"),&output)==NPA_OK && equals(output,"Aydın"));
    npa_buf_free(&output);
    char link[4096];
    snprintf(link,sizeof(link),"%s/Deneme/kaçış",root);
    CHECK(symlink("/etc/passwd",link)==0);
    CHECK(npa4_read(a,grant,NPA_LITERAL("kaçış"),&output)==NPA_DENIED);
    npa_value info={0},kind={0};
    CHECK(npa4_info(a,grant,NPA_LITERAL("kaçış"),&info)==NPA_OK);
    CHECK(npa_member(info,NPA_LITERAL("Tür"),&kind)==NPA_OK && npa_string_view(kind).len==strlen("Sembolik Bağ"));
    npa_drop(info);
    CHECK(npa4_list(a,grant,NPA_LITERAL("."),&info)==NPA_OK && npa_count(info)==3);
    npa_drop(info);
    CHECK(npa4_disk(a,grant,&info)==NPA_OK);
    npa_drop(info);
    CHECK(npa4_remove(a,grant,NPA_LITERAL("kaçış"),false)==NPA_OK);
    CHECK(npa4_remove(a,grant,NPA_LITERAL("taşındı"),false)==NPA_OK);
    CHECK(npa4_remove(a,grant,NPA_LITERAL("not"),false)==NPA_OK);
    CHECK(npa4_remove(b,other,NPA_LITERAL("Deneme"),true)==NPA_OK);
    CHECK(npa4_close(a,grant,NPA4_FS_SLOT)==NPA_OK &&
          npa4_cd(a,grant,NPA_LITERAL("."))==NPA_DENIED);
    npa_destroy(b);
    npa_destroy(a);
    puts("PASS FS confined relative paths, symlink denial, atomic rename, metadata and independently pinned cwd");
}

static npa_value list(const char *const *args,size_t n)
{
    npa_value elements[8]={0},result={0};
    CHECK(n<=8);
    for (size_t i=0;i<n;++i) CHECK(npa_string((npa_span){args[i],strlen(args[i])},elements+i)==NPA_OK);
    CHECK(npa_list(elements,n,&result)==NPA_OK);
    for (size_t i=0;i<n;++i) npa_drop(elements[i]);
    return result;
}

static npa_handle spawn(nopen_api_ctx_t *ctx,npa_handle grant,const char *program,const char *const *args,size_t count)
{
    npa_handle child=0;
    npa_value values=list(args,count);
    CHECK(npa4_spawn(ctx,grant,(npa_span){program,strlen(program)},values,NPA_LITERAL("."),(npa_value){0},&child)==NPA_OK);
    npa_drop(values);
    return child;
}

typedef struct { nopen_api_ctx_t *ctx; int writer; bool cancel; } delayed;
static void *notify(void *data)
{
    delayed *later=data;
    struct timespec pause={.tv_nsec=120000000};
    nanosleep(&pause,NULL);
    if (later->cancel) npa_cancel(later->ctx);
    else CHECK(write(later->writer,"\003",1)==1);
    return NULL;
}

static double milliseconds(clockid_t clock)
{
    struct timespec ts;
    CHECK(clock_gettime(clock,&ts)==0);
    return ts.tv_sec*1000.0+ts.tv_nsec/1e6;
}

static void child_tests(const char *program)
{
    int input[2];
    CHECK(pipe2(input,O_CLOEXEC)==0);
    nopen_api_ctx_t *ctx=context(),*other=context();
    const char *allow[]={program};
    npa4_config cfg={.grants=NPA4_PROCESS|NPA4_TERMINAL,.exec_allow=allow,.exec_count=1,
                     .input_fd=input[0],.output_fd=-1};
    CHECK(npa4_configure(ctx,&cfg)==NPA_OK);
    cfg.grants=NPA4_PROCESS;
    CHECK(npa4_configure(other,&cfg)==NPA_OK);
    npa_handle process,terminal,second;
    CHECK(npa4_open(ctx,NPA4_PROCESS,&process)==NPA_OK && npa4_open(ctx,NPA4_TERMINAL,&terminal)==NPA_OK);
    CHECK(npa4_open(other,NPA4_PROCESS,&second)==NPA_OK);
    CHECK(npa4_env_set(ctx,process,NPA_LITERAL("TEST"),NPA_LITERAL("Aydın"))==NPA_OK);
    CHECK(npa4_env_set(ctx,process,NPA_LITERAL("LD_PRELOAD"),NPA_LITERAL("unused"))==NPA_DENIED);
    npa_buf data={0};
    CHECK(npa4_env_get(other,second,NPA_LITERAL("TEST"),&data)==NPA_NOT_FOUND);
    const char *argv[]={"--echo",";","|","$(not-executed)"};
    npa_handle child=spawn(ctx,process,program,argv,4);
    CHECK(npa4_receive(ctx,child,false,1000,&data)==NPA_OK && equals(data,";|$(not-executed)"));
    npa_buf_free(&data);
    CHECK(npa4_receive(ctx,child,true,1000,&data)==NPA_OK && equals(data,"Aydın"));
    npa_buf_free(&data);
    int code;
    CHECK(npa4_wait(ctx,child,2000,&code)==NPA_OK && code==7);
    CHECK(npa4_close(ctx,child,NPA4_CHILD_SLOT)==NPA_OK);
    const char *copy[]={"--copy"};
    child=spawn(ctx,process,program,copy,1);
    size_t sent=0;
    CHECK(npa4_send(ctx,child,NPA_LITERAL("boru"),100,&sent)==NPA_OK && sent==4);
    CHECK(npa4_end_input(ctx,child)==NPA_OK);
    CHECK(npa4_receive(ctx,child,false,1000,&data)==NPA_OK && equals(data,"boru"));
    npa_buf_free(&data);
    CHECK(npa4_wait(ctx,child,2000,&code)==NPA_OK && code==0);
    CHECK(npa4_close(ctx,child,NPA4_CHILD_SLOT)==NPA_OK);
    npa_value empty=list(NULL,0);
    CHECK(npa4_spawn(ctx,process,NPA_LITERAL("/bin/false"),empty,NPA_LITERAL("."),(npa_value){0},&child)==NPA_DENIED);
    npa_drop(empty);
    puts("PASS argv literal ; | $(...) stdout/stderr, inherited context environment, exit code and binary allowlist");

    double wall=milliseconds(CLOCK_MONOTONIC),cpu=milliseconds(CLOCK_THREAD_CPUTIME_ID);
    unsigned event;
    CHECK(npa4_terminal_wait(ctx,terminal,140,&event)==NPA4_TIMEOUT);
    double wall_elapsed=milliseconds(CLOCK_MONOTONIC)-wall;
    double cpu_elapsed=milliseconds(CLOCK_THREAD_CPUTIME_ID)-cpu;
    CHECK(wall_elapsed>=135 && cpu_elapsed<10);
    printf("PASS terminal idle wall_ms=%.2f cpu_ms=%.3f\n",wall_elapsed,cpu_elapsed);
    const char *hold[]={"--hold"};
    child=spawn(ctx,process,program,hold,1);
    delayed stop={.ctx=ctx,.writer=input[1]};
    pthread_t thread;
    CHECK(!pthread_create(&thread,NULL,notify,&stop));
    npa_status first=npa4_wait(ctx,child,1200,&code);
    CHECK(first==NPA_EMPTY || first==NPA_OK);
    CHECK(!pthread_join(thread,NULL));
    CHECK(npa4_wait(ctx,child,1000,&code)==NPA_OK && code==130);
    CHECK(npa4_close(ctx,child,NPA4_CHILD_SLOT)==NPA_OK);
    CHECK(npa4_terminal_wait(ctx,terminal,100,&event)==NPA_OK && event==NPA4_INTERRUPT);
    CHECK(write(input[1],"sonraki\n",8)==8);
    CHECK(npa4_terminal_take(ctx,terminal,true,&data)==NPA_OK && equals(data,"sonraki"));
    npa_buf_free(&data);
    puts("PASS Ctrl+C interrupts only the foreground group; next terminal line works");

    child=spawn(ctx,process,program,hold,1);
    stop.cancel=true;
    CHECK(!pthread_create(&thread,NULL,notify,&stop));
    wall=milliseconds(CLOCK_MONOTONIC);
    CHECK(npa4_wait(ctx,child,UINT32_MAX,&code)==NPA_CANCELLED);
    CHECK(!pthread_join(thread,NULL));
    printf("PASS cancel wake_ms=%.2f\n",milliseconds(CLOCK_MONOTONIC)-wall);
    npa_destroy(ctx);
    npa_destroy(other);
    close(input[0]);
    close(input[1]);
    int status;
    CHECK(waitpid(-1,&status,WNOHANG)==-1 && errno==ECHILD);
    puts("PASS spawned children and process groups cleaned; zombies=0");
}

static void tty_test(void)
{
    int master=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC);
    CHECK(master>=0 && grantpt(master)==0 && unlockpt(master)==0);
    char *device=ptsname(master);
    CHECK(device);
    int slave=open(device,O_RDWR|O_NOCTTY|O_CLOEXEC);
    CHECK(slave>=0);
    struct termios before,raw,after;
    CHECK(tcgetattr(slave,&before)==0);
    nopen_api_ctx_t *ctx=context();
    npa4_config cfg={.grants=NPA4_TERMINAL,.input_fd=slave,.output_fd=slave};
    CHECK(npa4_configure(ctx,&cfg)==NPA_OK);
    npa_handle term;
    CHECK(npa4_open(ctx,NPA4_TERMINAL,&term)==NPA_OK && tcgetattr(slave,&raw)==0 &&
          !(raw.c_lflag&(ICANON|ECHO|ISIG)));
    CHECK(npa4_close(ctx,term,NPA4_TERMINAL_SLOT)==NPA_OK && tcgetattr(slave,&after)==0);
    CHECK(before.c_lflag==after.c_lflag && before.c_iflag==after.c_iflag &&
          before.c_oflag==after.c_oflag && before.c_cflag==after.c_cflag);
    npa_destroy(ctx);
    close(slave);
    close(master);
    puts("PASS PTY termios raw mode restored after handle close");
}

typedef struct { uint32_t op,target,value; } mock_request;
typedef struct { npa_status status; uint32_t ticket; } mock_reply;
static void *mock_magma(void *arg)
{
    int fd=*(int *)arg;
    mock_request request;
    uint32_t ticket=0;
    unsigned clock=0,expiry=0;
    while (recv(fd,&request,sizeof(request),0)==sizeof(request)) {
        mock_reply reply={.status=NPA_OK};
        if (request.op==NPA4_US_OPEN) {
            /* The test peer authorizes only a matching host session. */
        } else if (request.op==NPA4_US_REQUEST) {
            ticket=81+clock;
            expiry=clock+2;
            reply.ticket=ticket;
        } else if (request.op==NPA4_US_APPROVE || request.op==NPA4_US_CANCEL) {
            if (ticket && request.target==ticket && clock<expiry) ticket=0;
            else reply.status=NPA_DENIED;
        } else reply.status=NPA_DENIED;
        ++clock;
        CHECK(send(fd,&reply,sizeof(reply),0)==sizeof(reply));
    }
    return NULL;
}

static npa_status mock_call(void *data,enum npa4_admin_operation op,uint32_t target,uint32_t value,npa_buf *text,uint32_t *number)
{
    (void)text;
    int fd=*(int *)data;
    mock_request request={(uint32_t)op,target,value};
    mock_reply reply;
    if (send(fd,&request,sizeof(request),0)!=sizeof(request) ||
        recv(fd,&reply,sizeof(reply),0)!=sizeof(reply)) return NPA_IO;
    *number=reply.ticket;
    return reply.status;
}

static void admin_test(void)
{
    int peers[2];
    CHECK(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,peers)==0);
    pthread_t broker;
    CHECK(!pthread_create(&broker,NULL,mock_magma,peers+1));
    nopen_api_ctx_t *ctx=context();
    npa4_config cfg={.grants=NPA4_ADMIN,.admin=mock_call,.admin_user=peers};
    npa_handle admin;
    CHECK(npa4_configure(ctx,&cfg)==NPA_OK && npa4_open(ctx,NPA4_ADMIN,&admin)==NPA_OK);
    npa_buf ignored={0};
    uint32_t number=0;
    CHECK(npa4_admin(ctx,admin,NPA4_US_TERMINATE,1,0,&ignored,&number)==NPA_DENIED);
    CHECK(npa4_admin(ctx,admin,NPA4_US_APPROVE,44,0,&ignored,&number)==NPA_DENIED);
    CHECK(npa4_admin(ctx,admin,NPA4_US_REQUEST,2,0,&ignored,&number)==NPA_OK && number);
    uint32_t ticket=number;
    CHECK(npa4_admin(ctx,admin,NPA4_US_CANCEL,ticket,0,&ignored,&number)==NPA_OK);
    CHECK(npa4_admin(ctx,admin,NPA4_US_APPROVE,ticket,0,&ignored,&number)==NPA_DENIED);
    CHECK(npa4_admin(ctx,admin,NPA4_US_REQUEST,3,0,&ignored,&number)==NPA_OK && number);
    ticket=number;
    CHECK(npa4_admin(ctx,admin,NPA4_US_FREEZE,50,0,&ignored,&number)==NPA_DENIED);
    CHECK(npa4_admin(ctx,admin,NPA4_US_APPROVE,ticket,0,&ignored,&number)==NPA_DENIED);
    CHECK(npa4_admin(ctx,admin,NPA4_US_REQUEST,1,0,&ignored,&number)==NPA_OK && number);
    CHECK(npa4_admin(ctx,admin,NPA4_US_APPROVE,number,0,&ignored,&number)==NPA_OK);
    npa_destroy(ctx);
    close(peers[0]);
    CHECK(!pthread_join(broker,NULL));
    close(peers[1]);
    puts("PASS isolated mock Magma IPC root ticket, unauthorized approval, cancel and expiry; PID 1 rejected");
}

int main(int argc,char **argv)
{
    if (argc>1 && !strcmp(argv[1],"--echo")) {
        CHECK(argc==5);
        printf("%s%s%s",argv[2],argv[3],argv[4]);
        const char *text=getenv("TEST");
        fputs(text?text:"",stderr);
        return 7;
    }
    if (argc>1 && !strcmp(argv[1],"--copy")) {
        char buffer[16];
        ssize_t length;
        while ((length=read(0,buffer,sizeof(buffer)))>0)
            CHECK(write(1,buffer,(size_t)length)==length);
        CHECK(length==0);
        return 0;
    }
    if (argc>1 && !strcmp(argv[1],"--hold")) {
        for (;;) pause();
    }
    int before=fds();
    nopen_api_ctx_t *unprivileged=context();
    npa_handle denied;
    for (unsigned grant=1;grant<=NPA4_ADMIN;grant*=2)
        CHECK(npa4_open(unprivileged,grant,&denied)==NPA_DENIED);
    npa_destroy(unprivileged);
    puts("PASS default deny all four API 4 grants");
    char path[]=".api4-fs-XXXXXX";
    CHECK(mkdtemp(path));
    files(path);
    CHECK(rmdir(path)==0);
    char program[4096];
    ssize_t length=readlink("/proc/self/exe",program,sizeof(program)-1);
    CHECK(length>0 && length<(ssize_t)sizeof(program)-1);
    program[length]=0;
    child_tests(program);
    tty_test();
    admin_test();
    int after=fds();
    printf("PASS fds_before=%d fds_after=%d\n",before,after);
    CHECK(before==after);
    return 0;
}
