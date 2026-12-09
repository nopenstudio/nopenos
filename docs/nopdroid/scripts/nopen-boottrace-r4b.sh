#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$HOME/NopenAndroid/NA-004-R2"
E=nopen-shell/evidence/BOOT-TRACE.PX0FNl
U="$E/unpack-android"
B=$(mktemp -d "$E/trace-r4b.XXXXXX")
for t in aarch64-linux-gnu-gcc python3 mkbootimg unpack_bootimg avbtool cpio gzip readelf; do command -v "$t" >/dev/null; done
printf '%s  %s\n' \
43abb9b3613c24af3820bc9b869b7fefa625d44aeb79a8adbd04b99c08d3c3f7 "$U/kernel" \
86ce145276a684dcaf05470c92074db745cab2b2e19b9c1ad57678a267bfda6a "$U/dtb" \
dc8473f0888f5596adc5d5ac2d7a16e66b2dfa67f6869b8dbaf97a99a7adafe8 "$U/ramdisk" \
47660a3844f92a4a4e7e25cb68a3a60c7a96d605a9517b320087ee7cf00d45a5 "$E/android-init" | sha256sum -c -
cat > "$B/trace.c" <<'C'
/* AArch64 Linux, no libc. R4B: filtered kmsg and optional isolated tracefs events. */
typedef unsigned long U;
/* Freestanding runtime: volatile stores prevent lowering this loop to memset. */
__attribute__((noinline, used))
void *memset(void *dst, int value, U count) {
    volatile unsigned char *p = (volatile unsigned char *)dst;
    for (U i = 0; i < count; ++i) p[i] = (unsigned char)value;
    return dst;
}

static long sc(long n,long a,long b,long c,long d,long e,long f) {
    register long x8 __asm__("x8")=n;
    register long x0 __asm__("x0")=a;
    register long x1 __asm__("x1")=b;
    register long x2 __asm__("x2")=c;
    register long x3 __asm__("x3")=d;
    register long x4 __asm__("x4")=e;
    register long x5 __asm__("x5")=f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
#define P(x) ((long)(x))
#define AT -100
static long op(const char *p,long f,long m){return sc(56,AT,P(p),f,m,0,0);}
static long rd(long fd,void *p,long n){return sc(63,fd,P(p),n,0,0,0);}
static long wr(long fd,const char *p,long n){return sc(64,fd,P(p),n,0,0,0);}
static void cl(long f){sc(57,f,0,0,0,0,0);}
static long len(const char *p){long n=0;while(p[n])n++;return n;}
static int eq(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int prefix(const char *a,const char *b){while(*b)if(*a++!=*b++)return 0;return 1;}
static long num(const char *p){long n=0;if(*p<'0'||*p>'9')return -1;while(*p>='0'&&*p<='9'){n=n*10+*p++-'0';if(n>1048575)return -1;}return *p? -1:n;}
static void nap(void){long ts[2]={0,100000000};sc(101,P(ts),0,0,0,0,0);}
static long node(const char *p,long m,U dev){return sc(33,AT,P(p),m,dev,0,0);}
static void rm(const char *p,long flags){sc(35,AT,P(p),flags,0,0,0);}
static long mt(const char *s,const char *p,const char *t,long flags){return sc(40,P(s),P(p),P(t),flags,0,0);}
static long um(const char *p){return sc(39,P(p),0,0,0,0,0);}
static void kmsg(const char *s){
    if(node("/.nopen-kmsg",0020600,0x10b)!=0)return;
    long f=op("/.nopen-kmsg",1,0);
    if(f>=0){wr(f,s,len(s));cl(f);}rm("/.nopen-kmsg",0);
}
static int mark(const char *path,const char *msg){
    static const unsigned char uuid[16]={0x96,0xdc,0x90,0xcf,0x63,0xe6,0x40,0x8d,0x8f,0xf2,0x87,0xdb,0xc5,0x40,0xf4,0xaa};
    char u[1024]; unsigned char sb[2048];
    long ma=-1,mi=-1,f,n=0;int part=0,ok=0;
    if(mt("sysfs","/sys","sysfs",0)!=0)return 0;
    for(int i=0;i<20;i++){
        f=op("/sys/class/block/mmcblk0p76/uevent",0,0);
        if(f>=0){n=rd(f,u,sizeof(u)-1);cl(f);if(n>0){u[n]=0;break;}}
        nap();n=0;
    }
    if(um("/sys")!=0)return 0;
    if(n<=0)return 0;
    for(char *p=u;*p;){char *q=p;while(*q&&*q!='\n')q++;char end=*q;*q=0;
        if(prefix(p,"MAJOR="))ma=num(p+6);
        if(prefix(p,"MINOR="))mi=num(p+6);
        if(eq(p,"PARTNAME=cache"))part=1;
        if(!end)break;
        p=q+1;
    }
    if(!part||ma<0||ma>4095||mi<0)return 0;
    U dev=((U)ma<<8)|((U)mi&255)|(((U)mi&~255UL)<<12);
    if(node("/.nopen-cachedev",0060600,dev)!=0)return 0;
    f=op("/.nopen-cachedev",0,0);
    if(f<0)goto done;
    n=rd(f,sb,sizeof(sb));cl(f);
    if(n!=sizeof(sb)||sb[1080]!=0x53||sb[1081]!=0xef)goto done;
    for(int i=0;i<16;i++)if(sb[1128+i]!=uuid[i])goto done;
    if(sc(34,AT,P("/.nopen-cache"),0700,0,0,0)!=0)goto done;
    if(mt("/.nopen-cachedev","/.nopen-cache","ext4",14)==0){
        f=op(path,1|64|128,0600); /* O_WRONLY|O_CREAT|O_EXCL */
        if(f>=0){
            long sz=len(msg),w=wr(f,msg,sz);
            long a=sc(82,f,0,0,0,0,0),b=sc(267,f,0,0,0,0,0);
            ok=(w==sz && a==0 && b==0);cl(f);
            f=op("/.nopen-cache",0,0);
            if(f>=0){if(sc(82,f,0,0,0,0,0)!=0)ok=0;cl(f);}else ok=0;
        }
        if(um("/.nopen-cache")!=0){kmsg("<3>NOPEN TRACE: cache unmount failed\n");return 0;}
    }
    rm("/.nopen-cache",0x200);
done:rm("/.nopen-cachedev",0);return ok;
}
static long collector_cache(void){
    static const unsigned char uuid[16]={0x96,0xdc,0x90,0xcf,0x63,0xe6,0x40,0x8d,0x8f,0xf2,0x87,0xdb,0xc5,0x40,0xf4,0xaa};
    char u[1024]; unsigned char sb[2048];
    long ma=-1,mi=-1,f,n=0;int part=0;
    if(mt("sysfs","/sys","sysfs",0)!=0)return -1;
    for(int i=0;i<20;i++){
        f=op("/sys/class/block/mmcblk0p76/uevent",0,0);
        if(f>=0){n=rd(f,u,sizeof(u)-1);cl(f);if(n>0){u[n]=0;break;}}
        nap();n=0;
    }
    if(um("/sys")!=0)return -1;
    if(n<=0)return -1;
    for(char *p=u;*p;){char *q=p;while(*q&&*q!='\n')q++;char end=*q;*q=0;
        if(prefix(p,"MAJOR="))ma=num(p+6);
        if(prefix(p,"MINOR="))mi=num(p+6);
        if(eq(p,"PARTNAME=cache"))part=1;
        if(!end)break;
        p=q+1;
    }
    if(!part||ma<0||ma>4095||mi<0)return -1;
    U dev=((U)ma<<8)|((U)mi&255)|(((U)mi&~255UL)<<12);
    if(node("/.nopen-r4b-cachedev",0060600,dev)!=0)return -1;
    f=op("/.nopen-r4b-cachedev",0,0);
    if(f<0)goto done;
    n=rd(f,sb,sizeof(sb));cl(f);
    if(n!=sizeof(sb)||sb[1080]!=0x53||sb[1081]!=0xef)goto done;
    for(int i=0;i<16;i++)if(sb[1128+i]!=uuid[i])goto done;
    if(sc(34,AT,P("/.nopen-r4b-cache"),0700,0,0,0)!=0)goto done;
    if(mt("/.nopen-r4b-cachedev","/.nopen-r4b-cache","ext4",14)!=0)goto done;
    long dir=op("/.nopen-r4b-cache",0,0);
    if(dir<0)goto done;
    char path[]="/.nopen-r4b-cache/NOPEN_BOOT_TRACE_R4B_KMSG_1.log";
    long out=-1;
    for(int i=0;i<4;i++){
        path[sizeof(path)-6]='1'+i;
        out=op(path,1|64|128|4096,0600); /* O_DSYNC */
        if(out>=0)break;
        if(out!=-17)break;
    }
    if(out>=0){if(sc(82,dir,0,0,0,0,0)!=0){cl(out);out=-1;}}
    cl(dir);return out;
done:rm("/.nopen-r4b-cachedev",0);return -1;
}
static int record(long fd,const char *s,long n){
    while(n>0){long w=wr(fd,s,n);if(w==-4)continue;if(w<=0)return 0;s+=w;n-=w;}
    return 1; /* output opened O_DSYNC; no redundant fsync per record */
}
static long seconds(void){long ts[2]={0,0};if(sc(113,1,P(ts),0,0,0,0)<0)return -1;return ts[0];}
static void child_exit(void){sc(93,0,0,0,0,0,0);for(;;)nap();}
/* Suppress only libfs_mgr hexadecimal dump records, not textual errors. */
static int hexchar(char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F');}
static int dump_line(const char *p,long n){
    const char *tag=";init: [libfs_mgr]"; long t=len(tag), i=0;
    while(i<n && p[i]!=';')i++;
    if(i+t>n)return 0;
    for(long j=0;j<t;j++)if(p[i+j]!=tag[j])return 0;
    i+=t;while(i<n&&(p[i]==' '||p[i]=='\t'))i++;
    if(i<n&&p[i]=='*'&&(i+1==n||p[i+1]=='\n'||p[i+1]=='\r'))return 1;
    if(i+3>=n||p[i]!='0'||p[i+1]!='x'||!hexchar(p[i+2]))return 0;
    i+=2;while(i<n&&hexchar(p[i]))i++;
    return i<n&&(p[i]==' '||p[i]=='\t');
}
static void short_nap(void){long ts[2]={0,5000000};sc(101,P(ts),0,0,0,0,0);}
/* All tracing settings live in a named instance; never change global tracing. */
static int put(long out,const char *s){return record(out,s,len(s));}
static int status_num(long out,const char *tag,long v){
    char b[64];long n=0; U u;
    if(v<0){b[n++]='-';u=(U)(-(v+1))+1;}else u=(U)v;
    char digits[32];long d=0;do{digits[d++]='0'+u%10;u/=10;}while(u);
    while(d)b[n++]=digits[--d];
    b[n++]='\n';
    return put(out,tag)&&record(out,b,n);
}
static int tracepath(const char *tracebase,char *p,const char *suffix){
    long a=len(tracebase),b=len(suffix);if(a+b>=512)return 0;
    for(long i=0;i<a;i++)p[i]=tracebase[i];
    for(long i=0;i<=b;i++)p[a+i]=suffix[i];
    return 1;
}
static long tracewrite(const char *tracebase,const char *suffix,const char *value){
    char p[512];if(!tracepath(tracebase,p,suffix))return -36;
    long f=op(p,1,0);if(f<0)return f;
    long n=wr(f,value,len(value));cl(f);return n==len(value)?0:(n<0?n:-5);
}
static int event_on(const char *tracebase,long out,const char *event,const char *filter){
    char p[256];const char *pre="/events/";long n=0;
    for(long i=0;pre[i];i++)p[n++]=pre[i];
    for(long i=0;event[i]&&n<200;i++)p[n++]=event[i];
    const char *f="/filter";long j=0;while((p[n+j]=f[j]))j++;
    long rc=0;
    if(filter)rc=tracewrite(tracebase,p,filter);
    if(rc==0){f="/enable";j=0;while((p[n+j]=f[j]))j++;rc=tracewrite(tracebase,p,"1");}
    if(!put(out,"NOPEN R4B EVENT ")||!put(out,event)||!status_num(out," rc=",rc))return 0;
    return rc==0;
}
static void trace_cleanup(const char *tracebase){
    if(!tracebase)return;
    tracewrite(tracebase,"/tracing_on","0");
    tracewrite(tracebase,"/events/enable","0");
    rm(tracebase,0x200);
}
static long trace_setup(long out,const char **base){
    const char *tracebase=0;
    const char *root="/.nopen-r4b-trace";
    long rc=sc(34,AT,P(root),0700,0,0,0);
    if(rc<0){status_num(out,"NOPEN R4B TRACE DIR rc=",rc);return -1;}
    rc=mt("tracefs",root,"tracefs",14);
    if(rc==0)tracebase="/.nopen-r4b-trace/instances/nopen_r4b";
    else{
        status_num(out,"NOPEN R4B TRACEFS MOUNT rc=",rc);
        rc=mt("debugfs",root,"debugfs",14);
        if(rc!=0){status_num(out,"NOPEN R4B DEBUGFS MOUNT rc=",rc);return -1;}
        tracebase="/.nopen-r4b-trace/tracing/instances/nopen_r4b";
    }
    rc=sc(34,AT,P(tracebase),0700,0,0,0);
    if(rc<0){status_num(out,"NOPEN R4B TRACE INSTANCE rc=",rc);tracebase=0;return -1;}
    rc=tracewrite(tracebase,"/tracing_on","0");
    if(rc!=0){status_num(out,"NOPEN R4B TRACE STOP rc=",rc);trace_cleanup(tracebase);return -1;}
    /* Do not collect general syscalls or arguments except narrowly scoped events. */
    int reboot=event_on(tracebase,out,"syscalls/sys_enter_reboot",0);
    if(!reboot)reboot=event_on(tracebase,out,"raw_syscalls/sys_enter","id == 142"); /* AArch64 __NR_reboot */
    event_on(tracebase,out,"syscalls/sys_exit_reboot",0);
    event_on(tracebase,out,"sched/sched_process_exec","common_pid == 1");
    event_on(tracebase,out,"syscalls/sys_exit_execve","common_pid == 1 && ret < 0");
    event_on(tracebase,out,"syscalls/sys_enter_write","common_pid == 1 && count >= 65536");
    event_on(tracebase,out,"syscalls/sys_exit_write","common_pid == 1 && (ret >= 65536 || ret < 0)");
    char p[512];if(!tracepath(tracebase,p,"/trace_pipe")){trace_cleanup(tracebase);return -1;}
    long f=op(p,2048,0);
    if(f<0){status_num(out,"NOPEN R4B TRACE PIPE rc=",f);trace_cleanup(tracebase);return -1;}
    rc=tracewrite(tracebase,"/tracing_on","1");
    if(rc!=0){status_num(out,"NOPEN R4B TRACE START rc=",rc);cl(f);trace_cleanup(tracebase);return -1;}
    put(out,reboot?"NOPEN R4B REBOOT EVENT ARMED\n":"NOPEN R4B REBOOT EVENT UNAVAILABLE\n");
    put(out,"NOPEN R4B TRACE PIPE READY\n");*base=tracebase;return f;
}
static void collector(long ready){
    /* clone(CLONE_NEWNS) makes all later mounts local; prevent propagation. */
    if(mt(0,"/",0,262144|16384)!=0)child_exit();
    if(node("/.nopen-r4b-kmsg",0020600,0x10b)!=0)child_exit();
    long k=op("/.nopen-r4b-kmsg",2048,0); /* O_NONBLOCK */
    rm("/.nopen-r4b-kmsg",0);
    if(k<0)child_exit();
    if(sc(62,k,0,2,0,0,0)<0)child_exit(); /* SEEK_END: only new records */
    long out=collector_cache();if(out<0)child_exit();
    if(!record(out,"NOPEN R4B COLLECTOR READY\n",len("NOPEN R4B COLLECTOR READY\n")))child_exit();
    int proc_ok=(mt("proc","/proc","proc",14)==0);
    if(!proc_ok)record(out,"NOPEN R4B PROC MOUNT FAILED\n",len("NOPEN R4B PROC MOUNT FAILED\n"));
    const char *tracebase=0;
    long tr=trace_setup(out,&tracebase);
    wr(ready,"R",1);cl(ready);
    char buf[16384],prev[512]={0},exe[512];long total=0; int dump_seen=0;
    long begin=seconds(), heartbeat=begin, last_proc_error=0;
    int k_active=1;
    for(int tick=0;tick<18000;tick++){
        long now=seconds();if(begin>=0 && now>=begin+90)break;
        if(now>=0 && now!=heartbeat){
            if(!status_num(out,"NOPEN R4B HEARTBEAT uptime_s=",now))goto finish;
            heartbeat=now;
        }
        if(tr>=0){
            for(int j=0;j<32;j++){
                long t=rd(tr,buf,sizeof(buf));
                if(t>0){if(total+t>1048576||!put(out,"NOPEN R4B FTRACE BEGIN\n")||!record(out,buf,t)||!put(out,"\nNOPEN R4B FTRACE END\n"))goto finish;total+=t;continue;}
                if(t==-4)continue;
                if(t!=-11){status_num(out,"NOPEN R4B TRACE READ rc=",t);cl(tr);tr=-1;}
                break;
            }
        }
        if(proc_ok){
            long n=sc(78,AT,P("/proc/1/exe"),P(exe),sizeof(exe)-1,0,0);
            if(n>0){exe[n]=0;if(!eq(exe,prev)){
                if(!record(out,"NOPEN R4B PID1 EXE: ",len("NOPEN R4B PID1 EXE: "))||!record(out,exe,n)||!record(out,"\n",len("\n")))goto finish;
                for(long j=0;j<=n;j++)prev[j]=exe[j];
            }last_proc_error=0;}
            else if(n<0 && n!=last_proc_error){if(!status_num(out,"NOPEN R4B PID1 READLINK rc=",n))goto finish;last_proc_error=n;}
        }
        int drained=0;
        for(int i=0;k_active&&i<128;i++){
            long n=rd(k,buf,sizeof(buf));
            if(n==-32){if(!record(out,"NOPEN R4B KMSG OVERRUN\n",len("NOPEN R4B KMSG OVERRUN\n")))goto finish;continue;}
            if(n==-4)continue;
            if(n<=0){if(n!=-11){status_num(out,"NOPEN R4B KMSG READ rc=",n);k_active=0;}break;}
            drained++;
            if(dump_line(buf,n)){
                if(!dump_seen){
                    const char *notice="NOPEN R4B HEX DUMP SUPPRESSED\n";
                    if(!record(out,notice,len(notice)))goto finish;
                    dump_seen=1;
                }
                continue;
            }
            if(total+n>1048576)goto finish;
            if(!record(out,buf,n))goto finish;
            total+=n;
        }
        if(drained<128)short_nap();
    }
finish:
    if(tr>=0)cl(tr);
    trace_cleanup(tracebase);
    record(out,"\nNOPEN R4B COLLECTOR END\n",len("\nNOPEN R4B COLLECTOR END\n"));cl(out);cl(k);
    um("/.nopen-r4b-cache");child_exit();
}
static int start_collector(void){
    int pipefd[2];
    if(sc(59,P(pipefd),2048|524288,0,0,0,0)!=0)return 0; /* pipe2 NONBLOCK|CLOEXEC */
    long pid=sc(220,0x20000|17,0,0,0,0,0); /* CLONE_NEWNS|SIGCHLD */
    if(pid==0){cl(pipefd[0]);collector(pipefd[1]);child_exit();}
    cl(pipefd[1]);if(pid<0){cl(pipefd[0]);return 0;}
    char c;int ok=0;
    for(int i=0;i<50;i++){
        long n=rd(pipefd[0],&c,1);
        if(n==1){ok=(c=='R');break;}
        if(n==0)break;
        nap();
    }
    cl(pipefd[0]);
    if(!ok){sc(129,pid,9,0,0,0,0);sc(260,pid,0,1,0,0,0);}
    return ok;
}
void trace_main(long *stack){
    long argc=stack[0];char **argv=(char **)(stack+1);char **env=argv+argc+1;
    kmsg("<5>NOPEN TRACE R4B: PID1 ENTER\n");
    int ok=mark("/.nopen-cache/NOPEN_BOOT_TRACE_R4B_ENTER.log","NOPEN_BOOT_TRACE_R4B PID1 ENTER; original init exec pending\n");
    kmsg(ok?"<5>NOPEN TRACE R4B: cache marker synced\n":"<3>NOPEN TRACE R4B: cache marker unavailable\n");
    int ready=start_collector();
    kmsg(ready?"<5>NOPEN TRACE R4B: collector ready; EXEC ATTEMPT\n":"<3>NOPEN TRACE R4B: collector unavailable; EXEC ATTEMPT\n");
    long rc=sc(221,P("/init.nopen-original"),P(argv),P(env),0,0,0);
    char m[]="NOPEN_BOOT_TRACE_R4B EXEC FAILED errno=0000\n";
    unsigned long v=(rc<0)?(unsigned long)(-rc):0;
    for(int i=0;i<4;i++){m[40-i]='0'+v%10;v/=10;}
    kmsg("<3>NOPEN TRACE R4B: original init exec failed\n");
    mark("/.nopen-cache/NOPEN_BOOT_TRACE_R4B_EXEC_FAIL.log",m);
    for(;;)nap();
}
__asm__(".text\n.global _start\n.type _start,%function\n_start:\nmov x0, sp\nbl trace_main\n1: b 1b\n");
C
# Fix errno formatting by deriving the digit start rather than relying on a literal index.
python3 - "$B/trace.c" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]);s=p.read_text().replace("m[40-i]", "m[sizeof(m)-3-i]")
p.write_text(s)
PY
aarch64-linux-gnu-gcc -O2 -nostdlib -static -no-pie -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -Wall -Wextra -Wl,-e,_start -Wl,--build-id=none -o "$B/trace-init" "$B/trace.c"
readelf -h "$B/trace-init"
readelf -lW "$B/trace-init"
python3 - "$B/trace-init" <<'PY_ELF'
import pathlib, struct, sys
b=pathlib.Path(sys.argv[1]).read_bytes()
assert b[:6] == b'\x7fELF\x02\x01', 'not ELF64 little endian'
h=struct.unpack_from('<16sHHIQQQIHHHHHH',b)
assert h[1]==2 and h[2]==183, 'not static AArch64 ET_EXEC'
loads=[]
for i in range(h[10]):
    t,flags,off,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',b,h[5]+i*h[9])
    if t!=1: continue
    assert fs>0 and fs<=ms and off+fs<=len(b), 'unsafe LOAD file extent'
    assert not flags&2, 'unexpected writable LOAD: mutable global regression'
    loads.append((flags,va,fs))
assert loads and any(flags&1 and va<=h[4]<va+fs for flags,va,fs in loads), 'invalid entry point'
print('ELF LOAD GUARD PASS: no writable or empty PT_LOAD')
PY_ELF
if readelf -Ws "$B/trace-init" | awk '$7 == "UND" && NF >= 8 { found=1; print } END { exit !found }'; then
    echo 'Unexpected undefined symbols'; exit 1
fi
if readelf -l "$B/trace-init" | grep -q INTERP; then echo 'Unexpected interpreter'; exit 1; fi
# Preserve original archive metadata and all other entries, changing only init name and adding wrapper.
python3 - "$U/ramdisk" "$B/trace-init" "$B/ramdisk.gz" <<'PY'
import sys, gzip, pathlib, hashlib
src, wrapper, dest=map(pathlib.Path,sys.argv[1:])
b=gzip.decompress(src.read_bytes()); w=wrapper.read_bytes(); pos=0; entries=[]
while True:
    h=b[pos:pos+110]; assert h[:6]==b'070701', (pos,h[:6]); a=[int(h[i:i+8],16) for i in range(6,110,8)]; pos+=110
    name=b[pos:pos+a[11]-1]; assert b[pos+a[11]-1]==0; pos=(pos+a[11]+3)&~3
    data=b[pos:pos+a[6]]; assert len(data)==a[6]; pos=(pos+a[6]+3)&~3
    entries.append((a,name,data))
    if name==b'TRAILER!!!': break
assert not any(b[pos:]), 'unexpected extra archive or nonzero trailer'
assert sum(n==b'init' for _,n,_ in entries)==1
assert not any(n==b'init.nopen-original' for _,n,_ in entries)
newino=max(a[0] for a,_,_ in entries)+1
out=bytearray()
def emit(a,n,d):
    a=a.copy();a[6]=len(d);a[11]=len(n)+1
    out.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in a));out.extend(n+b'\0');out.extend(b'\0'*(-len(out)%4));out.extend(d);out.extend(b'\0'*(-len(out)%4))
for a,n,d in entries:
    if n==b'init':
        assert hashlib.sha256(d).hexdigest()=='47660a3844f92a4a4e7e25cb68a3a60c7a96d605a9517b320087ee7cf00d45a5'
        assert a[4]==1 and a[1]&0o111
        emit(a,b'init.nopen-original',d)
        a=a.copy();a[0]=newino;emit(a,b'init',w)
    else: emit(a,n,d)
out.extend(b'\0'*(-len(out)%512))
dest.write_bytes(gzip.compress(out,compresslevel=9,mtime=0))
PY
gzip -dc "$B/ramdisk.gz" > "$B/trace.cpio"
cpio -itv < "$B/trace.cpio"
cpio -i --to-stdout init.nopen-original < "$B/trace.cpio" > "$B/original-check"
cmp "$B/original-check" "$E/android-init"
cpio -i --to-stdout init < "$B/trace.cpio" > "$B/wrapper-check"
cmp "$B/wrapper-check" "$B/trace-init"
CMD=$(sed -n 's/^command line args: //p' "$E/android-header.txt")
test -n "$CMD"
mkbootimg --header_version 2 --pagesize 4096 --base 0 \
 --kernel_offset 0x8000 --ramdisk_offset 0x20000000 --second_offset 0 \
 --tags_offset 0x01e00000 --dtb_offset 0x01f00000 --board SRPTC24A004 \
 --os_version 10.0.0 --os_patch_level 2020-12 --cmdline "$CMD" \
 --kernel "$U/kernel" --dtb "$U/dtb" --ramdisk "$B/ramdisk.gz" \
 --output "$B/boot.img"
mkdir "$B/check"
unpack_bootimg --boot_img "$B/boot.img" --out "$B/check" > "$B/header.txt"
cmp "$B/check/kernel" "$U/kernel"; cmp "$B/check/dtb" "$U/dtb"; cmp "$B/check/ramdisk" "$B/ramdisk.gz"
# Require every printed header field except the expected ramdisk size to be identical.
diff -u <(grep -v '^ramdisk size:' "$E/android-header.txt") <(grep -v '^ramdisk size:' "$B/header.txt")
mkdir "$B/packaged"
cp "$B/boot.img" "$B/packaged/boot.img"
avbtool add_hash_footer --image "$B/packaged/boot.img" --partition_size 100663296 --partition_name boot --algorithm NONE --salt 012b3dc5e9839374fdb06102a94def0180fcbd1f2abaa33eaa6593de8c6de657
avbtool info_image --image "$B/packaged/boot.img" | tee "$B/avb.txt"
test "$(stat -c %s "$B/packaged/boot.img")" = 100663296
cmp -n "$(stat -c %s "$B/boot.img")" "$B/boot.img" "$B/packaged/boot.img"
python3 - "$B/boot.img" "$B/avb.txt" <<'PY'
import sys, pathlib, re, hashlib
s=pathlib.Path(sys.argv[2]).read_text(); salt=bytes.fromhex(re.search(r'Salt:\s+([0-9a-f]+)',s).group(1)); digest=re.search(r'Digest:\s+([0-9a-f]+)',s).group(1); assert hashlib.sha256(salt+pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()==digest
PY
sha256sum "$B/packaged/boot.img" | tee "$B/SHA256SUMS"
printf '\n=== BOOT TRACE R4B BUILD PASS (NO FLASH) ===\nBUILD: %s\n' "$B"
