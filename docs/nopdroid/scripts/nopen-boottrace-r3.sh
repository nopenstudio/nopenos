#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$HOME/NopenAndroid/NA-004-R2"
E=nopen-shell/evidence/BOOT-TRACE.PX0FNl
U="$E/unpack-android"
B=$(mktemp -d "$E/trace-r3.XXXXXX")
for t in aarch64-linux-gnu-gcc python3 mkbootimg unpack_bootimg avbtool cpio gzip readelf; do command -v "$t" >/dev/null; done
printf '%s  %s\n' \
43abb9b3613c24af3820bc9b869b7fefa625d44aeb79a8adbd04b99c08d3c3f7 "$U/kernel" \
86ce145276a684dcaf05470c92074db745cab2b2e19b9c1ad57678a267bfda6a "$U/dtb" \
dc8473f0888f5596adc5d5ac2d7a16e66b2dfa67f6869b8dbaf97a99a7adafe8 "$U/ramdisk" \
47660a3844f92a4a4e7e25cb68a3a60c7a96d605a9517b320087ee7cf00d45a5 "$E/android-init" | sha256sum -c -
cat > "$B/trace.c" <<'C'
/* AArch64 Linux, no libc. R3: filtered kmsg collector in private mount namespace. */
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
    if(node("/.nopen-r3-cachedev",0060600,dev)!=0)return -1;
    f=op("/.nopen-r3-cachedev",0,0);
    if(f<0)goto done;
    n=rd(f,sb,sizeof(sb));cl(f);
    if(n!=sizeof(sb)||sb[1080]!=0x53||sb[1081]!=0xef)goto done;
    for(int i=0;i<16;i++)if(sb[1128+i]!=uuid[i])goto done;
    if(sc(34,AT,P("/.nopen-r3-cache"),0700,0,0,0)!=0)goto done;
    if(mt("/.nopen-r3-cachedev","/.nopen-r3-cache","ext4",14)!=0)goto done;
    long dir=op("/.nopen-r3-cache",0,0);
    if(dir<0)goto done;
    char path[]="/.nopen-r3-cache/NOPEN_BOOT_TRACE_R3_KMSG_1.log";
    long out=-1;
    for(int i=0;i<4;i++){
        path[sizeof(path)-6]='1'+i;
        out=op(path,1|64|128|4096,0600); /* O_DSYNC */
        if(out>=0)break;
        if(out!=-17)break;
    }
    if(out>=0){if(sc(82,dir,0,0,0,0,0)!=0){cl(out);out=-1;}}
    cl(dir);return out;
done:rm("/.nopen-r3-cachedev",0);return -1;
}
static int record(long fd,const char *s,long n){
    if(wr(fd,s,n)!=n)return 0;
    return sc(82,fd,0,0,0,0,0)==0;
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
static void collector(long ready){
    /* clone(CLONE_NEWNS) makes all later mounts local; prevent propagation. */
    if(mt(0,"/",0,262144|16384)!=0)child_exit();
    if(node("/.nopen-r3-kmsg",0020600,0x10b)!=0)child_exit();
    long k=op("/.nopen-r3-kmsg",2048,0); /* O_NONBLOCK */
    rm("/.nopen-r3-kmsg",0);
    if(k<0)child_exit();
    if(sc(62,k,0,2,0,0,0)<0)child_exit(); /* SEEK_END: only new records */
    long out=collector_cache();if(out<0)child_exit();
    if(!record(out,"NOPEN R3 COLLECTOR READY\n",len("NOPEN R3 COLLECTOR READY\n")))child_exit();
    int proc_ok=(mt("proc","/proc","proc",14)==0);
    if(!proc_ok)record(out,"NOPEN R3 PROC MOUNT FAILED\n",len("NOPEN R3 PROC MOUNT FAILED\n"));
    wr(ready,"R",1);cl(ready);
    char buf[16384],prev[512]={0},exe[512];long total=0; int dump_seen=0;
    long begin=seconds();
    for(int tick=0;tick<18000;tick++){
        long now=seconds();if(begin>=0 && now>=begin+90)break;
        if(proc_ok){
            long n=sc(78,AT,P("/proc/1/exe"),P(exe),sizeof(exe)-1,0,0);
            if(n>0){exe[n]=0;if(!eq(exe,prev)){
                if(!record(out,"NOPEN R3 PID1 EXE: ",len("NOPEN R3 PID1 EXE: "))||!record(out,exe,n)||!record(out,"\n",len("\n")))goto finish;
                for(long j=0;j<=n;j++)prev[j]=exe[j];
            }}
        }
        int drained=0;
        for(int i=0;i<512;i++){
            long n=rd(k,buf,sizeof(buf));
            if(n==-32){if(!record(out,"NOPEN R3 KMSG OVERRUN\n",len("NOPEN R3 KMSG OVERRUN\n")))goto finish;continue;}
            if(n<=0)break;
            drained++;
            if(dump_line(buf,n)){
                if(!dump_seen){
                    const char *notice="NOPEN R3 HEX DUMP SUPPRESSED\n";
                    if(!record(out,notice,len(notice)))goto finish;
                    dump_seen=1;
                }
                continue;
            }
            if(total+n>1048576)goto finish;
            if(!record(out,buf,n))goto finish;
            total+=n;
        }
        if(drained<512)short_nap();
    }
finish:
    record(out,"\nNOPEN R3 COLLECTOR END\n",len("\nNOPEN R3 COLLECTOR END\n"));cl(out);cl(k);
    um("/.nopen-r3-cache");child_exit();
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
    kmsg("<5>NOPEN TRACE R3: PID1 ENTER\n");
    int ok=mark("/.nopen-cache/NOPEN_BOOT_TRACE_R3_ENTER.log","NOPEN_BOOT_TRACE_R3 PID1 ENTER; original init exec pending\n");
    kmsg(ok?"<5>NOPEN TRACE R3: cache marker synced\n":"<3>NOPEN TRACE R3: cache marker unavailable\n");
    int ready=start_collector();
    kmsg(ready?"<5>NOPEN TRACE R3: collector ready; EXEC ATTEMPT\n":"<3>NOPEN TRACE R3: collector unavailable; EXEC ATTEMPT\n");
    long rc=sc(221,P("/init.nopen-original"),P(argv),P(env),0,0,0);
    char m[]="NOPEN_BOOT_TRACE_R3 EXEC FAILED errno=0000\n";
    unsigned long v=(rc<0)?(unsigned long)(-rc):0;
    for(int i=0;i<4;i++){m[40-i]='0'+v%10;v/=10;}
    kmsg("<3>NOPEN TRACE R3: original init exec failed\n");
    mark("/.nopen-cache/NOPEN_BOOT_TRACE_R3_EXEC_FAIL.log",m);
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
printf '\n=== BOOT TRACE R3 BUILD PASS (NO FLASH) ===\nBUILD: %s\n' "$B"
