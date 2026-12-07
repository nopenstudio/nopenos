/* Nopen Android NA-004-R2 / R4-B REV2
 * Reconstructed verbatim in substance from the successful Fedora terminal
 * transcript of 2026-12-07. Diagnostic only; not a production init.
 * Build: aarch64-linux-gnu-gcc -nostdlib -static -ffreestanding -fno-builtin
 * -fno-stack-protector -fno-pie -no-pie -Os -s -Wl,-e,_start probe.c -o init
 * See R3-R5A-CHECKPOINT.md for image parameters and physical evidence.
 */
static inline long sc(long n, long a, long b,
                      long c, long d, long e)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;

    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2),
          "r"(x3), "r"(x4)
        : "memory", "cc"
    );

    return x0;
}

#define P(x) ((long)(x))
#define AT_FDCWD (-100L)

static void emit(const char *path,
                 const char *msg, long len)
{
    long fd = sc(56, AT_FDCWD, P(path), 1, 0, 0);

    if (fd >= 0) {
        sc(64, fd, P(msg), len, 0, 0);
        sc(57, fd, 0, 0, 0, 0);
    }
}

#define EMIT(path,msg) emit(path,msg,sizeof(msg)-1)

__attribute__((noreturn))
void _start(void)
{
    sc(33, AT_FDCWD, P("/dev/kmsg"),
       0020600, 0x10b, 0);

    EMIT("/dev/kmsg", "NOPEN_R4B_PID1_REACHED\n");

    sc(40, P("sysfs"), P("/sys"), P("sysfs"), 0, 0);

    long fd = sc(56, AT_FDCWD,
        P("/sys/class/pmsg/pmsg0/dev"), 0, 0, 0);

    if (fd >= 0) {
        char buf[32];

        long n = sc(63, fd, P(buf), sizeof(buf), 0, 0);
        sc(57, fd, 0, 0, 0, 0);

        unsigned major = 0, minor = 0;
        long i = 0;

        while (i < n && buf[i] >= '0' && buf[i] <= '9')
            major = major * 10 + (unsigned)(buf[i++] - '0');

        if (i > 0 && i < n && buf[i++] == ':') {
            long start = i;

            while (i < n && buf[i] >= '0' && buf[i] <= '9')
                minor = minor * 10 + (unsigned)(buf[i++] - '0');

            if (i > start && major > 0 &&
                major <= 4095 && minor <= 0xfffff) {

                unsigned dev = (minor & 255)
                             | (major << 8)
                             | ((minor & ~255U) << 12);

                sc(33, AT_FDCWD, P("/dev/pmsg0"),
                   0020600, dev, 0);

                EMIT("/dev/pmsg0",
                     "NOPEN_R4B_PID1_REACHED\n");
            }
        }
    }

    const long delay[2] = {5, 0};

    for (;;) {
        EMIT("/dev/kmsg", "NOPEN_R4B_ALIVE\n");
        sc(101, P(delay), 0, 0, 0, 0);
    }
}
