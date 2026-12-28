#include "session.h"

#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "%d: %s\n", __LINE__, #expr); exit(1); } } while (0)

static int connect_client(struct npi_session *session, int role)
{
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
    session->clients[role].socket = pair[0];
    return pair[1];
}

static void request(struct npi_session *s, int index, int peer, struct npi_message message, int fd)
{
    CHECK(npi_send(peer, &message, fd) > 0);
    npi_client_message(s, index);
}

static struct npi_message expect(int socket, uint32_t type)
{
    struct npi_message message;
    int descriptor;
    CHECK(npi_receive(socket, &message, &descriptor) == 1);
    CHECK(message.op == type && descriptor == -1);
    return message;
}

static int make_frame(struct npi_message config)
{
    uint32_t *pixels = calloc((size_t)config.a * config.b, 4);
    CHECK(pixels);
    pixels[0] = 0x0000dd44;
    int fd = npi_frame_file(pixels, config.a, config.b);
    free(pixels);
    CHECK(fd >= 0);
    return fd;
}

static void test_client_quota(void)
{
    struct npi_session state = {.focus = -1, .capture = -1, .width = 640, .height = 480,
                                 .clients = {{.socket = -1}, {.socket = -1}}};
    int shell = connect_client(&state, NPI_SHELL), app = connect_client(&state, NPI_APP);
    struct npi_message create = {.op = NPI_CREATE};
    request(&state, NPI_SHELL, shell, create, -1);
    struct npi_message home = expect(shell, NPI_CONFIGURE);
    expect(shell, NPI_FOCUS);
    int fd = make_frame(home);
    request(&state, NPI_SHELL, shell, (struct npi_message){.op=NPI_FRAME,.id=home.id,.serial=home.serial}, fd);
    expect(shell, NPI_FRAME_DONE);
    close(fd);
    const uint32_t *pixels = state.clients[NPI_SHELL].pixels;
    struct npi_message launch = {.op=NPI_LAUNCH,.id=home.id,.serial=home.serial};
    request(&state, NPI_SHELL, shell, launch, -1);
    expect(app, NPI_ACTIVATE);
    request(&state, NPI_APP, app, create, -1);
    expect(app, NPI_CONFIGURE);
    expect(app, NPI_FOCUS);
    expect(shell, NPI_FOCUS);
    request(&state, NPI_APP, app, create, -1);
    CHECK(state.clients[NPI_APP].socket == -1 && state.focus == NPI_SHELL);
    CHECK(state.clients[NPI_SHELL].pixels == pixels && pixels[0] == 0x0000dd44u);
    expect(shell, NPI_FOCUS);
    close(app);
    printf("RED/PASS NPI surface quota 1/1, compositor and Ev retained\n");

    app = connect_client(&state, NPI_APP);
    request(&state, NPI_SHELL, shell, launch, -1);
    expect(app, NPI_ACTIVATE);
    request(&state, NPI_APP, app, create, -1);
    struct npi_message view = expect(app, NPI_CONFIGURE);
    expect(app, NPI_FOCUS);
    expect(shell, NPI_FOCUS);
    fd = make_frame(view);
    int duplicate = dup(fd);
    CHECK(duplicate >= 0);
    /* One bounded invalid message tests overflow of the receiver's ancillary buffer. */
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
    struct npi_message frame = {.op=NPI_FRAME,.id=view.id,.serial=view.serial};
    CHECK(npi_send(pair[0], &frame, -1) == 1);
    unsigned char payload[NPI_WIRE_BYTES];
    CHECK(recv(pair[1], payload, sizeof(payload), 0) == sizeof(payload));
    close(pair[0]);
    close(pair[1]);
    struct iovec data = {payload, sizeof(payload)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int) * 2)]; } control = {0};
    struct msghdr packet = {.msg_iov=&data,.msg_iovlen=1,.msg_control=control.bytes,
                            .msg_controllen=sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&packet);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int) * 2);
    int handles[] = {fd, duplicate};
    memcpy(CMSG_DATA(header), handles, sizeof(handles));
    CHECK(sendmsg(app, &packet, MSG_NOSIGNAL) == sizeof(payload));
    npi_client_message(&state, NPI_APP);
    CHECK(state.clients[NPI_APP].socket == -1 && state.focus == NPI_SHELL);
    CHECK(state.clients[NPI_SHELL].pixels == pixels && pixels[0] == 0x0000dd44u);
    close(fd);
    close(duplicate);
    close(app);
    close(shell);
    npi_disconnect(&state, NPI_SHELL);
    printf("RED/PASS NPI ancillary FD quota 1/1, compositor and Ev retained\n");
}

int main(void)
{
    alarm(10);
    test_client_quota();
    struct npi_session s = {.focus = -1, .capture = -1, .width = 960, .height = 720,
                            .clients = {{.socket = -1}, {.socket = -1}}};
    int shell = connect_client(&s, NPI_SHELL), app = connect_client(&s, NPI_APP);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_CREATE}, -1);
    CHECK(s.clients[NPI_APP].socket == -1);
    close(app);
    app = connect_client(&s, NPI_APP);

    request(&s, NPI_SHELL, shell, (struct npi_message){.op = NPI_CREATE}, -1);
    struct npi_message base = expect(shell, NPI_CONFIGURE);
    CHECK(base.a == s.width && base.b == s.height && base.id);
    CHECK(expect(shell, NPI_FOCUS).a == 1);

    int buffer = make_frame(base);
    CHECK(pwrite(buffer, "x", 1, 0) == -1);
    request(&s, NPI_SHELL, shell, (struct npi_message){.op = NPI_FRAME, .id = base.id, .serial = base.serial}, buffer);
    CHECK(expect(shell, NPI_FRAME_DONE).a == base.serial);
    close(buffer);
    CHECK(s.clients[NPI_SHELL].pixels[0] == 0x0000dd44);
    uint32_t *scanout = calloc((size_t)s.width * s.height, 4);
    CHECK(scanout);
    npi_paint(&s, scanout, s.width, 20, 20);
    CHECK(scanout[0] == 0x0000dd44);
    free(scanout);

    struct npi_message launch = {.op = NPI_LAUNCH, .id = base.id, .serial = base.serial};
    request(&s, NPI_SHELL, shell, launch, -1);
    expect(app, NPI_ACTIVATE);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_CREATE}, -1);
    struct npi_message view = expect(app, NPI_CONFIGURE);
    CHECK(view.id != base.id && expect(app, NPI_FOCUS).a == 1);
    CHECK(expect(shell, NPI_FOCUS).a == 0);

    npi_keyboard(&s, NPI_LEFT, NPI_SHIFT, NULL);
    CHECK(expect(app, NPI_KEY).a == NPI_LEFT);
    npi_keyboard(&s, 0, 0, "İ");
    struct npi_message text = expect(app, NPI_TEXT);
    CHECK((unsigned char)text.text[0] == 0xc4 && (unsigned char)text.text[1] == 0xb0);

    npi_toggle_size(&s);
    struct npi_message resized = expect(app, NPI_CONFIGURE);
    CHECK(resized.serial > view.serial && resized.a != view.a && resized.c == 1250);
    buffer = make_frame(view);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_FRAME, .id = view.id, .serial = view.serial}, buffer);
    CHECK(expect(app, NPI_FRAME_DONE).a == view.serial && !s.clients[NPI_APP].pixels);
    close(buffer);
    npi_close_app(&s);
    CHECK(expect(app, NPI_CLOSED).id == view.id && expect(shell, NPI_FOCUS).a == 1);
    CHECK(!s.clients[NPI_APP].id && s.focus == NPI_SHELL);
    buffer = make_frame(resized);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_FRAME, .id = view.id, .serial = resized.serial}, buffer);
    close(buffer);

    request(&s, NPI_SHELL, shell, launch, -1);
    expect(app, NPI_ACTIVATE);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_CREATE}, -1);
    struct npi_message reopened = expect(app, NPI_CONFIGURE);
    CHECK(reopened.id > resized.id);
    expect(app, NPI_FOCUS);
    expect(shell, NPI_FOCUS);
    buffer = make_frame(reopened);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_FRAME, .id = reopened.id, .serial = reopened.serial}, buffer);
    expect(app, NPI_FRAME_DONE);
    close(buffer);
    CHECK(s.clients[NPI_APP].pixels);
    pid_t crashed = fork();
    CHECK(crashed >= 0);
    if (crashed == 0)
        for (;;)
            pause();
    close(app);
    CHECK(kill(crashed, SIGKILL) == 0);
    int death;
    CHECK(waitpid(crashed, &death, 0) == crashed && WIFSIGNALED(death));
    npi_client_message(&s, NPI_APP);
    CHECK(!s.clients[NPI_APP].pixels && s.clients[NPI_APP].socket == -1);
    CHECK(expect(shell, NPI_FOCUS).a == 1 && s.clients[NPI_SHELL].pixels);

    app = connect_client(&s, NPI_APP);
    request(&s, NPI_APP, app, (struct npi_message){.op = NPI_CLOSE, .id = base.id, .serial = base.serial}, -1);
    CHECK(s.clients[NPI_APP].socket == -1 && s.clients[NPI_SHELL].id == base.id);
    close(app);
    buffer = memfd_create("unsealed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(buffer >= 0 && ftruncate(buffer, (off_t)((uint64_t)base.a * base.b * 4)) == 0);
    request(&s, NPI_SHELL, shell, (struct npi_message){.op = NPI_FRAME, .id = base.id, .serial = base.serial}, buffer);
    CHECK(s.clients[NPI_SHELL].socket == -1 && !s.clients[NPI_SHELL].pixels);
    close(buffer);
    close(shell);

    shell = connect_client(&s, NPI_SHELL);
    uint32_t invalid = 0;
    CHECK(send(shell, &invalid, sizeof(invalid), 0) == sizeof(invalid));
    npi_client_message(&s, NPI_SHELL);
    CHECK(s.clients[NPI_SHELL].socket == -1);
    close(shell);
    shell = connect_client(&s, NPI_SHELL);
    char wrong_version[NPI_WIRE_BYTES] = {'N', 'P', 'I', '1', 2};
    CHECK(send(shell, wrong_version, sizeof(wrong_version), 0) == sizeof(wrong_version));
    npi_client_message(&s, NPI_SHELL);
    CHECK(s.clients[NPI_SHELL].socket == -1);
    close(shell);
    s.orbit = true;
    shell = connect_client(&s, NPI_SHELL);
    request(&s, NPI_SHELL, shell, (struct npi_message){.op=NPI_CREATE}, -1);
    struct npi_message orbit = expect(shell, NPI_CONFIGURE);
    expect(shell, NPI_FOCUS);
    buffer = make_frame(orbit);
    request(&s, NPI_SHELL, shell, (struct npi_message){.op=NPI_FRAME,.id=orbit.id,.serial=orbit.serial}, buffer);
    close(buffer);
    struct pollfd acknowledgement = {.fd=shell,.events=POLLIN};
    CHECK(s.orbit_frame == orbit.serial && poll(&acknowledgement,1,0) == 0);
    npi_orbit_presented(&s, orbit.serial);
    CHECK(expect(shell,NPI_FRAME_DONE).a == orbit.serial);
    s.damage = (struct npi_damage){0};
    buffer = make_frame(orbit);
    request(&s,NPI_SHELL,shell,(struct npi_message){.op=NPI_FRAME_DAMAGE,.id=orbit.id,.serial=orbit.serial,
            .a=41u|(27u<<16),.b=69u|(18u<<16)},buffer);
    close(buffer);
    CHECK(s.damage.x == 41 && s.damage.y == 27 && s.damage.width == 69 && s.damage.height == 18);
    CHECK(poll(&acknowledgement,1,0)==0);
    npi_orbit_presented(&s,orbit.serial);
    expect(shell,NPI_FRAME_DONE);
    struct npi_damage repaired=npi_damage_join(s.damage,(struct npi_damage){21,41,46,25});
    CHECK(repaired.x==21 && repaired.y==27 && repaired.width==89 && repaired.height==39);
    npi_scroll_input(&s,-1);
    CHECK((int32_t)expect(shell,NPI_WHEEL).a == -1);
    npi_pointer(&s,44,12,NPI_MIDDLE);
    CHECK(expect(shell,NPI_POINTER).c == NPI_MIDDLE);
    buffer = make_frame(orbit);
    request(&s,NPI_SHELL,shell,(struct npi_message){.op=NPI_FRAME_DAMAGE,.id=orbit.id,.serial=orbit.serial,
            .a=orbit.a-1,.b=2u|(1u<<16)},buffer);
    close(buffer);
    CHECK(s.clients[NPI_SHELL].socket==-1);
    puts("PASS Orbit damage protocol: bounds rejection, previous-buffer union and delayed ack");
    npi_disconnect(&s,NPI_SHELL);
    close(shell);
    puts("PASS Orbit protocol: page-flip acknowledgement, seat wheel and middle click");
    puts("PASS Nopenium protocol: sealed frame, version/size rejection, role/handle/serial isolation, focused input, resize, close/reopen and EOF cleanup");
    return 0;
}
