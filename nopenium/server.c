#include "kms.h"
#include "cursor_theme.h"
#include "nopenos/orbit_admin.h"
#include "nopenos/sandbox.h"
#include "nopenos/roots.h"
#include "session.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <grp.h>
#include <linux/input.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xkbcommon/xkbcommon.h>
#include <xkbcommon/xkbcommon-compose.h>

#define INPUT_MAX 16
#define CLIENT_PATH MAGMA_ROOT "/nopenium-desktop"
#define BITS (sizeof(unsigned long) * 8)
#define BIT(set, index) (((set)[(index) / BITS] >> ((index) % BITS)) & 1ul)

struct seat {
    int fds[INPUT_MAX];
    unsigned count;
    uint32_t x, y;
    int dx, dy;
    unsigned super;
    bool dragging;
    struct npi_cursor_policy cursor;
    struct xkb_state *keyboard;
    struct xkb_compose_state *compose;
};

static volatile sig_atomic_t stopped;

static void stop(int signal)
{
    (void)signal;
    stopped = 1;
}

static bool drop_uid(uid_t uid)
{
    return setgroups(0, NULL) == 0 && setresgid(uid, uid, uid) == 0 && setresuid(uid, uid, uid) == 0 &&
           prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == 0;
}

static bool open_seat(struct seat *seat, const char *layout)
{
    struct xkb_context *context = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    if (!context)
        return false;
    struct xkb_rule_names names = {.rules = "evdev", .model = "pc105", .layout = layout};
    struct xkb_keymap *keymap = xkb_keymap_new_from_names(context, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (keymap) {
        seat->keyboard = xkb_state_new(keymap);
        xkb_keymap_unref(keymap);
    }
    struct xkb_compose_table *table = xkb_compose_table_new_from_locale(context, "en_US.UTF-8", XKB_COMPOSE_COMPILE_NO_FLAGS);
    if (table) {
        seat->compose = xkb_compose_state_new(table, XKB_COMPOSE_STATE_NO_FLAGS);
        xkb_compose_table_unref(table);
    }
    xkb_context_unref(context);
    if (!seat->keyboard)
        return false;
    for (unsigned i = 0; i < 64 && seat->count < INPUT_MAX; ++i) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/input/event%u", i);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            continue;
        unsigned long keys[KEY_MAX / BITS + 1] = {0}, rel[REL_MAX / BITS + 1] = {0};
        ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keys)), keys);
        ioctl(fd, EVIOCGBIT(EV_REL, sizeof(rel)), rel);
        if (BIT(keys, KEY_A) || (BIT(keys, BTN_LEFT) && BIT(rel, REL_X) && BIT(rel, REL_Y)))
            seat->fds[seat->count++] = fd;
        else
            close(fd);
    }
    fprintf(stderr, "nopenium: %u evdev devices, layout=%s, compose=%s\n",
            seat->count, layout, seat->compose ? "on" : "off");
    return true;
}

static void close_seat(struct seat *seat)
{
    for (unsigned i = 0; i < seat->count; ++i)
        if (seat->fds[i] >= 0)
            close(seat->fds[i]);
    if (seat->compose)
        xkb_compose_state_unref(seat->compose);
    if (seat->keyboard)
        xkb_state_unref(seat->keyboard);
}

static uint32_t key_code(xkb_keysym_t symbol)
{
    switch (symbol) {
    case XKB_KEY_Tab:
    case XKB_KEY_ISO_Left_Tab: return NPI_TAB;
    case XKB_KEY_Return:
    case XKB_KEY_KP_Enter: return NPI_ENTER;
    case XKB_KEY_space: return NPI_SPACE;
    case XKB_KEY_BackSpace: return NPI_BACKSPACE;
    case XKB_KEY_Delete: return NPI_DELETE;
    case XKB_KEY_Left: return NPI_LEFT;
    case XKB_KEY_Right: return NPI_RIGHT;
    case XKB_KEY_Home: return NPI_HOME;
    case XKB_KEY_End: return NPI_END;
    default: return 0;
    }
}

static void keyboard(struct seat *seat, struct npi_session *session, uint16_t code, int value)
{
    xkb_keycode_t key = code + 8u;
    if (value != 2)
        xkb_state_update_key(seat->keyboard, key, value ? XKB_KEY_DOWN : XKB_KEY_UP);
    if (session->orbit && (code == KEY_LEFTMETA || code == KEY_RIGHTMETA)) {
        unsigned before = seat->super;
        unsigned bit = code == KEY_LEFTMETA ? 1u : 2u;
        seat->super = value ? seat->super | bit : seat->super & ~bit;
        if (!!before != !!seat->super)
            npi_keyboard(session, seat->super ? NPI_SUPER_DOWN : NPI_SUPER_UP, 0, NULL);
        return;
    }
    if (!value)
        return;
    xkb_keysym_t symbol = xkb_state_key_get_one_sym(seat->keyboard, key);
    bool ctrl = xkb_state_mod_name_is_active(seat->keyboard, XKB_MOD_NAME_CTRL, XKB_STATE_MODS_EFFECTIVE) > 0;
    if (!session->orbit && symbol == XKB_KEY_F2 && value == 1) {
        npi_toggle_size(session);
        return;
    }
    uint32_t modifiers = value == 2 ? NPI_REPEAT : 0;
    if (xkb_state_mod_name_is_active(seat->keyboard, XKB_MOD_NAME_SHIFT, XKB_STATE_MODS_EFFECTIVE) > 0)
        modifiers |= NPI_SHIFT;
    if (!session->orbit && symbol == XKB_KEY_F4 && value == 1) {
        npi_close_app(session);
        return;
    }
    if (session->orbit && (symbol == XKB_KEY_F1 || symbol == XKB_KEY_F12 || symbol == XKB_KEY_Escape ||
        (seat->super && (code == KEY_Q || code == KEY_E)))) {
        if (value == 1) {
            uint32_t action = symbol == XKB_KEY_F1 ? NPI_F1 : symbol == XKB_KEY_F12 ? NPI_F12 :
                              symbol == XKB_KEY_Escape ? NPI_ESCAPE :
                              code == KEY_Q ? NPI_Q : NPI_E;
            npi_keyboard(session, action, modifiers | (seat->super ? NPI_MOD_SUPER : 0), NULL);
        }
        return;
    }
    if (ctrl) {
        if (code == KEY_A)
            npi_keyboard(session, NPI_SELECT_ALL, modifiers, NULL);
        return;
    }
    uint32_t action = key_code(symbol);
    char text[32] = {0};
    if (seat->compose) {
        xkb_compose_state_feed(seat->compose, symbol);
        enum xkb_compose_status status = xkb_compose_state_get_status(seat->compose);
        if (status == XKB_COMPOSE_COMPOSING)
            return;
        if (status == XKB_COMPOSE_COMPOSED || status == XKB_COMPOSE_CANCELLED) {
            if (status == XKB_COMPOSE_COMPOSED)
                xkb_compose_state_get_utf8(seat->compose, text, sizeof(text));
            xkb_compose_state_reset(seat->compose);
            npi_keyboard(session, 0, modifiers, text);
            return;
        }
    }
    if (!action || action == NPI_SPACE) {
        int length = xkb_state_key_get_utf8(seat->keyboard, key, text, sizeof(text));
        if (length <= 0 || (size_t)length >= sizeof(text) || (unsigned char)text[0] < 32 || text[0] == 127)
            text[0] = 0;
    }
    npi_keyboard(session, action, modifiers, text);
}

static uint32_t move(uint32_t previous, int delta, uint32_t limit)
{
    int64_t value = (int64_t)previous + delta;
    return value < 0 ? 0 : ((uint64_t)value >= limit ? limit - 1 : (uint32_t)value);
}

static int add_motion(int current, int increment)
{
    int64_t value = (int64_t)current + increment;
    return value < -4096 ? -4096 : (value > 4096 ? 4096 : (int)value);
}

static void send_pointer(struct seat *seat, struct npi_session *session, uint32_t action)
{
    if (action == NPI_DOWN)
        seat->dragging = true;
    else if (action == NPI_UP)
        seat->dragging = false;
    if (!seat->dragging && (seat->dx || seat->dy)) {
        float scale = (session->shell_dpi ? session->shell_dpi : 1000) / 1000.f;
        npi_cursor_motion(&seat->cursor, npi_cursor_now_ms(), seat->dx / scale, seat->dy / scale);
    }
    seat->x = move(seat->x, seat->dx, session->width);
    seat->y = move(seat->y, seat->dy, session->height);
    seat->dx = seat->dy = 0;
    int previous = session->focus;
    npi_pointer(session, seat->x, seat->y, action);
    if (seat->compose && previous != session->focus)
        xkb_compose_state_reset(seat->compose);
}

static void input(struct seat *seat, struct npi_session *session, unsigned index)
{
    struct input_event event;
    int fd = seat->fds[index];
    for (unsigned read_count = 0; read_count < 128; ++read_count) {
        ssize_t size = read(fd, &event, sizeof(event));
        if (size != sizeof(event)) {
            if (size >= 0 || (errno != EAGAIN && errno != EINTR)) {
                close(fd);
                seat->fds[index] = -1;
            }
            return;
        }
        if (event.type == EV_REL && event.code == REL_X)
            seat->dx = add_motion(seat->dx, event.value);
        else if (event.type == EV_REL && event.code == REL_Y)
            seat->dy = add_motion(seat->dy, event.value);
        else if (event.type == EV_REL && event.code == REL_WHEEL && session->orbit)
            npi_scroll_input(session, event.value);
        else if (event.type == EV_KEY && event.code == BTN_LEFT)
            send_pointer(seat, session, event.value ? NPI_DOWN : NPI_UP);
        else if (event.type == EV_KEY && event.code == BTN_MIDDLE && session->orbit) {
            if (event.value == 1)
                send_pointer(seat, session, NPI_MIDDLE);
        }
        else if (event.type == EV_KEY && event.code <= KEY_MAX)
            keyboard(seat, session, event.code, event.value);
        else if (event.type == EV_SYN && event.code == SYN_REPORT && (seat->dx || seat->dy))
            send_pointer(seat, session, NPI_MOVE);
        else if (event.type == EV_SYN && event.code == SYN_DROPPED) {
            seat->dx = seat->dy = 0;
            seat->dragging = false;
            session->capture = -1;
            if (seat->super) {
                seat->super = 0;
                npi_keyboard(session, NPI_SUPER_UP, 0, NULL);
            }
            if (seat->compose)
                xkb_compose_state_reset(seat->compose);
            struct xkb_state *reset = xkb_state_new(xkb_state_get_keymap(seat->keyboard));
            if (reset) {
                xkb_state_unref(seat->keyboard);
                seat->keyboard = reset;
            }
        }
    }
}

static bool spawn_client(struct npi_client *client, int index, const char *binary)
{
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) < 0)
        return false;
    int flags = fcntl(sockets[0], F_GETFL);
    if (flags < 0 || fcntl(sockets[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sockets[0]);
        close(sockets[1]);
        return false;
    }
    pid_t pid = fork();
    if (pid == 0) {
        if (magma_oom_score(0) < 0)
            _exit(125);
        int null = open("/dev/null", O_RDONLY | O_CLOEXEC);
        int console = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
        if (null < 0 || console < 0 || dup2(null, STDIN_FILENO) < 0 ||
            dup2(console, STDOUT_FILENO) < 0 || dup2(console, STDERR_FILENO) < 0 ||
            setsid() < 0 || fcntl(sockets[1], F_SETFD, 0) < 0 || !drop_uid((uid_t)(2100 + index)))
            _exit(125);
        char descriptor[24];
        snprintf(descriptor, sizeof(descriptor), "%d", sockets[1]);
        execl(binary, binary, descriptor, index == NPI_SHELL ? "shell" : "app", (char *)NULL);
        perror("nopenium: exec client");
        _exit(126);
    }
    close(sockets[1]);
    if (pid < 0) {
        close(sockets[0]);
        return false;
    }
    client->socket = sockets[0];
    client->pid = pid;
    return true;
}

static int run(struct npi_kms *kms, struct seat *seat, struct npi_session *session, int *health,
               struct npi_cursor_theme *theme)
{
    struct npi_cursor_view cursor = {0};
    npi_cursor_static(&cursor);
    bool hardware_reported = false, software_reported = false, cost_reported = false;
    uint32_t presented = 0;
    bool partial_reported = false;
    while (!stopped) {
        const struct npi_damage full = {0, 0, session->width, session->height};
        const struct npi_scanout *front = &kms->buffers[kms->front];
        bool managed = !session->orbit || session->cursor_delegated;
        unsigned dpi = session->shell_dpi ? session->shell_dpi : 1000;
        uint64_t now_ms = npi_cursor_now_ms();
        uint64_t cursor_deadline = managed && theme
            ? npi_cursor_theme_tick(theme, &seat->cursor, now_ms, dpi, kms->mode.vrefresh) : 0;
        bool fits_plane = cursor.size <= kms->cursor_width && cursor.size <= kms->cursor_height;
        bool cursor_in_scanout = front->cursor.width ||
            (kms->pending && kms->buffers[kms->front ^ 1u].cursor.width);
        bool clear_overlay = managed && fits_plane && cursor_in_scanout;
        int hardware = npi_kms_cursor(kms, managed && !clear_overlay ? &cursor : NULL, seat->x, seat->y);
        bool software = managed && hardware == 0 && !clear_overlay;
        struct npi_damage mark = software
            ? npi_cursor_area(&cursor, seat->x, seat->y, session->width, session->height) : (struct npi_damage){0};
        if (managed && hardware > 0 && !hardware_reported) {
            fputs("nopenium: cursor backend=DRM cursor plane\n", stderr);
            hardware_reported = true;
        }
        if (software && !software_reported) {
            fputs("nopenium: cursor backend=compositor damage\n", stderr);
            software_reported = true;
        }
        bool cursor_changed = front->cursor.width != mark.width ||
            (mark.width && (front->cursor_serial != cursor.serial ||
                            front->cursor_x != seat->x || front->cursor_y != seat->y));
        const bool painting = (session->dirty || cursor_changed) && !kms->pending;
        if (painting) {
            struct npi_scanout *buffer = &kms->buffers[kms->front ^ 1u];
            struct npi_damage damage = {0};
            if (session->dirty)
                damage = session->orbit && session->damage.width ? session->damage : full;
            if (cursor_changed)
                damage = npi_damage_join(damage, npi_damage_join(front->cursor, mark));
            struct npi_damage repair = buffer->rendered
                ? npi_damage_join(npi_damage_join(damage, kms->last_damage), buffer->cursor) : full;
            npi_paint_region(session, buffer->pixels, buffer->pitch / 4, repair);
            if (!session->dirty && !cost_reported && repair.width < session->width) {
                fprintf(stderr, "nopenium: cursor-only scanout damage=%ux%u repair=%ux%u copy=%u B\n",
                        damage.width, damage.height, repair.width, repair.height,
                        repair.width * repair.height * 4u);
                cost_reported = true;
            }
            buffer->cursor = mark;
            buffer->cursor_serial = cursor.serial;
            buffer->cursor_x = seat->x;
            buffer->cursor_y = seat->y;
            if (software)
                npi_cursor_blend(&cursor, buffer->pixels, buffer->pitch / 4, session->width, session->height, seat->x, seat->y);
            buffer->rendered = true;
            kms->last_damage = damage;
            session->damage = (struct npi_damage){0};
            if (npi_kms_present(kms, session->orbit ? damage : (struct npi_damage){0}) < 0) {
                perror("nopenium: DRM page flip");
                return 1;
            }
            if (session->orbit && !partial_reported && (damage.width < session->width || damage.height < session->height)) {
                fprintf(stderr,"nopenium: partial KMS scanout %ux%u FB_DAMAGE_CLIPS=%s\n",
                        damage.width,damage.height,kms->plane?"on":"fallback");
                partial_reported = true;
            }
            presented = session->orbit_frame;
            session->orbit_frame = 0;
            session->dirty = false;
        }
        struct pollfd fds[2 + NPI_CLIENTS + INPUT_MAX] = {
            {kms->fd, POLLIN, 0}, {session->clients[0].socket, POLLIN, 0}, {session->clients[1].socket, POLLIN, 0}
        };
        for (unsigned i = 0; i < seat->count; ++i)
            fds[1 + NPI_CLIENTS + i] = (struct pollfd){seat->fds[i], POLLIN, 0};
        unsigned cursor_index = 1 + NPI_CLIENTS + seat->count;
        fds[cursor_index] = (struct pollfd){npi_cursor_theme_fd(theme), POLLIN, 0};
        int timeout = kms->pending ? 2000 : cursor_deadline
            ? (cursor_deadline > now_ms ? (int)(cursor_deadline - now_ms) : 0) : -1;
        int ready = poll(fds, cursor_index + 1, timeout);
        if (ready == 0 && kms->pending) {
            fputs("nopenium: DRM page flip timeout\n", stderr);
            return 1;
        }
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            return 1;
        }
        if (fds[0].revents) {
            if ((fds[0].revents & ~POLLIN) || npi_kms_events(kms) < 0)
                return 1;
            if (!kms->pending && presented) {
                npi_orbit_presented(session, presented);
                if (*health >= 0) {
                    (void)send(*health, "V", 1, MSG_NOSIGNAL);
                    close(*health);
                    *health = -1;
                }
                presented = 0;
            }
        }
        for (int i = 0; i < NPI_CLIENTS; ++i)
            if (fds[1 + i].revents && session->clients[i].socket >= 0) {
                int previous = session->focus;
                npi_client_message(session, i);
                if (previous != session->focus) {
                    if (seat->compose)
                        xkb_compose_state_reset(seat->compose);
                    if (session->orbit && session->focus >= 0)
                        npi_pointer(session, seat->x, seat->y, NPI_MOVE);
                }
                if (session->clients[i].socket < 0)
                    fprintf(stderr, "nopenium: client %d disconnected, resources reclaimed\n", i);
            }
        if (fds[cursor_index].revents & POLLIN)
            npi_cursor_theme_receive(theme, &cursor);
        while (waitpid(-1, NULL, WNOHANG) > 0) { }
        if (session->clients[NPI_SHELL].socket < 0)
            return 1;
        for (unsigned i = 0; i < seat->count; ++i)
            if (fds[1 + NPI_CLIENTS + i].revents)
                input(seat, session, i);
    }
    return 0;
}

static bool start_seat(struct npi_session *session,const char *shell)
{
    if (!spawn_client(&session->clients[NPI_SHELL],NPI_SHELL,shell))
        return false;
    if (session->orbit) {
        if (orbit_admin_start(session->clients[NPI_SHELL].pid)<0)
            fputs("nopenium: root console authorization unavailable\n",stderr);
        else
            fputs("nopenium: root console authorization ready\n",stderr);
        return true;
    }
    return spawn_client(&session->clients[NPI_APP],NPI_APP,CLIENT_PATH);
}

int main(int argc, char **argv)
{
    struct npi_kms kms = {.fd = -1};
    struct seat seat = {.x = 20, .y = 20};
    struct npi_session session = {.clients = {{.socket = -1}, {.socket = -1}},
                                  .focus = -1, .capture = -1, .dirty = true, .cursor_available = true};
    struct sigaction action = {.sa_handler = stop};
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    const char *layout = argc >= 2 && strcmp(argv[1], "tr") == 0 ? "tr" : "us";
    session.orbit = argc == 3 && !strcmp(argv[2], "orbit");
    const char *dpi = getenv("NOPENIUM_SCALE");
    if (dpi)
        session.shell_dpi = !strcmp(dpi, "1.25") ? 1250 : !strcmp(dpi, "1.50") ? 1500 : 1000;
    const char *shell = session.orbit ? MAGMA_ROOT "/nopenium-orbit" : CLIENT_PATH;
    int status = 1, health = -1;
    const char *health_descriptor = getenv("NOPEN_OTA_HEALTH_FD");
    if (health_descriptor) {
        char *end;
        long descriptor = strtol(health_descriptor, &end, 10);
        if (!*end && descriptor >= 3 && descriptor <= INT_MAX &&
            fcntl((int)descriptor, F_SETFD, FD_CLOEXEC) == 0)
            health = (int)descriptor;
        unsetenv("NOPEN_OTA_HEALTH_FD");
    }
    int oom = magma_oom_score(-1000);
    if (oom < 0)
        fprintf(stderr, "SIPAHI-001: Nopenium oom_score_adj: %s\n", strerror(-oom));
    if (npi_kms_open(&kms) == 0 && open_seat(&seat, layout) &&
        start_seat(&session,shell) && drop_uid(2199)) {
        session.width = kms.mode.hdisplay;
        session.height = kms.mode.vdisplay;
        if (session.orbit) {
            seat.x = session.width / 2;
            seat.y = session.height / 2;
        }
        fprintf(stderr, "nopenium: broker uid=%u, protocol=%u\n", (unsigned)geteuid(), NPI_VERSION);
        if (getenv("NOPENIUM_CURSOR_SOFTWARE"))
            kms.cursor_width = kms.cursor_height = 0;
        npi_cursor_policy_init(&seat.cursor, npi_cursor_now_ms());
        seat.cursor.reduced = getenv("NOPENIUM_REDUCE_MOTION") != NULL;
        seat.cursor.accessible = getenv("NOPENIUM_LARGE_POINTER") != NULL;
        struct npi_cursor_theme *theme = npi_cursor_theme_open(MAGMA_ROOT "/assets/cursors/nopenium");
        fprintf(stderr, "nopenium: cursor theme=%s\n", theme ? "NCP1" : "static 16 px");
        status = run(&kms, &seat, &session, &health, theme);
        npi_cursor_theme_close(theme);
    } else {
        fputs("nopenium: graphical session could not start\n", stderr);
    }
    for (int i = 0; i < NPI_CLIENTS; ++i)
        npi_disconnect(&session, i);
    if (health >= 0)
        close(health);
    close_seat(&seat);
    npi_kms_close(&kms);
    return status;
}
