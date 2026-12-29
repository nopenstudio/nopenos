#include "session.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

static void release_frame(struct npi_client *client)
{
    if (client->pixels)
        munmap((void *)client->pixels, client->bytes);
    client->pixels = NULL;
    client->bytes = 0;
}

void npi_disconnect(struct npi_session *session, int index)
{
    struct npi_client *client = &session->clients[index];
    if (client->socket >= 0)
        close(client->socket);
    release_frame(client);
    *client = (struct npi_client){.socket = -1};
    if (session->capture == index)
        session->capture = -1;
    if (session->focus == index)
        session->focus = -1;
    session->dirty = true;
}

static bool send_event(struct npi_session *session, int index, struct npi_message message)
{
    struct npi_client *client = &session->clients[index];
    if (client->socket < 0)
        return false;
    message.id = client->id;
    message.serial = client->serial;
    if (npi_send(client->socket, &message, -1) > 0)
        return true;
    npi_disconnect(session, index);
    return false;
}

static void focus(struct npi_session *session, int index)
{
    if (session->focus == index)
        return;
    int previous = session->focus;
    session->focus = -1;
    if (previous >= 0 && session->clients[previous].id)
        send_event(session, previous, (struct npi_message){.op = NPI_FOCUS});
    if (index >= 0 && session->clients[index].id &&
        send_event(session, index, (struct npi_message){.op = NPI_FOCUS, .a = 1}))
        session->focus = index;
    session->dirty = true;
}

static void configure(struct npi_session *session, int index)
{
    struct npi_client *client = &session->clients[index];
    release_frame(client);
    if (index == NPI_SHELL) {
        client->width = session->width;
        client->height = session->height;
        client->dpi = session->shell_dpi ? session->shell_dpi : 1000;
    } else {
        client->width = session->width * (session->compact ? 3 : 4) / 6;
        client->height = session->height * (session->compact ? 4 : 5) / 9;
        client->x = session->width - client->width - 24;
        client->y = session->height - client->height - 27;
        client->dpi = session->compact ? 1250 : 1000;
    }
    if (++client->serial == 0) {
        npi_disconnect(session, index);
        return;
    }
    struct npi_message config = {.op = NPI_CONFIGURE, .a = client->width, .b = client->height, .c = client->dpi};
    if (session->orbit && index == NPI_SHELL) {
        memcpy(config.text, "damage-v1", sizeof("damage-v1"));
        if (session->cursor_available)
            memcpy(config.text + sizeof("damage-v1"), NPI_CURSOR_FEATURE, sizeof(NPI_CURSOR_FEATURE));
    }
    send_event(session, index, config);
    session->dirty = true;
}

void npi_toggle_size(struct npi_session *session)
{
    session->compact = !session->compact;
    if (session->clients[NPI_APP].id)
        configure(session, NPI_APP);
}

static void close_surface(struct npi_session *session, int index)
{
    struct npi_client *client = &session->clients[index];
    if (!client->id)
        return;
    release_frame(client);
    send_event(session, index, (struct npi_message){.op = NPI_CLOSED});
    client->retired = client->id;
    client->retired_serial = client->serial;
    client->id = 0;
    if (session->capture == index)
        session->capture = -1;
    if (session->focus == index) {
        session->focus = -1;
        if (index != NPI_SHELL)
            focus(session, NPI_SHELL);
    }
    session->dirty = true;
}

static bool accept_frame(struct npi_client *client, int fd)
{
    if (!client->width || !client->height || client->width > NPI_MAX_W || client->height > NPI_MAX_H)
        return false;
    size_t bytes = (size_t)client->width * client->height * 4;
    if (bytes > NPI_CLIENT_SHM_BYTES)
        return false;
    struct stat file;
    const int required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    int seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0 || (seals & required) != required || fstat(fd, &file) < 0 ||
        !S_ISREG(file.st_mode) || file.st_size != (off_t)bytes)
        return false;
    void *pixels = mmap(NULL, bytes, PROT_READ, MAP_PRIVATE, fd, 0);
    if (pixels == MAP_FAILED)
        return false;
    release_frame(client);
    client->pixels = pixels;
    client->bytes = bytes;
    return true;
}

static bool within_rate(struct npi_client *client)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return false;
    uint64_t ms = (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
    if (!client->messages || ms - client->rate_window >= 1000) {
        client->rate_window = ms;
        client->messages = 0;
    }
    return ++client->messages <= NPI_MESSAGES_PER_SECOND;
}

void npi_client_message(struct npi_session *session, int index)
{
    struct npi_client *client = &session->clients[index];
    struct npi_message message;
    int fd = -1;
    int result = npi_receive(client->socket, &message, &fd);
    if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return;
    if (result <= 0) {
        npi_disconnect(session, index);
        if (index == NPI_APP && session->focus < 0)
            focus(session, NPI_SHELL);
        return;
    }
    bool delta = message.op == NPI_FRAME_DAMAGE;
    bool valid = within_rate(client) && !message.c && (delta ? (session->orbit && index == NPI_SHELL) : !message.a && !message.b);
    for (size_t i = 0; i < sizeof(message.text); ++i)
        valid &= message.text[i] == '\0';
    valid &= (message.op == NPI_FRAME || delta) == (fd >= 0);
    if (valid) switch (message.op) {
    case NPI_CREATE:
        valid = !message.id && !message.serial && !client->id &&
                (index == NPI_SHELL || client->invited) && session->next_id < UINT32_MAX;
        if (valid) {
            client->id = ++session->next_id;
            client->invited = false;
            configure(session, index);
            focus(session, index);
        }
        break;
    case NPI_CURSOR_DELEGATE:
        valid = session->orbit && index == NPI_SHELL && session->cursor_available && client->id &&
                message.id == client->id && message.serial == client->serial;
        if (valid)
            session->cursor_delegated = true;
        break;
    case NPI_FRAME:
    case NPI_FRAME_DAMAGE: {
        if (message.id && message.id == client->retired && message.serial &&
            message.serial <= client->retired_serial)
            break;
        valid = client->id && message.id == client->id && message.serial && message.serial <= client->serial;
        if (valid && message.serial == client->serial) {
            struct npi_damage rect = {0, 0, client->width, client->height};
            if (delta) {
                rect = (struct npi_damage){message.a & 65535u, message.a >> 16,
                                           message.b & 65535u, message.b >> 16};
            }
            bool initialized = client->pixels != NULL;
            valid = rect.width && rect.height && rect.x + rect.width <= client->width &&
                    rect.y + rect.height <= client->height && accept_frame(client, fd);
            if (valid) {
                if (delta && !initialized)
                    rect = (struct npi_damage){0,0,client->width,client->height};
                session->damage = npi_damage_join(session->damage, rect);
                session->dirty = true;
            }
        }
        /* A queued frame can arrive after a compositor CONFIGURE. Discard it and
         * acknowledge that serial without accepting the buffer for the new size. */
        if (valid && session->orbit && index == NPI_SHELL && message.serial == client->serial)
            session->orbit_frame = message.serial;
        else if (valid)
            send_event(session, index, (struct npi_message){.op = NPI_FRAME_DONE, .a = message.serial});
        break;
    }
    case NPI_CLOSE:
        valid = message.id && message.id == client->id && message.serial && message.serial <= client->serial;
        if (valid)
            close_surface(session, index);
        break;
    case NPI_LAUNCH:
        valid = index == NPI_SHELL && message.id && message.id == client->id && message.serial == client->serial;
        if (valid) {
            struct npi_client *app = &session->clients[NPI_APP];
            if (app->id)
                focus(session, NPI_APP);
            else if (!app->invited)
                app->invited = send_event(session, NPI_APP, (struct npi_message){.op = NPI_ACTIVATE});
        }
        break;
    default:
        valid = false;
    }
    if (fd >= 0)
        close(fd);
    if (!valid) {
        npi_disconnect(session, index);
        if (index == NPI_APP && session->focus < 0)
            focus(session, NPI_SHELL);
    }
}

void npi_keyboard(struct npi_session *session, uint32_t key, uint32_t modifiers, const char *text)
{
    if (session->focus < 0)
        return;
    if (key)
        send_event(session, session->focus, (struct npi_message){.op = NPI_KEY, .a = key, .b = modifiers});
    if (session->focus >= 0 && text && *text) {
        size_t length = strlen(text);
        struct npi_message message = {.op = NPI_TEXT};
        if (length < sizeof(message.text)) {
            memcpy(message.text, text, length);
            send_event(session, session->focus, message);
        }
    }
}

void npi_orbit_presented(struct npi_session *session, uint32_t serial)
{
    if (serial && serial == session->clients[NPI_SHELL].serial)
        send_event(session, NPI_SHELL, (struct npi_message){.op=NPI_FRAME_DONE,.a=serial});
}

void npi_close_app(struct npi_session *session)
{
    close_surface(session, NPI_APP);
}

void npi_scroll_input(struct npi_session *session, int32_t delta)
{
    if (session->orbit && session->focus >= 0 && delta)
        send_event(session, session->focus, (struct npi_message){.op=NPI_WHEEL,.a=(uint32_t)delta});
}

void npi_pointer(struct npi_session *session, uint32_t x, uint32_t y, uint32_t action)
{
    const struct npi_client *app = &session->clients[NPI_APP];
    bool in_app = app->id && x >= app->x && x < app->x + app->width &&
                  y >= app->y && y < app->y + app->height;
    int index = in_app ? NPI_APP : NPI_SHELL;
    if (!session->orbit && !session->cursor_available)
        session->dirty = true;
    if (action == NPI_DOWN) {
        focus(session, index);
        session->capture = session->clients[index].id ? index : -1;
    }
    if (session->capture >= 0)
        index = session->capture;
    if (action == NPI_UP)
        session->capture = -1;
    const struct npi_client *client = &session->clients[index];
    if (client->id && (index == NPI_SHELL || y >= client->y || action == NPI_UP))
        send_event(session, index, (struct npi_message){.op = NPI_POINTER,
            .a = x - client->x, .b = y - client->y, .c = action});
}

static void box(uint32_t *target, uint32_t stride, uint32_t x, uint32_t y,
                uint32_t width, uint32_t height, uint32_t color)
{
    for (uint32_t row = y; row < y + height; ++row)
        for (uint32_t col = x; col < x + width; ++col)
            target[(size_t)row * stride + col] = color;
}

void npi_paint_region(const struct npi_session *session, uint32_t *target, uint32_t stride,
                      struct npi_damage region)
{
    if (region.x >= session->width || region.y >= session->height || !region.width || !region.height)
        return;
    if (region.width > session->width - region.x)
        region.width = session->width - region.x;
    if (region.height > session->height - region.y)
        region.height = session->height - region.y;
    const struct npi_client *shell = &session->clients[NPI_SHELL], *app = &session->clients[NPI_APP];
    if (!shell->pixels)
        box(target, stride, region.x, region.y, region.width, region.height, 0x101826);
    else
        for (uint32_t row = region.y; row < region.y + region.height; ++row)
            memcpy(target + (size_t)row * stride + region.x,
                   shell->pixels + (size_t)row * shell->width + region.x, region.width * 4u);
    if (!app->id)
        return;
    uint32_t x0 = app->x > region.x ? app->x : region.x, y0 = app->y > region.y ? app->y : region.y;
    uint32_t x1 = app->x + app->width < region.x + region.width ?
                  app->x + app->width : region.x + region.width;
    uint32_t y1 = app->y + app->height < region.y + region.height ?
                  app->y + app->height : region.y + region.height;
    if (x0 >= x1 || y0 >= y1)
        return;
    if (!app->pixels)
        box(target, stride, x0, y0, x1 - x0, y1 - y0, 0x101826);
    else
        for (uint32_t row = y0; row < y1; ++row)
            memcpy(target + (size_t)row * stride + x0,
                   app->pixels + (size_t)(row - app->y) * app->width + x0 - app->x, (x1 - x0) * 4u);
}

void npi_paint(const struct npi_session *session, uint32_t *target, uint32_t stride, uint32_t x, uint32_t y)
{
    npi_paint_region(session, target, stride, (struct npi_damage){0, 0, session->width, session->height});
    if (session->orbit)
        return;
    uint32_t size = session->height - y < 14 ? session->height - y : 14;
    for (uint32_t row = 0; row < size; ++row) {
        uint32_t width = row / 2 + 2;
        if (width > session->width - x)
            width = session->width - x;
        box(target, stride, x, y + row, width, 1, 0x111827);
        if (width > 2 && row + 1 < size)
            box(target, stride, x + 1, y + row, width - 2, 1, 0xffffff);
    }
}
