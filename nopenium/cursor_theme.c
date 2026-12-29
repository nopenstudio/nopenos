#define _POSIX_C_SOURCE 200809L
#include "cursor_theme.h"
#include "ncp.h"

#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

enum { SMALL, MEDIUM, LARGE, VARIANTS };
static const unsigned edges[] = {64, 128, 256};
static const unsigned rates[] = {15, 15, 30};
#define STATIC_FRAME UINT_MAX

struct cursor_variant {
    unsigned hx, hy;
    struct ncp_decoder *decoder;
};

struct cursor_request { unsigned variant, frame, size; };

struct npi_cursor_theme {
    struct cursor_variant variants[VARIANTS];
    struct cursor_request request, previous;
    struct npi_cursor_view completed;
    pthread_t worker;
    pthread_mutex_t lock;
    pthread_cond_t wake;
    int fd;
    atomic_bool failed;
    bool pending, ready, quit;
};

static int variant_path(char path[PATH_MAX], const char *root, unsigned index, const char *file)
{
    int len = snprintf(path, PATH_MAX, "%s/assets/%u/%s", root, edges[index], file);
    return len > 0 && len < PATH_MAX;
}

static uint32_t catalog_word(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int load_variants(struct npi_cursor_theme *theme, const char *root)
{
    char path[PATH_MAX];
    int size = snprintf(path, sizeof(path), "%s/variants", root);
    if (size < 0 || (size_t)size >= sizeof(path))
        return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    enum { HEADER = 4, ENTRY = 16 };
    unsigned char spec[HEADER + VARIANTS * ENTRY];
    struct stat st;
    ssize_t bytes = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == sizeof(spec))
        bytes = read(fd, spec, sizeof(spec));
    close(fd);
    if (bytes != sizeof(spec) || memcmp(spec, "NCV2", HEADER))
        return 0;

    for (unsigned index = 0; index < VARIANTS; ++index) {
        const unsigned char *entry = spec + HEADER + index * ENTRY;
        unsigned edge = catalog_word(entry), fps = catalog_word(entry + 4);
        unsigned hx = catalog_word(entry + 8), hy = catalog_word(entry + 12);
        if (edge != edges[index] || fps != rates[index] || hx >= edge || hy >= edge)
            return 0;
        char idle[PATH_MAX], patches[PATH_MAX];
        if (!variant_path(idle, root, index, "static_idle.png") ||
            !variant_path(patches, root, index, "frames.ncp2"))
            return 0;
        struct ncp_decoder *asset = ncp_open(idle, patches);
        theme->variants[index] = (struct cursor_variant){hx, hy, asset};
        if (!asset || ncp_width(asset) != edge || ncp_height(asset) != edge || ncp_frames(asset) != 4 * fps)
            return 0;
        unsigned start = 0;
        for (unsigned frame = 0; frame < 4 * fps; ++frame) {
            unsigned end;
            if (ncp_at(asset, start, &end) != frame ||
                end - start < 1000 / fps || end - start > (1000 + fps - 1) / fps)
                return 0;
            start = end;
        }
    }
    size_t workspace = sizeof(*theme);
    for (unsigned i = 0; i < VARIANTS; ++i)
        workspace += ncp_working_bytes(theme->variants[i].decoder);
    fprintf(stderr, "nopenium: NCP2 startup workspace=%zu B incl. output, %u px maximum output\n",
            workspace, NPI_CURSOR_VIEW_MAX);
    return 1;
}

static void *process_cursor(void *data)
{
    struct npi_cursor_theme *theme = data;
    struct npi_cursor_view view = {0};
    unsigned shown = VARIANTS, shown_fps = UINT_MAX;
    pthread_mutex_lock(&theme->lock);
    while (!theme->quit) {
        if (!theme->pending) {
            pthread_cond_wait(&theme->wake, &theme->lock);
            continue;
        }
        const struct cursor_request req = theme->request;
        theme->pending = false;
        pthread_mutex_unlock(&theme->lock);

        const struct cursor_variant *variant = &theme->variants[req.variant];
        struct npi_damage damage;
        unsigned fps = req.frame == STATIC_FRAME ? 0 : rates[req.variant];
        const uint8_t *rgba = fps ? ncp_frame(variant->decoder, req.frame, &damage) : ncp_idle(variant->decoder);
        if (!rgba) {
            atomic_store(&theme->failed, true);
            fprintf(stderr, "nopenium: NCP2 %u px yama reddedildi, statik imleç etkin\n", edges[req.variant]);
            rgba = ncp_idle(variant->decoder);
            fps = 0;
        }
        if (req.variant != shown || fps != shown_fps) {
            fprintf(stderr, "nopenium: cursor source=%u fps=%u extent=%u px\n", edges[req.variant], fps, req.size);
            shown = req.variant;
            shown_fps = fps;
        }
        npi_cursor_scale(&view, (struct npi_cursor_image){rgba, edges[req.variant], edges[req.variant],
                                                         variant->hx, variant->hy}, req.size);

        pthread_mutex_lock(&theme->lock);
        theme->completed = view;
        theme->ready = true;
        (void)eventfd_write(theme->fd, 1);
    }
    pthread_mutex_unlock(&theme->lock);
    return NULL;
}

static void release_assets(struct npi_cursor_theme *theme)
{
    for (unsigned i = 0; i < VARIANTS; ++i)
        ncp_close(theme->variants[i].decoder);
    if (theme->fd >= 0)
        close(theme->fd);
    free(theme);
}

struct npi_cursor_theme *npi_cursor_theme_open(const char *root)
{
    struct npi_cursor_theme *theme = calloc(1, sizeof(*theme));
    if (!theme)
        return NULL;
    theme->fd = -1;
    atomic_init(&theme->failed, false);
    if (!load_variants(theme, root))
        goto fail;
    theme->fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (theme->fd < 0 || pthread_mutex_init(&theme->lock, NULL))
        goto fail;
    if (pthread_cond_init(&theme->wake, NULL))
        goto mutex_fail;
    theme->previous.variant = VARIANTS;
    if (!pthread_create(&theme->worker, NULL, process_cursor, theme))
        return theme;
    pthread_cond_destroy(&theme->wake);
mutex_fail:
    pthread_mutex_destroy(&theme->lock);
fail:
    release_assets(theme);
    return NULL;
}

void npi_cursor_theme_close(struct npi_cursor_theme *theme)
{
    if (!theme)
        return;
    pthread_mutex_lock(&theme->lock);
    theme->quit = true;
    pthread_cond_signal(&theme->wake);
    pthread_mutex_unlock(&theme->lock);
    pthread_join(theme->worker, NULL);
    pthread_cond_destroy(&theme->wake);
    pthread_mutex_destroy(&theme->lock);
    release_assets(theme);
}

int npi_cursor_theme_fd(const struct npi_cursor_theme *theme)
{
    return theme ? theme->fd : -1;
}

uint64_t npi_cursor_theme_tick(struct npi_cursor_theme *theme, struct npi_cursor_policy *policy,
                               uint64_t now, unsigned dpi, unsigned refresh)
{
    const struct npi_cursor_sample sample = npi_cursor_sample(policy, now, dpi, 0);
    const bool shrinking = sample.quality == NPI_CURSOR_IDLE && sample.size > (32 * dpi + 500) / 1000;
    const bool shaking = sample.quality == NPI_CURSOR_SHAKE || sample.quality == NPI_CURSOR_STRONG ||
                         (shrinking && theme->previous.variant == LARGE);
    const bool active = !policy->reduced && !atomic_load(&theme->failed) &&
        (shaking || shrinking || (policy->moved && now - policy->moved < 120));
    unsigned variant = SMALL;
    if (shaking)
        variant = LARGE;
    else if (sample.quality == NPI_CURSOR_ACCESSIBLE || sample.quality == NPI_CURSOR_FAST ||
             (active && (dpi >= 1500 || shrinking)))
        variant = MEDIUM;

    struct cursor_request next = {variant, STATIC_FRAME, sample.size};
    uint64_t deadline = sample.deadline;
    if (active) {
        unsigned phase = (unsigned)((now - policy->epoch) % NCP_LOOP_MS);
        unsigned end;
        next.frame = ncp_at(theme->variants[variant].decoder, phase, &end);
        unsigned delay = end - phase;
        if (refresh && rates[variant] > refresh && delay < 1000 / refresh)
            delay = 1000 / refresh;
        if (!deadline || now + delay < deadline)
            deadline = now + delay;
    }

    const struct cursor_request *old = &theme->previous;
    if (old->variant != next.variant || old->frame != next.frame || old->size != next.size) {
        pthread_mutex_lock(&theme->lock);
        theme->request = theme->previous = next;
        theme->pending = true;
        pthread_cond_signal(&theme->wake);
        pthread_mutex_unlock(&theme->lock);
    }
    return deadline;
}

void npi_cursor_theme_receive(struct npi_cursor_theme *theme, struct npi_cursor_view *view)
{
    eventfd_t count;
    pthread_mutex_lock(&theme->lock);
    (void)eventfd_read(theme->fd, &count);
    if (theme->ready) {
        const uint32_t serial = view->serial + 1;
        *view = theme->completed;
        view->serial = serial;
        theme->ready = false;
    }
    pthread_mutex_unlock(&theme->lock);
}
