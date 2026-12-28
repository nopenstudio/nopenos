#define _POSIX_C_SOURCE 200809L
#include "cursor_theme.h"
#include "ncp.h"

#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

enum { LOW, MEDIUM, HIGH, STRONG, ULTRA_60, ULTRA_20, VARIANTS };
static const char *const names[] = {
    "32_15fps", "64_15fps", "128_30fps", "512_30fps", "1024_60fps", "1024_20fps"
};

struct cursor_variant {
    unsigned edge, fps, hx, hy;
    bool enabled, failed;
};

struct cursor_request { unsigned variant, frame, size; };
struct cursor_cache { unsigned variant; unsigned age; struct ncp_decoder *decoder; };

struct npi_cursor_theme {
    char *root;
    struct cursor_variant variants[VARIANTS];
    struct cursor_cache cache[2];
    struct cursor_request request, previous;
    struct npi_cursor_view fallback, completed;
    pthread_t worker;
    pthread_mutex_t lock;
    pthread_cond_t wake;
    int fd;
    unsigned age;
    bool pending, ready, quit;
};

static int variant_path(char path[PATH_MAX], const char *root, unsigned index, const char *file)
{
    int len = snprintf(path, PATH_MAX, "%s/delta/%s/%s", root, names[index], file);
    return len > 0 && len < PATH_MAX;
}

static uint32_t catalog_word(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int load_variants(struct npi_cursor_theme *theme)
{
    char path[PATH_MAX];
    int size = snprintf(path, sizeof(path), "%s/variants", theme->root);
    if (size < 0 || (size_t)size >= sizeof(path))
        return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    enum { HEADER = 4, ENTRY = 20 };
    unsigned char spec[HEADER + VARIANTS * ENTRY];
    struct stat st;
    ssize_t bytes = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == sizeof(spec))
        bytes = read(fd, spec, sizeof(spec));
    close(fd);
    if (bytes != sizeof(spec) || memcmp(spec, "NCV1", HEADER))
        return 0;
    static const unsigned edges[] = {32, 64, 128, 512, 1024, 1024};
    static const unsigned rates[] = {15, 15, 30, 30, 60, 20};
    for (unsigned row = 0; row < VARIANTS; ++row) {
        const unsigned char *entry = spec + HEADER + row * ENTRY;
        unsigned index = catalog_word(entry), edge = catalog_word(entry + 4), fps = catalog_word(entry + 8);
        unsigned hx = catalog_word(entry + 12), hy = catalog_word(entry + 16);
        if (index >= VARIANTS || edge != edges[index] || fps != rates[index] || hx >= edge || hy >= edge ||
            theme->variants[index].enabled)
            return 0;
        theme->variants[index] = (struct cursor_variant){edge, fps, hx, hy, true, false};
    }
    return theme->variants[LOW].enabled;
}

static struct ncp_decoder *decoder(struct npi_cursor_theme *theme, unsigned index)
{
    struct cursor_variant *variant = &theme->variants[index];
    if (!variant->enabled || variant->failed)
        return NULL;
    for (unsigned i = 0; i < 2; ++i)
        if (theme->cache[i].decoder && theme->cache[i].variant == index) {
            theme->cache[i].age = ++theme->age;
            return theme->cache[i].decoder;
        }
    char base[PATH_MAX], patches[PATH_MAX];
    struct cursor_cache *cache = &theme->cache[theme->cache[0].age > theme->cache[1].age];
    ncp_close(cache->decoder);
    *cache = (struct cursor_cache){0};
    if (variant_path(base, theme->root, index, "base.png") &&
        variant_path(patches, theme->root, index, "patches.ncp")) {
        struct ncp_decoder *asset = ncp_open(base, patches);
        if (asset && ncp_width(asset) == variant->edge && ncp_height(asset) == variant->edge &&
            ncp_frames(asset) == 4 * variant->fps) {
            *cache = (struct cursor_cache){index, ++theme->age, asset};
            return asset;
        }
        ncp_close(asset);
    }
    variant->failed = true;
    fprintf(stderr, "nopenium: %s imleç varlığı reddedildi\n", names[index]);
    return NULL;
}

static void *process_cursor(void *data)
{
    struct npi_cursor_theme *theme = data;
    struct npi_cursor_view view = {0};
    unsigned shown = VARIANTS;
    pthread_mutex_lock(&theme->lock);
    while (!theme->quit) {
        if (!theme->pending) {
            pthread_cond_wait(&theme->wake, &theme->lock);
            continue;
        }
        const struct cursor_request req = theme->request;
        theme->pending = false;
        pthread_mutex_unlock(&theme->lock);
        struct cursor_variant *variant = &theme->variants[req.variant];
        struct ncp_decoder *asset = decoder(theme, req.variant);
        struct npi_damage damage;
        const uint8_t *rgba = asset ? ncp_frame(asset, req.frame, &damage) : NULL;
        if (rgba) {
            if (req.variant != shown) {
                fprintf(stderr, "nopenium: cursor source=%s extent=%u px workspace=%zu B\n",
                        names[req.variant], req.size, ncp_working_bytes(asset));
                shown = req.variant;
            }
            view.serial = 0;
            npi_cursor_scale(&view, (struct npi_cursor_image){rgba, variant->edge, variant->edge,
                                                            variant->hx, variant->hy}, req.size);
        } else {
            if (asset && !variant->failed) {
                variant->failed = true;
                fprintf(stderr, "nopenium: %s imleç yaması reddedildi\n", names[req.variant]);
            }
            view = theme->fallback;
        }
        pthread_mutex_lock(&theme->lock);
        theme->completed = view;
        theme->ready = true;
        (void)eventfd_write(theme->fd, 1);
    }
    pthread_mutex_unlock(&theme->lock);
    return NULL;
}

struct npi_cursor_theme *npi_cursor_theme_open(const char *root)
{
    struct npi_cursor_theme *theme = calloc(1, sizeof(*theme));
    if (!theme)
        return NULL;
    theme->root = strdup(root);
    theme->fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (!theme->root || theme->fd < 0 || !load_variants(theme) || pthread_mutex_init(&theme->lock, NULL))
        goto fail;
    if (pthread_cond_init(&theme->wake, NULL))
        goto mutex_fail;
    theme->previous.variant = VARIANTS;
    npi_cursor_static(&theme->fallback);
    char path[PATH_MAX];
    int length = snprintf(path, sizeof(path), "%s/static/Nopenium_Cursor_16.png", root);
    uint8_t rgba[16 * 16 * 4];
    if (length > 0 && (size_t)length < sizeof(path) && ncp_read_png(path, rgba, 16, 16))
        npi_cursor_scale(&theme->fallback, (struct npi_cursor_image){rgba, 16, 16, 1, 1}, 16);
    if (!pthread_create(&theme->worker, NULL, process_cursor, theme))
        return theme;
    pthread_cond_destroy(&theme->wake);
mutex_fail:
    pthread_mutex_destroy(&theme->lock);
fail:
    if (theme->fd >= 0)
        close(theme->fd);
    free(theme->root);
    free(theme);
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
    for (unsigned i = 0; i < 2; ++i)
        ncp_close(theme->cache[i].decoder);
    close(theme->fd);
    pthread_cond_destroy(&theme->wake);
    pthread_mutex_destroy(&theme->lock);
    free(theme->root);
    free(theme);
}

int npi_cursor_theme_fd(const struct npi_cursor_theme *theme)
{
    return theme ? theme->fd : -1;
}

uint64_t npi_cursor_theme_tick(struct npi_cursor_theme *theme, struct npi_cursor_policy *policy,
                               uint64_t now, unsigned dpi, unsigned refresh)
{
    const struct npi_cursor_sample sample = npi_cursor_sample(policy, now, dpi, 0);
    const unsigned choices[] = {LOW, LOW, MEDIUM, HIGH, STRONG, ULTRA_60};
    unsigned variant = choices[sample.quality];
    if (variant == ULTRA_60 && theme->variants[ULTRA_20].enabled &&
        (!theme->variants[ULTRA_60].enabled || refresh <= 30))
        variant = ULTRA_20;
    unsigned fps = theme->variants[variant].fps;
    bool active = !policy->reduced && policy->moved &&
        (now - policy->moved < 120 || now < policy->held_until);
    unsigned phase = (unsigned)((now - policy->epoch) % 4000);
    struct cursor_request next = {variant, fps && active ? npi_cursor_frame_index(phase, fps) : 0, sample.size};
    const struct cursor_request *old = &theme->previous;
    if (old->variant != next.variant || old->frame != next.frame || old->size != next.size) {
        pthread_mutex_lock(&theme->lock);
        theme->request = theme->previous = next;
        theme->pending = true;
        pthread_cond_signal(&theme->wake);
        pthread_mutex_unlock(&theme->lock);
    }
    uint64_t deadline = sample.deadline;
    if (fps && active) {
        unsigned next_frame = (next.frame + 1) * 1000 / fps - phase;
        if (refresh && fps > refresh && next_frame < 1000 / refresh)
            next_frame = 1000 / refresh;
        if (!deadline || now + next_frame < deadline)
            deadline = now + next_frame;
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
