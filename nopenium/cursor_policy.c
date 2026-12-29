#include "cursor_policy.h"

#include <math.h>
#include <time.h>

enum { SHAKE_MS = 700, GROW_MS = 180, SHRINK_MS = 260, MOTION_MS = 120, PERIOD_MS = 4000 };

uint64_t npi_cursor_now_ms(void)
{
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time))
        return 0;
    return (uint64_t)time.tv_sec * 1000 + (uint64_t)time.tv_nsec / 1000000;
}

static const float sizes[] = {32, 32, 48, 64, 96, 128};

void npi_cursor_policy_init(struct npi_cursor_policy *p, uint64_t now)
{
    *p = (struct npi_cursor_policy){.epoch = now, .from = 32, .target = 32};
}

static float displayed(const struct npi_cursor_policy *p, uint64_t now)
{
    float duration = p->target > p->from ? GROW_MS : SHRINK_MS;
    float t = fminf(1, (float)(now - p->changed) / duration);
    float ease = t * t * (3 - 2 * t);
    return p->from + ease * (p->target - p->from);
}

void npi_cursor_motion(struct npi_cursor_policy *p, uint64_t now, float dx, float dy)
{
    if ((!dx && !dy) || p->reduced)
        return;
    uint64_t elapsed = p->moved ? now - p->moved : MOTION_MS + 1;
    float distance = hypotf(dx, dy);
    if (elapsed > MOTION_MS) {
        p->speed = 0;
        if (elapsed >= 250)
            p->run_x = p->run_y = p->run_length = 0;
        if (elapsed >= SHAKE_MS)
            p->turn_count = 0;
    } else {
        float instant = distance * 1000.f / fmaxf(8, (float)elapsed);
        p->speed += .35f * (instant - p->speed);
    }
    p->moved = now;

    /* Ignore small reversals. Each accepted turn follows a sustained stroke. */
    if (distance < 4)
        return;
    float heading = hypotf(p->run_x, p->run_y);
    float alignment = p->run_x * dx + p->run_y * dy;
    bool turn = heading >= 8 && alignment < -.55f * heading * distance && now - p->turned >= 30;
    if (turn) {
        p->turned = now;
        if (p->turn_count == sizeof(p->turns) / sizeof(*p->turns)) {
            for (unsigned i = 1; i < p->turn_count; ++i)
                p->turns[i - 1] = p->turns[i];
            --p->turn_count;
        }
        p->turns[p->turn_count++] = now;
        p->run_x = dx;
        p->run_y = dy;
        p->run_length = distance;
    } else if (alignment >= 0 || heading < 8) {
        float retain = p->run_length > 40 ? .5f : 1.f;
        p->run_x = p->run_x * retain + dx;
        p->run_y = p->run_y * retain + dy;
        p->run_length = p->run_length * retain + distance;
    }
    unsigned recent = 0;
    for (unsigned i = 0; i < p->turn_count; ++i)
        recent += now - p->turns[i] <= SHAKE_MS;
    if (turn && recent >= 3) {
        enum npi_cursor_quality shake = recent >= 5 ? NPI_CURSOR_STRONG : NPI_CURSOR_SHAKE;
        if (p->quality < shake) {
            p->from = displayed(p, now);
            p->target = sizes[shake];
            p->changed = now;
            p->quality = shake;
        }
        p->held_until = now + SHAKE_MS;
    }
}

struct npi_cursor_sample npi_cursor_sample(struct npi_cursor_policy *p, uint64_t now, unsigned dpi, unsigned fps)
{
    bool moving = p->moved && now - p->moved < MOTION_MS;
    enum npi_cursor_quality target = NPI_CURSOR_IDLE;
    if (p->accessible)
        target = NPI_CURSOR_ACCESSIBLE;
    else if (!p->reduced) {
        if (now < p->held_until && p->quality >= NPI_CURSOR_SHAKE)
            target = p->quality;
        else if (moving)
            target = p->speed >= (p->quality == NPI_CURSOR_FAST ? 560.f : 900.f)
                ? NPI_CURSOR_FAST : NPI_CURSOR_MOVING;
    }

    if (p->target != sizes[target]) {
        p->from = displayed(p, now);
        p->target = sizes[target];
        p->changed = now;
    }
    p->quality = target;
    float size = displayed(p, now);
    struct npi_cursor_sample sample = {.quality = target, .size = (uint32_t)lroundf(size * dpi / 1000.f)};
    if (size != p->target)
        sample.deadline = now + 16;
    if (moving || now < p->held_until) {
        const uint64_t expires = now < p->held_until ? p->held_until : p->moved + MOTION_MS;
        if (!sample.deadline || expires < sample.deadline)
            sample.deadline = expires;
        if (fps && !p->reduced && target != NPI_CURSOR_IDLE) {
            sample.phase_ms = (uint32_t)((now - p->epoch) % PERIOD_MS);
            uint64_t next = now + (npi_cursor_frame_index(sample.phase_ms, fps) + 1) * 1000 / fps - sample.phase_ms;
            if (next < sample.deadline)
                sample.deadline = next;
        }
    }
    return sample;
}

unsigned npi_cursor_frame_index(unsigned phase_ms, unsigned fps)
{
    return ((phase_ms % PERIOD_MS + 1) * fps - 1) / 1000;
}
