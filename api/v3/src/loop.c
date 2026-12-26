#include "internal3.h"
static npa_status pause_loop(npa3_state *s, uint64_t remaining) {
    if (n3_cancelled(s)) return NPA_CANCELLED;
    uint32_t ms = remaining > 20 ? 20 : (uint32_t)remaining;
    if (s->policy.poll) return s->policy.poll(s->policy.user, s->ctx, ms);
    n3_sleep(ms);
    return n3_cancelled(s) ? NPA_CANCELLED : NPA_OK;
}
npa_status npa3_sleep(npa3_state *s, uint64_t ms) {
    if (ms > INT64_MAX || ms > UINT64_MAX - n3_now()) return NPA_RANGE;
    uint64_t due = n3_now() + ms;
    while (n3_now() < due) {
        uint64_t now = n3_now();
        npa_status status = pause_loop(s, now < due ? due - now : 0);
        if (status != NPA_OK) return status;
    }
    return n3_cancelled(s) ? NPA_CANCELLED : NPA_OK;
}
npa_status npa3_timer(npa3_state *s, uint64_t ms, bool repeat, uint64_t *id) {
    if (!id || ms > INT64_MAX || (repeat && !ms) || ms > UINT64_MAX - n3_now()) return NPA_RANGE;
    if (n3_cancelled(s)) return NPA_CANCELLED;
    for (size_t i = 0; i < NPA3_MAX_TIMERS; ++i) if (!s->timers[i].active) {
        if (s->next_timer == UINT64_MAX) return NPA_LIMIT;
        *id = ++s->next_timer;
        s->timers[i] = (n3_timer){*id, n3_now() + ms, repeat ? ms : 0, true};
        return NPA_OK;
    }
    return NPA_LIMIT;
}
npa_status npa3_timer_cancel(npa3_state *s, uint64_t id) {
    for (size_t i = 0; i < NPA3_MAX_TIMERS; ++i) if (s->timers[i].active && s->timers[i].id == id) {
        s->timers[i].active = false; return NPA_OK;
    }
    return NPA_NOT_FOUND;
}
npa_status npa3_event(npa3_state *s, uint64_t *id) {
    if (!id) return NPA_INVALID;
    for (;;) {
        if (n3_cancelled(s)) return NPA_CANCELLED;
        n3_timer *first = NULL;
        for (size_t i = 0; i < NPA3_MAX_TIMERS; ++i)
            if (s->timers[i].active && (!first || s->timers[i].due < first->due ||
                (s->timers[i].due == first->due && s->timers[i].id < first->id))) first = &s->timers[i];
        if (!first) return NPA_EMPTY;
        uint64_t now = n3_now();
        if (first->due <= now) {
            *id = first->id;
            if (!first->interval) first->active = false;
            else {
                uint64_t steps = (now - first->due) / first->interval + 1;
                if (steps > (UINT64_MAX - first->due) / first->interval) first->active = false;
                else first->due += steps * first->interval;
            }
            return NPA_OK;
        }
        npa_status status = pause_loop(s, first->due - now);
        if (status != NPA_OK) return status;
    }
}
