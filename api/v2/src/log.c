#include "internal2.h"

#define LOG_MAX_RECORDS 4096u
#define LOG_MAX_FIELD 4096u

typedef struct {
    size_t capacity, start, count;
    npa2_level minimum;
    npa_value records[];
} log_buffer;

static void drop_log(nopen_api_ctx_t *ctx, void *payload)
{
    (void)ctx;
    log_buffer *log = payload;
    for (size_t i = 0; i < log->count; ++i)
        npa_drop(log->records[(log->start + i) % log->capacity]);
    free(log);
}

npa_status npa2_log_open(nopen_api_ctx_t *ctx, size_t capacity, npa_handle *out)
{
    if (!out || !capacity || capacity > LOG_MAX_RECORDS)
        return NPA_RANGE;
    npa_status status = npa2_ready(ctx);
    if (status != NPA_OK)
        return status;
    log_buffer *log = calloc(1, sizeof(*log) + capacity * sizeof(npa_value));
    if (!log)
        return NPA_NOMEM;
    log->capacity = capacity;
    log->minimum = NPA2_INFO;
    status = npa_insert_owned(ctx, NPA2_LOG_SLOT, log, drop_log, out);
    if (status != NPA_OK)
        free(log);
    return status;
}

npa_status npa2_log_level(nopen_api_ctx_t *ctx, npa_handle h, npa2_level level)
{
    log_buffer *log = npa2_payload(ctx, h, NPA2_LOG_SLOT);
    if (!log)
        return NPA_DENIED;
    if ((unsigned)level > NPA2_ERROR)
        return NPA_RANGE;
    log->minimum = level;
    return NPA_OK;
}

npa_status npa2_log_write(nopen_api_ctx_t *ctx, npa_handle h, npa2_level level,
                           npa_span category, npa_span message)
{
    log_buffer *log = npa2_payload(ctx, h, NPA2_LOG_SLOT);
    if (!log)
        return NPA_DENIED;
    if ((unsigned)level > NPA2_ERROR || category.len > LOG_MAX_FIELD || message.len > LOG_MAX_FIELD)
        return NPA_RANGE;
    if (npa_cancelled(ctx))
        return NPA_CANCELLED;
    if (level < log->minimum)
        return NPA_OK;
    uint64_t now;
    npa_status status = npa2_now(ctx, &now);
    if (status != NPA_OK || now > INT64_MAX)
        return status == NPA_OK ? NPA_RANGE : status;
    npa_value fields[] = {npa_int((int64_t)now), npa_int(level), {0}, {0}};
    status = npa_string(category, &fields[2]);
    if (status == NPA_OK)
        status = npa_string(message, &fields[3]);
    npa_value entry;
    if (status == NPA_OK)
        status = npa_list(fields, 4, &entry);
    npa_drop(fields[2]);
    npa_drop(fields[3]);
    if (status != NPA_OK)
        return status;
    size_t index = (log->start + log->count) % log->capacity;
    if (log->count == log->capacity) {
        npa_drop(log->records[index]);
        log->start = (log->start + 1u) % log->capacity;
    } else {
        ++log->count;
    }
    log->records[index] = entry;
    return NPA_OK;
}

npa_status npa2_log_read(nopen_api_ctx_t *ctx, npa_handle h, npa_value *out)
{
    const log_buffer *log = npa2_payload(ctx, h, NPA2_LOG_SLOT);
    if (!log)
        return NPA_DENIED;
    if (!out)
        return NPA_INVALID;
    npa_value *items = log->count ? malloc(log->count * sizeof(*items)) : NULL;
    if (log->count && !items)
        return NPA_NOMEM;
    npa_status status = npa_adopt(NPA_LIST, items, log->count, 2, out);
    if (status != NPA_OK) {
        free(items);
        return status;
    }
    for (size_t i = 0; i < log->count; ++i)
        items[i] = npa_retain(log->records[(log->start + i) % log->capacity]);
    return NPA_OK;
}

static void drop_watch(nopen_api_ctx_t *ctx, void *payload)
{
    (void)ctx;
    free(payload);
}

npa_status npa2_stopwatch(nopen_api_ctx_t *ctx, npa_handle *out)
{
    if (!out)
        return NPA_INVALID;
    uint64_t now;
    npa_status status = npa2_now(ctx, &now);
    if (status != NPA_OK)
        return status;
    uint64_t *start = malloc(sizeof(*start));
    if (!start)
        return NPA_NOMEM;
    *start = now;
    status = npa_insert_owned(ctx, NPA2_WATCH_SLOT, start, drop_watch, out);
    if (status != NPA_OK)
        free(start);
    return status;
}

npa_status npa2_stopwatch_ns(nopen_api_ctx_t *ctx, npa_handle h, uint64_t *out)
{
    const uint64_t *start = npa2_payload(ctx, h, NPA2_WATCH_SLOT);
    if (!start || !out)
        return start ? NPA_INVALID : NPA_DENIED;
    uint64_t now;
    npa_status status = npa2_now(ctx, &now);
    if (status != NPA_OK || now < *start)
        return status == NPA_OK ? NPA_IO : status;
    *out = now - *start;
    return NPA_OK;
}

npa_status npa2_stopwatch_us(nopen_api_ctx_t *ctx, npa_handle h, uint64_t *out)
{
    if (!out)
        return NPA_INVALID;
    uint64_t ns;
    npa_status status = npa2_stopwatch_ns(ctx, h, &ns);
    if (status == NPA_OK)
        *out = ns / 1000u;
    return status;
}

npa_status npa2_stopwatch_reset(nopen_api_ctx_t *ctx, npa_handle h)
{
    uint64_t *start = npa2_payload(ctx, h, NPA2_WATCH_SLOT);
    return start ? npa2_now(ctx, start) : NPA_DENIED;
}
