#ifndef NOPEN_OS_API1_H
#define NOPEN_OS_API1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NOPEN_OS_API_VERSION 1u
#define NPA_MAX_BYTES (16u * 1024u * 1024u)
#define NPA_MAX_ITEMS (1024u * 1024u)
#define NPA_MAX_DEPTH 64u

typedef struct nopen_api_ctx nopen_api_ctx_t;
typedef struct npa_node npa_node;
typedef uint64_t npa_handle;
typedef struct { const char *data; size_t len; } npa_span;
typedef struct { char *data; size_t len; } npa_buf;
#define NPA_LITERAL(s) ((npa_span){(s), sizeof(s) - 1u})

typedef enum {
    NPA_OK, NPA_INVALID, NPA_RANGE, NPA_NOMEM, NPA_DENIED, NPA_NOT_FOUND,
    NPA_IO, NPA_CANCELLED, NPA_LIMIT, NPA_EMPTY
} npa_status;

typedef enum { NPA_NULL, NPA_BOOL, NPA_INT, NPA_REAL, NPA_TEXT, NPA_LIST, NPA_OBJECT } npa_tag;
typedef struct {
    npa_tag tag;
    union { bool boolean; int64_t integer; double real; npa_node *node; } as;
} npa_value;

typedef enum { NPA_CONSOLE = 1, NPA_ASSETS, NPA_SAVE, NPA_NETWORK } npa_service;
typedef enum { NPA_FILE_READ, NPA_FILE_WRITE, NPA_FILE_EXISTS, NPA_FILE_DELETE, NPA_FILE_LIST } npa_file_op;

/*
 * Host callbacks run on the context's owner thread. I/O callbacks receive the context
 * so they can poll npa_cancelled while waiting. Buffers returned by callbacks use
 * malloc and transfer ownership on success. A failed callback leaves outputs empty.
 * FILE_LIST returns a list of UTF-8 string values. File paths use slash-separated
 * validated relative components. The host must pin its roots and reject links.
 */
typedef struct {
    void *user;
    const char *platform;
    npa_status (*authorize)(void *, npa_service);
    npa_status (*terminal_write)(void *, nopen_api_ctx_t *, npa_span);
    npa_status (*terminal_read)(void *, nopen_api_ctx_t *, size_t limit, npa_buf *);
    npa_status (*terminal_clear)(void *, nopen_api_ctx_t *);
    npa_status (*monotonic_us)(void *, uint64_t *);
    npa_status (*unix_us)(void *, int64_t *);
    npa_status (*sleep_us)(void *, nopen_api_ctx_t *, uint32_t);
    npa_status (*file)(void *, nopen_api_ctx_t *, npa_service, npa_file_op,
                       npa_span path, npa_span input, npa_buf *, npa_value *);
} npa_host;

/* Only cancel is safe from another thread. The host and arguments outlive the context. */
nopen_api_ctx_t *npa_create(const npa_host *host, size_t argc, const char *const *argv, uint64_t seed);
void npa_destroy(nopen_api_ctx_t *ctx);
void npa_cancel(nopen_api_ctx_t *ctx);
bool npa_cancelled(const nopen_api_ctx_t *ctx);
void npa_buf_free(npa_buf *buf);
npa_status npa_open(nopen_api_ctx_t *ctx, npa_service service, npa_handle *out);
npa_status npa_close(nopen_api_ctx_t *ctx, npa_handle handle);

npa_value npa_bool(bool x);
npa_value npa_int(int64_t x);
npa_value npa_real(double x);
npa_value npa_retain(npa_value x);
void npa_drop(npa_value x);
npa_status npa_string(npa_span text, npa_value *out);
npa_span npa_string_view(npa_value x);
npa_status npa_list(const npa_value *items, size_t count, npa_value *out);
size_t npa_count(npa_value x);
/* Views are borrowed while the owning value remains alive. */
npa_status npa_at(npa_value x, size_t index, npa_value *out);
npa_status npa_member(npa_value x, npa_span key, npa_value *out);
npa_status npa_member_at(npa_value x, size_t index, npa_span *key, npa_value *out);

#include "nopen_system_api1.h"
#include "nopen_text_api1.h"
#include "nopen_collection_api1.h"
#include "nopen_math_api1.h"
#include "nopen_time_api1.h"
#include "nopen_file_api1.h"
#include "nopen_json_api1.h"
#include "nopen_encoding_api1.h"

#endif
