#define _POSIX_C_SOURCE 200809L
#include "nopen_host_api1.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define OK(expr) assert((expr) == NPA_OK)

static void fixture(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");
    assert(file);
    assert(fwrite(text, 1, strlen(text), file) == strlen(text));
    assert(fclose(file) == 0);
}

typedef struct { nopen_api_ctx_t *ctx; npa_handle save; char character; } writer;
static void *write_atomic(void *user)
{
    writer *job = user;
    char text[65536];
    memset(text, job->character, sizeof(text));
    for (int i = 0; i < 16; ++i)
        OK(npa_file_write(job->ctx, job->save, NPA_LITERAL("sub/concurrent"), (npa_span){text, sizeof(text)}));
    return NULL;
}

void test_files(void)
{
    char root[] = "./.api1-test-XXXXXX";
    assert(mkdtemp(root));
    char assets[256], saves[256], nested[256], asset[256], outside[256], link_name[256], link_dir[256];
    char hardlink[256], fifo[256], result[256], concurrent[256];
    assert(snprintf(assets, sizeof(assets), "%s/assets", root) > 0);
    assert(snprintf(saves, sizeof(saves), "%s/save", root) > 0);
    assert(snprintf(nested, sizeof(nested), "%s/save/sub", root) > 0);
    assert(snprintf(asset, sizeof(asset), "%s/assets/a", root) > 0);
    assert(snprintf(outside, sizeof(outside), "%s/outside", root) > 0);
    assert(snprintf(link_name, sizeof(link_name), "%s/save/link", root) > 0);
    assert(snprintf(link_dir, sizeof(link_dir), "%s/save/dirlink", root) > 0);
    assert(snprintf(hardlink, sizeof(hardlink), "%s/save/hard", root) > 0);
    assert(snprintf(fifo, sizeof(fifo), "%s/save/fifo", root) > 0);
    assert(snprintf(result, sizeof(result), "%s/save/sub/out", root) > 0);
    assert(snprintf(concurrent, sizeof(concurrent), "%s/save/sub/concurrent", root) > 0);
    assert(mkdir(assets, 0700) == 0 && mkdir(saves, 0700) == 0 && mkdir(nested, 0700) == 0);
    fixture(asset, "sample");
    fixture(outside, "private");
    assert(symlink("../outside", link_name) == 0);
    assert(symlink("../assets", link_dir) == 0);
    assert(link(outside, hardlink) == 0);
    assert(mkfifo(fifo, 0600) == 0);

    npa_host host, second;
    npa_system_host *system, *system2;
    OK(npa_system_host_create(assets, saves, false, &system, &host));
    assert(npa_system_host_create(link_dir, NULL, false, &system2, &second) == NPA_DENIED);
    OK(npa_system_host_create(assets, saves, false, &system2, &second));
    nopen_api_ctx_t *ctx = npa_create(&host, 0, NULL, 0), *ctx2 = npa_create(&second, 0, NULL, 1);
    assert(ctx && ctx2);
    npa_handle a, s, s2;
    OK(npa_open(ctx, NPA_ASSETS, &a));
    OK(npa_open(ctx, NPA_SAVE, &s));
    OK(npa_open(ctx2, NPA_SAVE, &s2));
    npa_buf bytes = {0};
    OK(npa_file_read(ctx, a, NPA_LITERAL("a"), &bytes));
    assert(bytes.len == 6 && !memcmp(bytes.data, "sample", 6));
    npa_buf_free(&bytes);
    assert(npa_file_write(ctx, a, NPA_LITERAL("a"), NPA_LITERAL("no")) == NPA_DENIED);
    const npa_span invalid[] = {NPA_LITERAL("/outside"), NPA_LITERAL("../outside"),
        NPA_LITERAL("sub/../out"), NPA_LITERAL("C:/tmp"), NPA_LITERAL("C:\\tmp"),
        NPA_LITERAL("sub//out"), NPA_LITERAL("name:stream"), NPA_LITERAL("sub/.. "),
        NPA_LITERAL("NUL.txt"), NPA_LITERAL("LPT².txt"), NPA_LITERAL("a\0b")};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        assert(npa_file_read(ctx, s, invalid[i], &bytes) == NPA_DENIED);
    const npa_span blocked[] = {NPA_LITERAL("link"), NPA_LITERAL("dirlink/a"), NPA_LITERAL("hard"), NPA_LITERAL("fifo")};
    for (size_t i = 0; i < sizeof(blocked) / sizeof(*blocked); ++i)
        assert(npa_file_read(ctx, s, blocked[i], &bytes) == NPA_DENIED);
    assert(npa_file_delete(ctx, s, NPA_LITERAL("link")) == NPA_DENIED);
    assert(npa_file_write(ctx, s, NPA_LITERAL("link"), NPA_LITERAL("no")) == NPA_DENIED);
    OK(npa_path_join(NPA_LITERAL("sub"), NPA_LITERAL("out"), &bytes));
    assert(bytes.len == 7 && !strcmp(bytes.data, "sub/out"));
    npa_buf_free(&bytes);
    OK(npa_file_write(ctx, s, NPA_LITERAL("sub/out"), NPA_LITERAL("first")));
    OK(npa_file_write(ctx, s, NPA_LITERAL("sub/out"), NPA_LITERAL("next\0data")));
    OK(npa_file_read(ctx, s, NPA_LITERAL("sub/out"), &bytes));
    assert(bytes.len == 9 && !memcmp(bytes.data, "next\0data", 9));
    npa_buf_free(&bytes);

    writer job1 = {ctx, s, 'a'}, job2 = {ctx2, s2, 'b'};
    pthread_t one, two;
    assert(pthread_create(&one, NULL, write_atomic, &job1) == 0);
    assert(pthread_create(&two, NULL, write_atomic, &job2) == 0);
    assert(pthread_join(one, NULL) == 0 && pthread_join(two, NULL) == 0);
    OK(npa_file_read(ctx, s, NPA_LITERAL("sub/concurrent"), &bytes));
    assert(bytes.len == 65536);
    for (size_t i = 0; i < bytes.len; ++i)
        assert(bytes.data[i] == bytes.data[0]);
    npa_buf_free(&bytes);
    npa_value files;
    OK(npa_file_list(ctx, s, NPA_LITERAL(""), &files));
    assert(npa_count(files) == 1);
    npa_drop(files);
    OK(npa_file_list(ctx, s, NPA_LITERAL("sub"), &files));
    assert(npa_count(files) == 2);
    npa_drop(files);
    bool found;
    OK(npa_file_exists(ctx, s, NPA_LITERAL("sub/out"), &found));
    assert(found);
    OK(npa_file_delete(ctx, s, NPA_LITERAL("sub/out")));
    OK(npa_file_exists(ctx, s, NPA_LITERAL("sub/out"), &found));
    assert(!found);
    npa_cancel(ctx);
    assert(npa_file_write(ctx, s, NPA_LITERAL("sub/out"), NPA_LITERAL("no")) == NPA_CANCELLED);
    npa_destroy(ctx2);
    npa_destroy(ctx);
    npa_system_host_destroy(system2);
    npa_system_host_destroy(system);
    assert(unlink(concurrent) == 0 && unlink(fifo) == 0 && unlink(hardlink) == 0);
    assert(unlink(link_name) == 0 && unlink(link_dir) == 0 && unlink(asset) == 0 && unlink(outside) == 0);
    assert(rmdir(nested) == 0 && rmdir(saves) == 0 && rmdir(assets) == 0 && rmdir(root) == 0);
    puts("Dosya/Yol PASS (11 invalid paths, symlinks/hardlink/FIFO, 32 concurrent atomic writes, cancellation)");
}
