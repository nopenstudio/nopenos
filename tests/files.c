#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/files.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned open_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    assert(dir != NULL);
    unsigned count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)))
        if (entry->d_name[0] != '.')
            ++count;
    closedir(dir);
    return count;
}

static void write_file(int dir, const char *name, const char *text)
{
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(fd >= 0);
    assert(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    close(fd);
}

static int escape(int root, const char *path)
{
    int result = magma_files_open_dir(root, path);
    return result == -ELOOP || result == -ENOTDIR;
}

static int find(const magma_file_entry *entries, size_t count, const char *name)
{
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(entries[i].name, name))
            return (int)i;
    return -1;
}

int main(void)
{
    unsigned fds_before = open_fds();
    char base[] = "/tmp/nopen-files-XXXXXX";
    assert(mkdtemp(base));
    char path[256];
    snprintf(path, sizeof(path), "%s/kök", base);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/kök/lost+found", base);
    assert(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/dışarıda", base);
    assert(mkdir(path, 0700) == 0);
    int outside = open(path, O_RDONLY | O_DIRECTORY);
    assert(outside >= 0);
    write_file(outside, "gizli.txt", "dışarıdaki sır");
    snprintf(path, sizeof(path), "%s/kök", base);
    int root = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(root >= 0);

    /* Standart klasörler ve örnek içerik. */
    assert(magma_files_prepare_home(root, (uid_t)-1, (gid_t)-1) == 0);
    assert(magma_files_prepare_home(root, (uid_t)-1, (gid_t)-1) == 0);
    for (unsigned i = 0; i < 5; ++i) {
        struct stat info;
        assert(fstatat(root, magma_files_standard[i], &info, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(info.st_mode));
    }
    int docs = openat(root, "Belgeler", O_RDONLY | O_DIRECTORY);
    assert(docs >= 0);
    write_file(docs, "merhaba.ns", "\"Merhaba Dünya\" >> yaz.\n");
    write_file(docs, "notlar.txt", "ğüşıİöç\nikinci satır\n");
    write_file(docs, "ikili.json", "a\001b");
    write_file(docs, "resim.png", "PNG");
    assert(mkdirat(docs, "Projeler", 0700) == 0);
    close(docs);

    /* Olumsuz: yol kaçışı denemeleri. */
    static const char *const bad_paths[] = {"..", "../dışarıda", "Belgeler/../../dışarıda", "/etc", "/dışarıda",
                                            "Belgeler//Projeler", "Belgeler/", "./Belgeler", "Belgeler/.", "a\nb"};
    for (unsigned i = 0; i < sizeof(bad_paths) / sizeof(*bad_paths); ++i) {
        assert(magma_files_path_check(bad_paths[i]) < 0);
        int fd = magma_files_open_dir(root, bad_paths[i]);
        assert(fd < 0);
        magma_file_entry listed[4];
        size_t count = 99;
        assert(magma_files_list(root, bad_paths[i], listed, 4, &count) < 0 && count == 0);
    }
    static const char *const bad_names[] = {"", ".", "..", "a/b", "../x", "/x", "x\n", "\xff\xfe"};
    for (unsigned i = 0; i < sizeof(bad_names) / sizeof(*bad_names); ++i) {
        assert(magma_files_name_check(bad_names[i]) < 0);
        assert(magma_files_make_dir(root, "Belgeler", bad_names[i]) < 0);
        assert(magma_files_remove(root, "Belgeler", bad_names[i]) < 0);
        assert(magma_files_rename(root, "Belgeler", "notlar.txt", bad_names[i]) < 0);
    }
    char long_name[200];
    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = 0;
    assert(magma_files_name_check(long_name) < 0);

    /* Olumsuz: kök dışına işaret eden sembolik bağlantılar. */
    assert(symlinkat("../dışarıda", root, "kaçış") == 0);
    assert(symlinkat("../../dışarıda/gizli.txt", root, "gizli bağ") == 0);
    snprintf(path, sizeof(path), "%s/dışarıda", base);
    assert(symlinkat(path, root, "mutlak bağ") == 0);
    docs = openat(root, "Belgeler", O_RDONLY | O_DIRECTORY);
    assert(symlinkat("../../dışarıda", docs, "iç kaçış") == 0);
    assert(symlinkat("../../dışarıda/gizli.txt", docs, "dosya kaçışı") == 0);
    close(docs);
    assert(escape(root, "kaçış"));
    assert(escape(root, "mutlak bağ"));
    assert(escape(root, "Belgeler/iç kaçış"));
    assert(magma_files_open_dir(root, "kaçış/x") < 0);
    char text[MAGMA_FILES_PREVIEW];
    assert(magma_files_preview(root, "", "gizli bağ", text, sizeof(text)) < 0 && !text[0]);
    assert(magma_files_preview(root, "Belgeler", "dosya kaçışı", text, sizeof(text)) < 0 && !text[0]);
    assert(magma_files_preview(root, "kaçış", "gizli.txt", text, sizeof(text)) < 0 && !text[0]);

    /* Listeleme: önce klasörler, sonra ad sırası; sembolik bağlar gizlenir. */
    magma_file_entry entries[MAGMA_FILES_MAX];
    size_t count = 0;
    assert(magma_files_list(root, "Belgeler", entries, MAGMA_FILES_MAX, &count) == 0);
    assert(count == 5 && find(entries, count, "iç kaçış") < 0 && find(entries, count, "dosya kaçışı") < 0);
    assert(entries[0].folder && !strcmp(entries[0].name, "Projeler"));
    int script = find(entries, count, "merhaba.ns"), image = find(entries, count, "resim.png");
    assert(script > 0 && entries[script].kind == MAGMA_FILE_SCRIPT && entries[script].text);
    assert(image > 0 && entries[image].kind == MAGMA_FILE_IMAGE && !entries[image].text);
    assert(entries[script].size == 25 && entries[script].date_text[0]);
    assert(magma_files_list(root, "", entries, MAGMA_FILES_MAX, &count) == 0 && find(entries, count, "kaçış") < 0 &&
           find(entries, count, "lost+found") < 0);

    /* Önizleme: UTF-8 metin geçer, ikili içerik reddedilir. */
    int length = magma_files_preview(root, "Belgeler", "notlar.txt", text, sizeof(text));
    assert(length > 0 && !strncmp(text, "ğüşıİöç", 14));
    assert(magma_files_preview(root, "Belgeler", "ikili.json", text, sizeof(text)) == -EILSEQ && !text[0]);
    char tiny[11];
    assert(magma_files_preview(root, "Belgeler", "notlar.txt", tiny, sizeof(tiny)) > 0);
    assert(magma_files_preview(root, "Belgeler", "Projeler", text, sizeof(text)) < 0);

    /* Gerçek klasör oluşturma, yeniden adlandırma ve silme. */
    assert(magma_files_make_dir(root, "Belgeler", "Yeni Klasör") == 0);
    assert(magma_files_make_dir(root, "Belgeler", "Yeni Klasör") == -EEXIST);
    assert(magma_files_rename(root, "Belgeler", "Yeni Klasör", "Çalışma") == 0);
    assert(magma_files_rename(root, "Belgeler", "Çalışma", "Projeler") == -EEXIST);
    int work = openat(root, "Belgeler/Çalışma", O_RDONLY | O_DIRECTORY);
    assert(work >= 0);
    write_file(work, "x.txt", "x");
    close(work);
    assert(magma_files_remove(root, "Belgeler", "Çalışma") == -ENOTEMPTY);
    assert(magma_files_remove(root, "Belgeler/Çalışma", "x.txt") == 0);
    assert(magma_files_remove(root, "Belgeler", "Çalışma") == 0);
    assert(magma_files_remove(root, "Belgeler", "Çalışma") == -ENOENT);
    /* Sembolik bağ silme/yeniden adlandırma reddedilir, hedef dokunulmaz. */
    assert(magma_files_remove(root, "Belgeler", "iç kaçış") == -EPERM);
    assert(magma_files_rename(root, "Belgeler", "iç kaçış", "yeni bağ") == -EPERM);
    struct stat info;
    assert(fstatat(outside, "gizli.txt", &info, 0) == 0);

    close(root);
    close(outside);
    unsigned fds_after = open_fds();
    assert(fds_before == fds_after);
    printf("PASS files: path traversal, absolute path and symlink escape rejected; folder create/rename/delete verified (fds_before=%u fds_after=%u)\n",
           fds_before, fds_after);
    snprintf(path, sizeof(path), "rm -rf '%s'", base);
    return system(path) ? 1 : 0;
}
