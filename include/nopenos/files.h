#ifndef NOPENOS_FILES_H
#define NOPENOS_FILES_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Güvenli dosya gezgini katmanı.
 *
 * Her işlem bir kök dizin tanıtıcısına (root_fd) göre ve bileşen bileşen
 * `openat(O_NOFOLLOW)` ile yürür. `..`, mutlak yol, boş bileşen, kontrol
 * karakteri ve sembolik bağlantılar kesin reddedilir; böylece hiçbir işlem
 * kökün dışına çıkamaz. Dönüş değerleri başarıda >= 0, hatada -errno'dur. */

enum {
    MAGMA_FILES_NAME = 128,   /* tek ad, NUL dâhil */
    MAGMA_FILES_PATH = 512,   /* göreli yol, NUL dâhil */
    MAGMA_FILES_MAX = 256,    /* bir klasörde en çok listelenen öğe */
    MAGMA_FILES_PREVIEW = 2048
};

enum magma_file_kind {
    MAGMA_FILE_OTHER, MAGMA_FILE_FOLDER, MAGMA_FILE_SCRIPT, MAGMA_FILE_DOCUMENT,
    MAGMA_FILE_IMAGE, MAGMA_FILE_AUDIO, MAGMA_FILE_VIDEO
};

typedef struct {
    char name[MAGMA_FILES_NAME];
    char size_text[16], date_text[32];
    uint64_t size;
    int64_t modified;
    uint8_t kind, folder, text;
} magma_file_entry;

extern const char *const magma_files_standard[5];

/* 0: göreli yol güvenli. Boş yol kökü belirtir ve güvenlidir. */
int magma_files_path_check(const char *relative);
/* 0: tek bir geçerli ad (UTF-8, '/', '.', '..', kontrol karakteri yok). */
int magma_files_name_check(const char *name);

/* Kökten başlayarak göreli bir klasörü açar; yeni tanıtıcıyı döndürür. */
int magma_files_open_dir(int root_fd, const char *relative);
/* Standart Türkçe klasörleri ev klasöründe hazırlar. owner == (uid_t)-1 ise sahiplik değişmez. */
int magma_files_prepare_home(int home_fd, uid_t owner, gid_t group);

int magma_files_list(int root_fd, const char *relative, magma_file_entry *entries, size_t capacity, size_t *count);
int magma_files_make_dir(int root_fd, const char *relative, const char *name);
/* Dosyayı veya boş klasörü siler. Boş olmayan klasör -ENOTEMPTY ile reddedilir. */
int magma_files_remove(int root_fd, const char *relative, const char *name);
int magma_files_rename(int root_fd, const char *relative, const char *name, const char *replacement);
/* Güvenli kısa metin önizlemesi; geçerli UTF-8 olmayan veya ikili dosyayı -EILSEQ ile reddeder. */
int magma_files_preview(int root_fd, const char *relative, const char *name, char *out, size_t capacity);

const char *magma_files_kind_name(unsigned kind);

#endif
