#ifndef NOPENOS_PERM_H
#define NOPENOS_PERM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* SIPAHI-PERM-001 — Tam Kapsamlı İzin Denetim Motoru, Grup Şablonları
 * ve Gerçek Çekirdek Zorlaması (Linux Landlock LSM + O_APPEND SCM_RIGHTS + seccomp-bpf).
 *
 * Varsayılan Ret (Default-Deny): Açıkça izin verilmeyen her erişim reddedilir.
 * Gizli SYSTEM/TrustedInstaller kilidi ve çakışan kalıtımlı Deny kuralları yoktur.
 * Kaptan (Üs onayıyla) NOPEN_DATA üzerindeki kuralların mutlak sahibidir. */

#define MAGMA_PERM_IPC_VERSION 1u
#define MAGMA_PERM_SOCKET "/run/nopenium/perm"
#define MAGMA_PERM_CAP_READ 0x50524d52u    /* 'PRMR' */
#define MAGMA_PERM_CAP_KAPTAN 0x50524d4bu  /* 'PRMK' (os:us / Kaptan) */

enum {
    PERM_YOK        = 0u,
    PERM_GIR        = 1u << 0, /* gir: hedef alt yola geçiş (üst dizini listeleyemeden) */
    PERM_LISTELE    = 1u << 1, /* listele: dizin içeriğini okuma (readdir) */
    PERM_OKU        = 1u << 2, /* oku: dosya içeriğini okuma */
    PERM_SATIR_EKLE = 1u << 3, /* satir_ekle: mevcut içeriğe dokunmadan yalnızca sona ekleme */
    PERM_DEGISTIR   = 1u << 4, /* degistir: mevcut dosya içeriğini düzenleme ve kısaltma */
    PERM_DIZIN_AC   = 1u << 5, /* dizin_ac: yeni alt klasör oluşturma (mkdir) */
    PERM_DOSYA_AC   = 1u << 6, /* dosya_ac: yeni dosya oluşturma (O_CREAT) */
    PERM_MUDAHALE   = 1u << 7, /* mudahale: silme, yeniden adlandırma ve taşıma */
    PERM_TUMU       = 0xffu
};

enum {
    MAGMA_PERM_NAME = 48,
    MAGMA_PERM_PATH = 256,
    MAGMA_PERM_REASON = 64,
    MAGMA_PERM_MAX_GROUPS = 24,
    MAGMA_PERM_MAX_RULES = 24,
    MAGMA_PERM_MAX_APPS = 32,
    MAGMA_PERM_AUDIT_MAX = 64,
    MAGMA_PERM_REPLY_RULES = 24,
    MAGMA_PERM_REPLY_AUDIT = 16
};

typedef struct {
    char path[MAGMA_PERM_PATH];
    uint32_t mask;
} magma_perm_rule;

typedef struct {
    char name[MAGMA_PERM_NAME];
    uint8_t builtin;
    uint32_t rule_count;
    magma_perm_rule rules[MAGMA_PERM_MAX_RULES];
} magma_perm_group;

typedef struct {
    char name[MAGMA_PERM_NAME];
    char group[MAGMA_PERM_NAME];
    uint32_t override_count;
    magma_perm_rule overrides[MAGMA_PERM_MAX_RULES];
} magma_perm_app;

typedef struct {
    uint64_t timestamp;
    uint32_t requested_mask;
    uint32_t effective_mask;
    int32_t error;
    uid_t uid;
    pid_t pid;
    char app[MAGMA_PERM_NAME];
    char path[MAGMA_PERM_PATH];
    char reason[MAGMA_PERM_REASON];
} magma_perm_audit_entry;

typedef struct {
    char data_root[MAGMA_PERM_PATH];
    uint32_t group_count;
    magma_perm_group groups[MAGMA_PERM_MAX_GROUPS];
    uint32_t app_count;
    magma_perm_app apps[MAGMA_PERM_MAX_APPS];
    uint32_t audit_count;
    uint32_t audit_head;
    magma_perm_audit_entry audit[MAGMA_PERM_AUDIT_MAX];
} magma_perm_store;

typedef struct {
    bool require_landlock;
    bool install_append_seccomp;
    const char *const *extra_readonly_paths;
    size_t extra_readonly_count;
} magma_perm_enforce_opts;

enum magma_perm_op {
    MAGMA_PERM_OP_STATUS = 1,
    MAGMA_PERM_OP_LIST_GROUPS,
    MAGMA_PERM_OP_GET_GROUP_RULES,
    MAGMA_PERM_OP_EVALUATE,
    MAGMA_PERM_OP_GET_AUDIT,
    MAGMA_PERM_OP_GROUP_SET_RULE,
    MAGMA_PERM_OP_GROUP_DELETE,
    MAGMA_PERM_OP_APP_SET_GROUP,
    MAGMA_PERM_OP_APP_SET_OVERRIDE,
    MAGMA_PERM_OP_KAPTAN_RECOVER,
    MAGMA_PERM_OP_OPEN_APPEND_FD
};

typedef struct {
    uint32_t version;
    uint32_t op;
    uint32_t capability;
    uint32_t mask;
    char group[MAGMA_PERM_NAME];
    char app[MAGMA_PERM_NAME];
    char path[MAGMA_PERM_PATH];
} magma_perm_request;

typedef struct {
    char name[MAGMA_PERM_NAME];
    uint8_t builtin;
    uint32_t rule_count;
} magma_perm_group_summary;

typedef struct {
    uint32_t version;
    int32_t error;
    int32_t landlock_abi;
    uint32_t effective_mask;
    uint32_t group_count;
    uint32_t app_count;
    uint32_t rule_count;
    uint32_t audit_count;
    magma_perm_group_summary groups[MAGMA_PERM_MAX_GROUPS];
    magma_perm_rule rules[MAGMA_PERM_REPLY_RULES];
    magma_perm_audit_entry audit[MAGMA_PERM_REPLY_AUDIT];
} magma_perm_reply;

typedef struct {
    uid_t ui_uid;
    pid_t ui_pid;
    int ui_lifetime_pidfd;
    uid_t kaptan_uid;
    pid_t kaptan_pid;
    int kaptan_lifetime_pidfd;
    bool allow_root;
    bool grant_os_us;
} magma_perm_auth;

/* İzin maskesi biçimlendirme / ayrıştırma. */
int magma_perm_format_mask(uint32_t mask, char *out, size_t capacity);
int magma_perm_parse_mask(const char *text, uint32_t *out_mask);

/* İzin deposu, grup şablonları, Kaptan kurtarma ve etkin izin hesabı. */
void magma_perm_store_init(magma_perm_store *store, const char *data_root);
void magma_perm_kaptan_recover(magma_perm_store *store);
int magma_perm_group_upsert(magma_perm_store *store, const char *group_name, bool builtin);
int magma_perm_group_set_rule(magma_perm_store *store, const char *group_name, const char *path, uint32_t mask);
int magma_perm_group_delete(magma_perm_store *store, const char *group_name);
int magma_perm_app_set_group(magma_perm_store *store, const char *app_name, const char *group_name);
int magma_perm_app_set_override(magma_perm_store *store, const char *app_name, const char *path, uint32_t mask);

/* etkin_izin = uygulama_istegi ∩ (grup_izni ∪ uygulama_ozel_onayi). */
uint32_t magma_perm_effective(const magma_perm_store *store, const char *app_name,
                              const char *path, uint32_t requested_mask);
int magma_perm_effective_rules(const magma_perm_store *store, const char *app_name,
                               const magma_perm_rule *requests, size_t request_count,
                               magma_perm_rule *out_rules, size_t capacity, size_t *out_count);

/* Atomik (write + fsync + rename) insan tarafından okunabilir kalıcı saklama. */
int magma_perm_store_save(const magma_perm_store *store, const char *file_path);
int magma_perm_store_load(magma_perm_store *store, const char *file_path);

/* Canlı denetim günlüğü (halka tampon, dinamik bellek ayırma yok). */
void magma_perm_audit_record(magma_perm_store *store, const char *app, const char *path,
                             uint32_t requested_mask, uint32_t effective_mask, int32_t error,
                             uid_t uid, pid_t pid, const char *reason);

/* Çekirdek zorlaması: Linux Landlock LSM + O_APPEND SCM_RIGHTS + seccomp-bpf. */
int magma_perm_landlock_abi(void);
uint64_t magma_perm_landlock_handled(int abi);
uint64_t magma_perm_mask_to_landlock(uint32_t perm_mask, int abi, bool is_dir);
int magma_perm_install_append_seccomp(void);
int magma_perm_open_append_fd(const char *root_dir, const char *relative_path);
int magma_perm_send_fd(int sock, const void *buf, size_t len, int fd);
int magma_perm_recv_fd(int sock, void *buf, size_t len, int *out_fd);
int magma_perm_apply_landlock(const magma_perm_rule *rules, size_t count,
                              const magma_perm_enforce_opts *opts);

/* Yarışsız /run/nopenium/perm IPC (SOCK_SEQPACKET + SO_PEERCRED + SO_PEERPIDFD). */
int magma_perm_server_handle_one(int listen_fd, magma_perm_store *store,
                                 const magma_perm_auth *auth, const char *save_path);
void magma_perm_serve_loop(int listen_fd, int lifetime_fd, magma_perm_store *store,
                           const magma_perm_auth *auth, const char *save_path);
int magma_perm_call_at(const char *socket_path, uid_t expected_server_uid,
                       const magma_perm_request *request, magma_perm_reply *reply, int *out_fd);
int magma_perm_call(const magma_perm_request *request, magma_perm_reply *reply, int *out_fd);

#endif
