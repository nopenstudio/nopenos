#ifndef NOPENOS_SIPAHI_H
#define NOPENOS_SIPAHI_H

#include "nopenos/perm.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* SIPAHI-002-CORE — Bekçi Çekirdek Gözetmeni, Çift Kilitli X25519 Kasa,
 * İleri-Güvenli Hash Zincirli Denetim Günlüğü, Baypas Edilemeyen Çocuk Ağ
 * Filtresi ve Magma IPC Sözleşmesi (4 Sekmeli Ebeveyn Denetim Masası için).
 *
 * Tüm ayrıcalıklı çağrılar SOCK_SEQPACKET + SO_PEERCRED + SO_PEERPIDFD +
 * MAGMA_PERM_CAP_KAPTAN ile doğrulanır. Mühürlü 20/273 çekirdek SDK
 * manifestini değiştirmez. */

#define SIPAHI_IPC_VERSION 1u
#define SIPAHI_IPC_SOCKET "/run/nopenium/sipahi"

#define SIPAHI_CAP_READ   0x53504852u /* 'SPHR' - Ebeveyn UI salt-okuma */
#define SIPAHI_CAP_KAPTAN MAGMA_PERM_CAP_KAPTAN /* 'PRMK' - Kaptan/Ebeveyn yönetim */
#define SIPAHI_CAP_BEKCI  0x53504842u /* 'SPHB' - Yalnız Bekçi mühürleme kanalı */

enum {
    SIPAHI_KEY_BYTES         = 32,
    SIPAHI_NONCE_BYTES       = 12,
    SIPAHI_TAG_BYTES         = 16,
    SIPAHI_HASH_BYTES        = 32,
    SIPAHI_SALT_BYTES        = 16,
    SIPAHI_PIN_MAX           = 64,
    SIPAHI_NAME_MAX          = 64,
    SIPAHI_DOMAIN_MAX        = 128,
    SIPAHI_DETAIL_MAX        = 128,
    SIPAHI_PATH_MAX          = 256,
    SIPAHI_MAX_DENIED_APPS   = 32,
    SIPAHI_MAX_ALLOWED_DOMAINS = 64,
    SIPAHI_MAX_IP_LEASES     = 128,
    SIPAHI_MAX_VAULT_RECORDS = 64,
    SIPAHI_MAX_VAULT_PAYLOAD = 2048,
    SIPAHI_AUDIT_RING_MAX    = 128,
    SIPAHI_REPLY_AUDIT_MAX   = 16,
    SIPAHI_REPLY_DOMAINS_MAX = 32,
    SIPAHI_NFT_TEXT_MAX      = 4096
};

/* ---- 1. Bekçi Çekirdek Gözetmeni: Odalar, Süre/Uyku ve cgroup.freeze ------- */

enum sipahi_room_bit {
    SIPAHI_ROOM_NONE      = 0u,
    SIPAHI_ROOM_WINDOWS   = 1u << 0, /* Windows uyumluluk odası */
    SIPAHI_ROOM_ANDROID   = 1u << 1, /* Android uyumluluk odası */
    SIPAHI_ROOM_NOPEN_APP = 1u << 2, /* .app NopenScript uygulamaları */
    SIPAHI_ROOM_BROWSER   = 1u << 3, /* Web tarayıcı odası */
    SIPAHI_ROOM_CUSTOM    = 1u << 4, /* Diğer kullanıcı odaları */
    SIPAHI_ROOM_ALL       = 0x1fu
};

enum sipahi_freeze_reason {
    SIPAHI_FREEZE_NONE   = 0u,
    SIPAHI_FREEZE_QUOTA  = 1u, /* Günlük süre kotası doldu */
    SIPAHI_FREEZE_SLEEP  = 2u, /* Uyku saati etkin */
    SIPAHI_FREEZE_MANUAL = 3u  /* Ebeveyn tarafından elle donduruldu */
};

typedef struct {
    uid_t child_uid;
    uint32_t daily_limit_sec;      /* 0 = sınırsız */
    uint32_t used_today_sec;
    uint32_t extension_sec;        /* Doğrulanmış PIN ile eklenen süre (+15 dk vb.) */
    uint8_t sleep_enabled;
    uint16_t sleep_start_min;      /* 0..1439 (gece yarısından dakika) */
    uint16_t sleep_end_min;        /* 0..1439 (gece yarısı aşımı destekli) */
    uint64_t sleep_override_until; /* PIN ile geçici uyku ertelemesi (epoch sn) */
    uint8_t frozen;                /* 1 = cgroup.freeze=1 etkin (süreç öldürülmez) */
    uint32_t freeze_reason;        /* enum sipahi_freeze_reason */
    uint8_t manual_freeze;
} sipahi_time_policy;

typedef struct {
    uint32_t allowed_rooms; /* enum sipahi_room_bit maskesi */
    uint32_t denied_app_count;
    char denied_apps[SIPAHI_MAX_DENIED_APPS][SIPAHI_NAME_MAX];
} sipahi_launch_policy;

/* ---- 2. Çift Kilitli Yerel Kasa (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) -- */

#define SIPAHI_VAULT_MAGIC 0x53505631u /* 'SPV1' */
#define SIPAHI_VAULT_VERSION 1u
#define SIPAHI_VAULT_UNCHANGED 1 /* 0 FPS uyumu: değişmeyen kare atlandı */

enum sipahi_vault_kind {
    SIPAHI_VAULT_FRAME = 1u,
    SIPAHI_VAULT_EVENT = 2u
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t seq;
    uint64_t timestamp;
    uint32_t kind;
    uint32_t child_uid;
    uint8_t eph_pubkey[SIPAHI_KEY_BYTES];
    uint32_t payload_len;
    uint8_t ciphertext[SIPAHI_MAX_VAULT_PAYLOAD + SIPAHI_TAG_BYTES];
} sipahi_vault_record;

typedef struct {
    uint64_t seq;
    uint64_t timestamp;
    uint32_t kind;
    uint32_t child_uid;
    uint32_t payload_len;
    uint8_t eph_pubkey[SIPAHI_KEY_BYTES];
} sipahi_vault_summary;

/* Bekçi süreci YALNIZCA parent_pubkey tutar; parent_privkey asla Bekçi'de yoktur. */
typedef struct {
    uid_t child_uid;
    uid_t parent_uid;
    uint8_t parent_pubkey[SIPAHI_KEY_BYTES];
    uint8_t has_pubkey;
    uint8_t has_last_frame;
    uint8_t last_frame_hash[SIPAHI_HASH_BYTES];
    uint64_t next_seq;
    uint32_t record_count;
    uint32_t record_head;
    sipahi_vault_record records[SIPAHI_MAX_VAULT_RECORDS];
} sipahi_vault_writer;

/* İleri-güvenli hash zincirli ve hız sınırlı denetim günlüğü. */
enum sipahi_audit_category {
    SIPAHI_AUDIT_LAUNCH_DENY = 1u,
    SIPAHI_AUDIT_TIME_FREEZE = 2u,
    SIPAHI_AUDIT_TIME_THAW   = 3u,
    SIPAHI_AUDIT_NET_DROP    = 4u,
    SIPAHI_AUDIT_VAULT_DENY  = 5u,
    SIPAHI_AUDIT_PIN_FAIL    = 6u,
    SIPAHI_AUDIT_PIN_LOCKOUT = 7u,
    SIPAHI_AUDIT_IPC_DENY    = 8u,
    SIPAHI_AUDIT_DEVMODE     = 9u
};

typedef struct {
    uint64_t seq;
    uint64_t timestamp;
    uint32_t category;
    int32_t error;
    uid_t uid;
    pid_t pid;
    char actor[SIPAHI_NAME_MAX];
    char target[SIPAHI_DOMAIN_MAX];
    char detail[SIPAHI_DETAIL_MAX];
    uint8_t prev_hash[SIPAHI_HASH_BYTES];
    uint8_t entry_hash[SIPAHI_HASH_BYTES];
    uint8_t forward_mac[SIPAHI_HASH_BYTES];
} sipahi_audit_entry;

typedef struct {
    uint64_t next_seq;
    uint8_t head_hash[SIPAHI_HASH_BYTES];
    uint8_t ratchet_key[SIPAHI_KEY_BYTES]; /* Her kayıtta tek yönlü ilerler, eski anahtar silinir */
    uint8_t has_ratchet;
    uint32_t max_per_window;
    uint32_t window_sec;
    uint64_t window_start;
    uint32_t window_count;
    uint64_t dropped_rate_limited;
    uint32_t count;
    uint32_t head;
    sipahi_audit_entry entries[SIPAHI_AUDIT_RING_MAX];
} sipahi_audit_log;

/* ---- 3. Baypas Edilemeyen Çocuk Ağ Filtresi (Default-Deny + nftables) ------ */

#define SIPAHI_NET_MIN_TTL_SEC 30u
#define SIPAHI_NET_MAX_TTL_SEC 300u

enum sipahi_net_proto {
    SIPAHI_PROTO_TCP = 6u,
    SIPAHI_PROTO_UDP = 17u
};

enum sipahi_net_verdict {
    SIPAHI_NET_ALLOW            = 0,
    SIPAHI_NET_DROP_DEFAULT     = -1,
    SIPAHI_NET_DROP_DOT         = -2, /* TCP/UDP 853 */
    SIPAHI_NET_DROP_QUIC        = -3, /* İzinsiz UDP 443 */
    SIPAHI_NET_DROP_DOH         = -4, /* Bilinen DoH uç noktası */
    SIPAHI_NET_DROP_RAW_IP      = -5, /* Magma DNS dışı ham IP */
    SIPAHI_NET_DROP_TTL_EXPIRED = -6  /* Kısa TTL süresi dolmuş IP */
};

typedef struct {
    char domain[SIPAHI_DOMAIN_MAX];
    uint32_t ttl_sec;
    uint8_t enabled;
} sipahi_domain_rule;

typedef struct {
    uint8_t family; /* AF_INET veya AF_INET6 */
    uint8_t addr[16];
    uint32_t domain_idx;
    uint64_t expires_at;
} sipahi_ip_lease;

typedef struct {
    uid_t child_uid;
    uint8_t default_deny;
    uint8_t block_dot;
    uint8_t block_quic;
    uint8_t block_doh;
    uint32_t dns_proxy_v4; /* Ağ bayt sırası (varsayılan 127.0.0.53) */
    uint32_t domain_count;
    sipahi_domain_rule domains[SIPAHI_MAX_ALLOWED_DOMAINS];
    uint32_t lease_count;
    sipahi_ip_lease leases[SIPAHI_MAX_IP_LEASES];
} sipahi_net_policy;

/* ---- 4. PIN Hız Sınırlama, Geliştirici Modu ve Magma IPC Sözleşmesi -------- */

#define SIPAHI_PIN_ARGON2_MEM_KIB 4096u
#define SIPAHI_PIN_ARGON2_TIME    3u
#define SIPAHI_PIN_FREE_TRIES     3u

typedef struct {
    uint8_t configured;
    uint8_t salt[SIPAHI_SALT_BYTES];
    uint8_t hash[SIPAHI_HASH_BYTES];
    uint32_t memory_kib;
    uint32_t iterations;
    uint32_t failed_attempts;
    uint64_t locked_until;
} sipahi_pin_state;

typedef struct {
    sipahi_time_policy time_policy;
    sipahi_launch_policy launch_policy;
    sipahi_net_policy net_policy;
    sipahi_vault_writer vault;
    sipahi_audit_log audit;
    sipahi_pin_state pin;
    uint8_t dev_mode; /* Uçucu: yeniden başlatmada KESİNLİKLE false başlar */
    char cgroup_root[SIPAHI_PATH_MAX];
    char state_path[SIPAHI_PATH_MAX];
    char audit_path[SIPAHI_PATH_MAX];
} sipahi_broker_state;

typedef struct {
    uid_t parent_uid;
    pid_t parent_pid;
    int parent_lifetime_pidfd;
    uid_t bekci_uid;
    pid_t bekci_pid;
    int bekci_lifetime_pidfd;
    uid_t child_uid;
    bool allow_root;
} sipahi_ipc_auth;

enum sipahi_ipc_op {
    SIPAHI_OP_STATUS = 1,
    /* Sekme 1: Süre & Uyku */
    SIPAHI_OP_TIME_GET,
    SIPAHI_OP_TIME_SET,
    SIPAHI_OP_TIME_EXTEND,
    SIPAHI_OP_TIME_TICK,
    /* Sekme 2: Odalar & Uygulamalar */
    SIPAHI_OP_LAUNCH_GET,
    SIPAHI_OP_LAUNCH_SET,
    SIPAHI_OP_LAUNCH_CHECK,
    /* Sekme 3: Ağ & Site Filtresi */
    SIPAHI_OP_NET_GET,
    SIPAHI_OP_NET_ALLOW_DOMAIN,
    SIPAHI_OP_NET_REMOVE_DOMAIN,
    SIPAHI_OP_NET_RECORD_DNS,
    SIPAHI_OP_NET_EVAL,
    SIPAHI_OP_NET_RENDER_NFT,
    /* Sekme 4: Kasa & Günlük */
    SIPAHI_OP_VAULT_SET_PUBKEY,
    SIPAHI_OP_VAULT_SUBMIT,
    SIPAHI_OP_VAULT_LIST,
    SIPAHI_OP_AUDIT_GET,
    SIPAHI_OP_AUDIT_VERIFY,
    /* Ebeveyn PIN & Geliştirici Modu */
    SIPAHI_OP_PIN_SET,
    SIPAHI_OP_PIN_VERIFY,
    SIPAHI_OP_DEVMODE_GET,
    SIPAHI_OP_DEVMODE_SET
};

typedef struct {
    uint32_t version;
    uint32_t op;
    uint32_t capability;
    uint32_t flags;
    uint64_t now_sec;
    /* Süre & Uyku parametreleri */
    uint32_t daily_limit_sec;
    uint32_t used_today_sec;
    uint32_t extend_sec;
    uint16_t sleep_start_min;
    uint16_t sleep_end_min;
    uint16_t current_minute;
    uint8_t sleep_enabled;
    uint8_t manual_freeze;
    /* Oda & Uygulama parametreleri */
    uint32_t room_mask;
    char app_name[SIPAHI_NAME_MAX];
    /* Ağ & DNS parametreleri */
    char domain[SIPAHI_DOMAIN_MAX];
    uint32_t ttl_sec;
    uint8_t ip_family;
    uint8_t ip_addr[16];
    uint16_t dst_port;
    uint8_t proto;
    uid_t target_uid;
    /* Kasa parametreleri */
    uint32_t vault_kind;
    uint8_t pubkey[SIPAHI_KEY_BYTES];
    uint32_t payload_len;
    uint8_t payload[SIPAHI_MAX_VAULT_PAYLOAD];
    /* PIN & Geliştirici Modu parametreleri (sunucu giriş/çıkışta sıfırlar) */
    uint32_t pin_len;
    char pin[SIPAHI_PIN_MAX];
    uint32_t new_pin_len;
    char new_pin[SIPAHI_PIN_MAX];
    uint8_t dev_mode_enable;
} sipahi_ipc_request;

typedef struct {
    uint32_t version;
    int32_t error;
    uint32_t retry_after_sec;
    uint32_t failed_attempts;
    uint8_t pin_configured;
    uint8_t dev_mode;
    uint8_t chain_valid;
    int32_t net_verdict;
    sipahi_time_policy time_policy;
    sipahi_launch_policy launch_policy;
    uint32_t domain_count;
    sipahi_domain_rule domains[SIPAHI_REPLY_DOMAINS_MAX];
    uint32_t lease_count;
    uint32_t vault_count;
    uint64_t vault_last_seq;
    sipahi_vault_summary vault_items[SIPAHI_REPLY_AUDIT_MAX];
    uint32_t audit_count;
    uint64_t audit_dropped;
    sipahi_audit_entry audit[SIPAHI_REPLY_AUDIT_MAX];
    uint32_t nft_len;
    char nft_text[SIPAHI_NFT_TEXT_MAX];
} sipahi_ipc_reply;

/* ---- Kripto Primitifleri (Saf C11: X25519, HKDF-SHA256, ChaCha20-Poly1305, Argon2id) ---- */

void sipahi_secure_zero(void *ptr, size_t len);
bool sipahi_ct_equal(const void *a, const void *b, size_t len);
int sipahi_random_bytes(uint8_t *out, size_t len);

void sipahi_sha256(const uint8_t *data, size_t len, uint8_t out[SIPAHI_HASH_BYTES]);
void sipahi_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len,
                        uint8_t out[SIPAHI_HASH_BYTES]);
int sipahi_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len);

/* RFC 7748 X25519 */
int sipahi_x25519(uint8_t shared[SIPAHI_KEY_BYTES],
                  const uint8_t scalar[SIPAHI_KEY_BYTES],
                  const uint8_t peer_point[SIPAHI_KEY_BYTES]);
void sipahi_x25519_base(uint8_t pub[SIPAHI_KEY_BYTES],
                        const uint8_t priv[SIPAHI_KEY_BYTES]);
int sipahi_x25519_keypair(uint8_t priv[SIPAHI_KEY_BYTES],
                          uint8_t pub[SIPAHI_KEY_BYTES]);

/* RFC 8439 ChaCha20-Poly1305 AEAD */
int sipahi_chacha20_poly1305_seal(const uint8_t key[SIPAHI_KEY_BYTES],
                                  const uint8_t nonce[SIPAHI_NONCE_BYTES],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *plaintext, size_t pt_len,
                                  uint8_t *ciphertext_and_tag);
int sipahi_chacha20_poly1305_open(const uint8_t key[SIPAHI_KEY_BYTES],
                                  const uint8_t nonce[SIPAHI_NONCE_BYTES],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ciphertext_and_tag, size_t ct_tag_len,
                                  uint8_t *plaintext);

/* RFC 9106 Argon2id (t=iterations, m=memory_kib, p=1) */
int sipahi_argon2id(const uint8_t *pwd, size_t pwd_len,
                    const uint8_t *salt, size_t salt_len,
                    uint32_t iterations, uint32_t memory_kib,
                    uint8_t *out, size_t out_len);

/* ---- Modül 1 API: Bekçi Çekirdek Gözetmeni --------------------------------- */

int bekci_install_seccomp_whitelist(void);
int bekci_enter_netns_isolated(void);
int bekci_enter_sandbox(void);

int bekci_cgroup_set_freeze(const char *cgroup_root, uid_t uid, bool freeze);
int bekci_cgroup_get_freeze(const char *cgroup_root, uid_t uid, bool *out_frozen);

void bekci_time_policy_init(sipahi_time_policy *policy, uid_t child_uid);
bool bekci_is_sleep_window(const sipahi_time_policy *policy, uint16_t minute_of_day, uint64_t now_sec);
int bekci_time_evaluate(sipahi_time_policy *policy, const char *cgroup_root,
                        uint16_t minute_of_day, uint64_t now_sec,
                        sipahi_audit_log *audit);
int bekci_time_extend_and_thaw(sipahi_time_policy *policy, const char *cgroup_root,
                               uint32_t extra_sec, uint64_t now_sec,
                               sipahi_audit_log *audit);

void bekci_launch_policy_init(sipahi_launch_policy *policy);
int bekci_launch_deny_app(sipahi_launch_policy *policy, const char *app_name);
int bekci_launch_allow_app(sipahi_launch_policy *policy, const char *app_name);
int bekci_check_launch(const sipahi_launch_policy *policy, uint32_t room_bit,
                       const char *app_name, uid_t uid, pid_t pid,
                       uint64_t now_sec, sipahi_audit_log *audit);

/* ---- Modül 2 API: Çift Kilitli Kasa & İleri-Güvenli Denetim Günlüğü ------- */

void sipahi_vault_writer_init(sipahi_vault_writer *writer, uid_t child_uid, uid_t parent_uid);
int sipahi_vault_writer_set_pubkey(sipahi_vault_writer *writer, const uint8_t parent_pubkey[SIPAHI_KEY_BYTES]);
/* 0 = mühürlendi, SIPAHI_VAULT_UNCHANGED(1) = değişmeyen kare atlandı (0 FPS), <0 = -errno */
int sipahi_vault_seal_record(sipahi_vault_writer *writer, uid_t source_uid, uint32_t kind,
                             uint64_t timestamp, const uint8_t *payload, size_t payload_len,
                             sipahi_vault_record *out_record);
int sipahi_vault_unseal_record(const uint8_t parent_privkey[SIPAHI_KEY_BYTES],
                               const uint8_t parent_pubkey[SIPAHI_KEY_BYTES],
                               const sipahi_vault_record *record,
                               uint8_t *out_plaintext, size_t out_capacity, size_t *out_len);

void sipahi_audit_init(sipahi_audit_log *log, uint32_t max_per_window, uint32_t window_sec,
                       const uint8_t initial_ratchet_key[SIPAHI_KEY_BYTES]);
int sipahi_audit_append(sipahi_audit_log *log, uint64_t now_sec, uint32_t category,
                        int32_t error, uid_t uid, pid_t pid,
                        const char *actor, const char *target, const char *detail);
int sipahi_audit_save(const sipahi_audit_log *log, const char *file_path);
int sipahi_audit_load(sipahi_audit_log *log, const char *file_path);
/* İleri-güvenli hash zinciri doğrulayıcı: tek bayt oynama -> -EBADMSG. */
int sipahi_audit_verify_chain(const sipahi_audit_entry *entries, size_t count,
                              const uint8_t *optional_root_ratchet_key);

/* ---- Modül 3 API: Baypas Edilemeyen Çocuk Ağ Filtresi ---------------------- */

void sipahi_net_policy_init(sipahi_net_policy *policy, uid_t child_uid);
bool sipahi_net_is_known_doh_domain(const char *domain);
bool sipahi_net_is_known_doh_ip(uint8_t family, const uint8_t addr[16]);
int sipahi_net_allow_domain(sipahi_net_policy *policy, const char *domain, uint32_t ttl_sec);
int sipahi_net_remove_domain(sipahi_net_policy *policy, const char *domain);
int sipahi_net_record_dns_answer(sipahi_net_policy *policy, const char *domain,
                                 uint8_t family, const uint8_t addr[16],
                                 uint32_t raw_ttl_sec, uint64_t now_sec);
void sipahi_net_prune_expired(sipahi_net_policy *policy, uint64_t now_sec);
int sipahi_net_eval_egress(const sipahi_net_policy *policy, uid_t uid,
                           uint8_t proto, uint8_t family, const uint8_t dst_addr[16],
                           uint16_t dst_port, uint64_t now_sec);
int sipahi_net_render_nft(const sipahi_net_policy *policy, uint64_t now_sec,
                          char *out, size_t capacity);
int sipahi_net_apply_nft(const sipahi_net_policy *policy, uint64_t now_sec);

/* ---- Modül 4 API: PIN Hız Sınırlama, Geliştirici Modu ve Magma IPC --------- */

void sipahi_broker_init(sipahi_broker_state *state, uid_t child_uid, uid_t parent_uid,
                        const char *cgroup_root, const char *state_path, const char *audit_path);
int sipahi_broker_save(const sipahi_broker_state *state);
int sipahi_broker_load(sipahi_broker_state *state);

int sipahi_pin_set(sipahi_pin_state *pin, const char *raw_pin, size_t pin_len);
int sipahi_pin_verify(sipahi_pin_state *pin, const char *raw_pin, size_t pin_len,
                      uint64_t now_sec, uint32_t *out_retry_after_sec);

int sipahi_ipc_handle_one(int listen_fd, sipahi_broker_state *state, const sipahi_ipc_auth *auth);
void sipahi_ipc_serve_loop(int listen_fd, int lifetime_fd, sipahi_broker_state *state,
                           const sipahi_ipc_auth *auth);
int sipahi_ipc_call_at(const char *socket_path, uid_t expected_server_uid,
                       const sipahi_ipc_request *req, sipahi_ipc_reply *reply);
int sipahi_ipc_call(const sipahi_ipc_request *req, sipahi_ipc_reply *reply);

#endif
