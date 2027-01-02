#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sipahi.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- Yardımcılar ----------------------------------------------------------- */

static void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_u64_le(uint8_t *p, uint64_t v)
{
    put_u32_le(p, (uint32_t)(v & 0xffffffffu));
    put_u32_le(p + 4, (uint32_t)(v >> 32));
}

static bool key_is_all_zero(const uint8_t key[SIPAHI_KEY_BYTES])
{
    uint8_t acc = 0u;
    for (size_t i = 0; i < SIPAHI_KEY_BYTES; ++i)
        acc |= key[i];
    return acc == 0u;
}

static void build_vault_aad(uint8_t aad[68], uint64_t seq, uint64_t timestamp,
                            uint32_t kind, uint32_t child_uid,
                            const uint8_t eph_pubkey[SIPAHI_KEY_BYTES],
                            uint32_t payload_len)
{
    put_u32_le(aad + 0, SIPAHI_VAULT_MAGIC);
    put_u32_le(aad + 4, SIPAHI_VAULT_VERSION);
    put_u64_le(aad + 8, seq);
    put_u64_le(aad + 16, timestamp);
    put_u32_le(aad + 24, kind);
    put_u32_le(aad + 28, child_uid);
    memcpy(aad + 32, eph_pubkey, SIPAHI_KEY_BYTES);
    put_u32_le(aad + 64, payload_len);
}

static int derive_vault_key_nonce(const uint8_t shared[SIPAHI_KEY_BYTES],
                                  const uint8_t eph_pubkey[SIPAHI_KEY_BYTES],
                                  const uint8_t parent_pubkey[SIPAHI_KEY_BYTES],
                                  uint8_t out_key[SIPAHI_KEY_BYTES],
                                  uint8_t out_nonce[SIPAHI_NONCE_BYTES])
{
    static const uint8_t info[] = "nopenos-sipahi-vault-v1";
    uint8_t salt[SIPAHI_KEY_BYTES * 2];
    memcpy(salt, eph_pubkey, SIPAHI_KEY_BYTES);
    memcpy(salt + SIPAHI_KEY_BYTES, parent_pubkey, SIPAHI_KEY_BYTES);

    uint8_t okm[SIPAHI_KEY_BYTES + SIPAHI_NONCE_BYTES];
    int rc = sipahi_hkdf_sha256(salt, sizeof(salt), shared, SIPAHI_KEY_BYTES,
                                info, sizeof(info) - 1u, okm, sizeof(okm));
    if (rc == 0) {
        memcpy(out_key, okm, SIPAHI_KEY_BYTES);
        memcpy(out_nonce, okm + SIPAHI_KEY_BYTES, SIPAHI_NONCE_BYTES);
    }
    sipahi_secure_zero(salt, sizeof(salt));
    sipahi_secure_zero(okm, sizeof(okm));
    return rc;
}

/* ---- 1. Çift Kilitli Yerel Kasa (Tek Yönlü X25519 Mühürleme) -------------- */

void sipahi_vault_writer_init(sipahi_vault_writer *writer, uid_t child_uid, uid_t parent_uid)
{
    if (!writer)
        return;
    memset(writer, 0, sizeof(*writer));
    writer->child_uid = child_uid;
    writer->parent_uid = parent_uid;
    writer->next_seq = 1u;
}

int sipahi_vault_writer_set_pubkey(sipahi_vault_writer *writer,
                                   const uint8_t parent_pubkey[SIPAHI_KEY_BYTES])
{
    if (!writer || !parent_pubkey || key_is_all_zero(parent_pubkey))
        return -EINVAL;
    memcpy(writer->parent_pubkey, parent_pubkey, SIPAHI_KEY_BYTES);
    writer->has_pubkey = 1u;
    return 0;
}

int sipahi_vault_seal_record(sipahi_vault_writer *writer, uid_t source_uid, uint32_t kind,
                             uint64_t timestamp, const uint8_t *payload, size_t payload_len,
                             sipahi_vault_record *out_record)
{
    if (!writer || !payload || payload_len == 0u || payload_len > SIPAHI_MAX_VAULT_PAYLOAD)
        return -EINVAL;
    if (kind != SIPAHI_VAULT_FRAME && kind != SIPAHI_VAULT_EVENT)
        return -EINVAL;
    if (!writer->has_pubkey)
        return -ENOKEY;

    /* Çocuk UID kilidi + Ebeveyn/Kaptan/root oturumuna tam körlük:
     * yalnızca child_uid kaynaklı kayıtlar kabul edilir. */
    if (source_uid == 0 || source_uid == writer->parent_uid || source_uid != writer->child_uid)
        return -EACCES;

    /* 0 FPS uyumu: kare kayıtlarında yalnızca değişen kare mühürlenir. */
    if (kind == SIPAHI_VAULT_FRAME) {
        uint8_t digest[SIPAHI_HASH_BYTES];
        sipahi_sha256(payload, payload_len, digest);
        if (writer->has_last_frame &&
            sipahi_ct_equal(digest, writer->last_frame_hash, SIPAHI_HASH_BYTES)) {
            sipahi_secure_zero(digest, sizeof(digest));
            return SIPAHI_VAULT_UNCHANGED;
        }
        memcpy(writer->last_frame_hash, digest, SIPAHI_HASH_BYTES);
        writer->has_last_frame = 1u;
        sipahi_secure_zero(digest, sizeof(digest));
    }

    /* Tek kullanımlık (ephemeral) X25519 anahtar çifti üret. */
    uint8_t eph_priv[SIPAHI_KEY_BYTES];
    uint8_t eph_pub[SIPAHI_KEY_BYTES];
    uint8_t shared[SIPAHI_KEY_BYTES];
    uint8_t aead_key[SIPAHI_KEY_BYTES];
    uint8_t aead_nonce[SIPAHI_NONCE_BYTES];
    uint8_t aad[68];

    int rc = sipahi_x25519_keypair(eph_priv, eph_pub);
    if (rc == 0)
        rc = sipahi_x25519(shared, eph_priv, writer->parent_pubkey);
    if (rc == 0)
        rc = derive_vault_key_nonce(shared, eph_pub, writer->parent_pubkey,
                                    aead_key, aead_nonce);

    /* Geçici özel anahtar ve ortak sırrı mühürleme öncesi hemen sil. */
    sipahi_secure_zero(eph_priv, sizeof(eph_priv));
    sipahi_secure_zero(shared, sizeof(shared));
    if (rc < 0) {
        sipahi_secure_zero(aead_key, sizeof(aead_key));
        sipahi_secure_zero(aead_nonce, sizeof(aead_nonce));
        return rc;
    }

    sipahi_vault_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = SIPAHI_VAULT_MAGIC;
    rec.version = SIPAHI_VAULT_VERSION;
    rec.seq = writer->next_seq;
    rec.timestamp = timestamp;
    rec.kind = kind;
    rec.child_uid = (uint32_t)writer->child_uid;
    memcpy(rec.eph_pubkey, eph_pub, SIPAHI_KEY_BYTES);
    rec.payload_len = (uint32_t)payload_len;

    build_vault_aad(aad, rec.seq, rec.timestamp, rec.kind, rec.child_uid,
                    rec.eph_pubkey, rec.payload_len);
    rc = sipahi_chacha20_poly1305_seal(aead_key, aead_nonce, aad, sizeof(aad),
                                       payload, payload_len, rec.ciphertext);

    sipahi_secure_zero(aead_key, sizeof(aead_key));
    sipahi_secure_zero(aead_nonce, sizeof(aead_nonce));
    sipahi_secure_zero(aad, sizeof(aad));
    if (rc < 0)
        return rc;

    /* Halka tampona kaydet (Bekçi belleğinde düz metin veya özel anahtar kalmaz). */
    writer->records[writer->record_head] = rec;
    writer->record_head = (writer->record_head + 1u) % SIPAHI_MAX_VAULT_RECORDS;
    if (writer->record_count < SIPAHI_MAX_VAULT_RECORDS)
        writer->record_count++;
    writer->next_seq++;

    if (out_record)
        *out_record = rec;
    return 0;
}

int sipahi_vault_unseal_record(const uint8_t parent_privkey[SIPAHI_KEY_BYTES],
                               const uint8_t parent_pubkey[SIPAHI_KEY_BYTES],
                               const sipahi_vault_record *record,
                               uint8_t *out_plaintext, size_t out_capacity, size_t *out_len)
{
    if (!parent_privkey || !parent_pubkey || !record || !out_plaintext)
        return -EINVAL;
    if (record->magic != SIPAHI_VAULT_MAGIC || record->version != SIPAHI_VAULT_VERSION)
        return -EBADMSG;
    if (record->payload_len == 0u || record->payload_len > SIPAHI_MAX_VAULT_PAYLOAD ||
        record->payload_len > out_capacity)
        return -EINVAL;
    if (key_is_all_zero(parent_privkey) || key_is_all_zero(parent_pubkey) ||
        key_is_all_zero(record->eph_pubkey))
        return -EACCES;

    /* Özel anahtarın verilen açık anahtara ait olduğunu doğrula:
     * Bekçi'nin yalnızca açık anahtarı geçirerek çözme denemesi burada kesin reddedilir. */
    uint8_t derived_pub[SIPAHI_KEY_BYTES];
    sipahi_x25519_base(derived_pub, parent_privkey);
    bool key_matches = sipahi_ct_equal(derived_pub, parent_pubkey, SIPAHI_KEY_BYTES);
    sipahi_secure_zero(derived_pub, sizeof(derived_pub));
    if (!key_matches)
        return -EACCES;

    uint8_t shared[SIPAHI_KEY_BYTES];
    uint8_t aead_key[SIPAHI_KEY_BYTES];
    uint8_t aead_nonce[SIPAHI_NONCE_BYTES];
    uint8_t aad[68];

    int rc = sipahi_x25519(shared, parent_privkey, record->eph_pubkey);
    if (rc == 0)
        rc = derive_vault_key_nonce(shared, record->eph_pubkey, parent_pubkey,
                                    aead_key, aead_nonce);
    sipahi_secure_zero(shared, sizeof(shared));
    if (rc < 0) {
        sipahi_secure_zero(aead_key, sizeof(aead_key));
        sipahi_secure_zero(aead_nonce, sizeof(aead_nonce));
        return rc;
    }

    build_vault_aad(aad, record->seq, record->timestamp, record->kind,
                    record->child_uid, record->eph_pubkey, record->payload_len);
    rc = sipahi_chacha20_poly1305_open(aead_key, aead_nonce, aad, sizeof(aad),
                                       record->ciphertext,
                                       (size_t)record->payload_len + SIPAHI_TAG_BYTES,
                                       out_plaintext);

    sipahi_secure_zero(aead_key, sizeof(aead_key));
    sipahi_secure_zero(aead_nonce, sizeof(aead_nonce));
    sipahi_secure_zero(aad, sizeof(aad));
    if (rc < 0) {
        sipahi_secure_zero(out_plaintext, record->payload_len);
        return rc;
    }
    if (out_len)
        *out_len = record->payload_len;
    return 0;
}

/* ---- 2. Hız Sınırlı, İleri-Güvenli Hash Zincirli Denetim Günlüğü ---------- */

static void compute_entry_hash(const sipahi_audit_entry *e, uint8_t out[SIPAHI_HASH_BYTES])
{
    uint8_t buf[SIPAHI_HASH_BYTES + 8 + 8 + 4 + 4 + 4 + 4 +
                SIPAHI_NAME_MAX + SIPAHI_DOMAIN_MAX + SIPAHI_DETAIL_MAX];
    size_t off = 0;
    memcpy(buf + off, e->prev_hash, SIPAHI_HASH_BYTES); off += SIPAHI_HASH_BYTES;
    put_u64_le(buf + off, e->seq);                      off += 8;
    put_u64_le(buf + off, e->timestamp);                off += 8;
    put_u32_le(buf + off, e->category);                 off += 4;
    put_u32_le(buf + off, (uint32_t)e->error);          off += 4;
    put_u32_le(buf + off, (uint32_t)e->uid);            off += 4;
    put_u32_le(buf + off, (uint32_t)e->pid);            off += 4;
    memcpy(buf + off, e->actor, SIPAHI_NAME_MAX);       off += SIPAHI_NAME_MAX;
    memcpy(buf + off, e->target, SIPAHI_DOMAIN_MAX);    off += SIPAHI_DOMAIN_MAX;
    memcpy(buf + off, e->detail, SIPAHI_DETAIL_MAX);    off += SIPAHI_DETAIL_MAX;
    sipahi_sha256(buf, off, out);
    sipahi_secure_zero(buf, sizeof(buf));
}

static void ratchet_advance(uint8_t key[SIPAHI_KEY_BYTES])
{
    static const uint8_t label[] = "nopenos-sipahi-ratchet-v1";
    uint8_t msg[sizeof(label) - 1u + SIPAHI_KEY_BYTES];
    memcpy(msg, label, sizeof(label) - 1u);
    memcpy(msg + sizeof(label) - 1u, key, SIPAHI_KEY_BYTES);
    uint8_t next[SIPAHI_KEY_BYTES];
    sipahi_sha256(msg, sizeof(msg), next);
    memcpy(key, next, SIPAHI_KEY_BYTES);
    sipahi_secure_zero(msg, sizeof(msg));
    sipahi_secure_zero(next, sizeof(next));
}

void sipahi_audit_init(sipahi_audit_log *log, uint32_t max_per_window, uint32_t window_sec,
                       const uint8_t initial_ratchet_key[SIPAHI_KEY_BYTES])
{
    if (!log)
        return;
    memset(log, 0, sizeof(*log));
    log->next_seq = 1u;
    log->max_per_window = max_per_window ? max_per_window : 32u;
    log->window_sec = window_sec ? window_sec : 10u;
    if (initial_ratchet_key && !key_is_all_zero(initial_ratchet_key)) {
        memcpy(log->ratchet_key, initial_ratchet_key, SIPAHI_KEY_BYTES);
        log->has_ratchet = 1u;
    } else if (sipahi_random_bytes(log->ratchet_key, SIPAHI_KEY_BYTES) == 0) {
        log->has_ratchet = 1u;
    }
}

int sipahi_audit_append(sipahi_audit_log *log, uint64_t now_sec, uint32_t category,
                        int32_t error, uid_t uid, pid_t pid,
                        const char *actor, const char *target, const char *detail)
{
    if (!log)
        return -EINVAL;

    /* Kayan pencere hız sınırlaması: olay taşkınına karşı DoS koruması. */
    if (log->window_start == 0u || now_sec < log->window_start ||
        now_sec - log->window_start >= (uint64_t)log->window_sec) {
        log->window_start = now_sec;
        log->window_count = 0u;
    }
    if (log->window_count >= log->max_per_window) {
        log->dropped_rate_limited++;
        return -EAGAIN;
    }
    log->window_count++;

    sipahi_audit_entry e;
    memset(&e, 0, sizeof(e));
    e.seq = log->next_seq++;
    e.timestamp = now_sec;
    e.category = category;
    e.error = error;
    e.uid = uid;
    e.pid = pid;
    if (actor)
        snprintf(e.actor, sizeof(e.actor), "%s", actor);
    if (target)
        snprintf(e.target, sizeof(e.target), "%s", target);
    if (detail)
        snprintf(e.detail, sizeof(e.detail), "%s", detail);
    memcpy(e.prev_hash, log->head_hash, SIPAHI_HASH_BYTES);

    compute_entry_hash(&e, e.entry_hash);
    if (log->has_ratchet) {
        sipahi_hmac_sha256(log->ratchet_key, SIPAHI_KEY_BYTES,
                           e.entry_hash, SIPAHI_HASH_BYTES, e.forward_mac);
        /* İleri güvenlik (forward security): mevcut adımın anahtarı anında
         * tek yönlü ilerletilir, eski anahtar bellekten silinir. */
        ratchet_advance(log->ratchet_key);
    }

    memcpy(log->head_hash, e.entry_hash, SIPAHI_HASH_BYTES);
    log->entries[log->head] = e;
    log->head = (log->head + 1u) % SIPAHI_AUDIT_RING_MAX;
    if (log->count < SIPAHI_AUDIT_RING_MAX)
        log->count++;
    return 0;
}

int sipahi_audit_verify_chain(const sipahi_audit_entry *entries, size_t count,
                              const uint8_t *optional_root_ratchet_key)
{
    if (!entries && count)
        return -EINVAL;
    uint8_t expected_prev[SIPAHI_HASH_BYTES] = {0};
    uint8_t ratchet[SIPAHI_KEY_BYTES] = {0};
    bool check_mac = optional_root_ratchet_key && !key_is_all_zero(optional_root_ratchet_key);
    if (check_mac)
        memcpy(ratchet, optional_root_ratchet_key, SIPAHI_KEY_BYTES);

    uint64_t expected_seq = 1u;
    for (size_t i = 0; i < count; ++i) {
        const sipahi_audit_entry *e = &entries[i];
        if (i == 0 && e->seq != 1u) {
            /* Halka tampon sarılmışsa başlangıç prev_hash mevcut zincirle eşleşmelidir,
             * ancak root_ratchet_key verilmişse sıra 1'den başlamalıdır. */
            if (check_mac) {
                sipahi_secure_zero(ratchet, sizeof(ratchet));
                return -EBADMSG;
            }
            expected_seq = e->seq;
            memcpy(expected_prev, e->prev_hash, SIPAHI_HASH_BYTES);
        }
        if (e->seq != expected_seq) {
            sipahi_secure_zero(ratchet, sizeof(ratchet));
            return -EBADMSG;
        }
        if (!sipahi_ct_equal(e->prev_hash, expected_prev, SIPAHI_HASH_BYTES)) {
            sipahi_secure_zero(ratchet, sizeof(ratchet));
            return -EBADMSG;
        }
        uint8_t computed[SIPAHI_HASH_BYTES];
        compute_entry_hash(e, computed);
        if (!sipahi_ct_equal(computed, e->entry_hash, SIPAHI_HASH_BYTES)) {
            sipahi_secure_zero(computed, sizeof(computed));
            sipahi_secure_zero(ratchet, sizeof(ratchet));
            return -EBADMSG;
        }
        if (check_mac) {
            uint8_t expected_mac[SIPAHI_HASH_BYTES];
            sipahi_hmac_sha256(ratchet, SIPAHI_KEY_BYTES,
                               computed, SIPAHI_HASH_BYTES, expected_mac);
            bool mac_ok = sipahi_ct_equal(expected_mac, e->forward_mac, SIPAHI_HASH_BYTES);
            sipahi_secure_zero(expected_mac, sizeof(expected_mac));
            if (!mac_ok) {
                sipahi_secure_zero(computed, sizeof(computed));
                sipahi_secure_zero(ratchet, sizeof(ratchet));
                return -EBADMSG;
            }
            ratchet_advance(ratchet);
        }
        memcpy(expected_prev, computed, SIPAHI_HASH_BYTES);
        sipahi_secure_zero(computed, sizeof(computed));
        expected_seq++;
    }
    sipahi_secure_zero(ratchet, sizeof(ratchet));
    return 0;
}

#define SIPAHI_AUDIT_FILE_MAGIC 0x53504131u /* 'SPA1' */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
    uint64_t next_seq;
    uint64_t dropped_rate_limited;
    uint8_t head_hash[SIPAHI_HASH_BYTES];
} audit_file_header;

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        off += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EBADMSG;
        off += (size_t)n;
    }
    return 0;
}

int sipahi_audit_save(const sipahi_audit_log *log, const char *file_path)
{
    if (!log || !file_path || !*file_path)
        return -EINVAL;
    char tmp[SIPAHI_PATH_MAX + 16];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", file_path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -ENAMETOOLONG;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -errno;

    audit_file_header hdr = {
        .magic = SIPAHI_AUDIT_FILE_MAGIC,
        .version = 1u,
        .count = log->count,
        .reserved = 0u,
        .next_seq = log->next_seq,
        .dropped_rate_limited = log->dropped_rate_limited
    };
    memcpy(hdr.head_hash, log->head_hash, SIPAHI_HASH_BYTES);

    int rc = write_all(fd, &hdr, sizeof(hdr));
    for (uint32_t i = 0; rc == 0 && i < log->count; ++i) {
        uint32_t idx = (log->head + SIPAHI_AUDIT_RING_MAX - log->count + i) % SIPAHI_AUDIT_RING_MAX;
        rc = write_all(fd, &log->entries[idx], sizeof(sipahi_audit_entry));
    }
    if (rc == 0 && fsync(fd) < 0)
        rc = -errno;
    close(fd);
    if (rc < 0) {
        unlink(tmp);
        return rc;
    }
    if (rename(tmp, file_path) < 0) {
        rc = -errno;
        unlink(tmp);
        return rc;
    }
    return 0;
}

int sipahi_audit_load(sipahi_audit_log *log, const char *file_path)
{
    if (!log || !file_path || !*file_path)
        return -EINVAL;
    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    audit_file_header hdr;
    int rc = read_all(fd, &hdr, sizeof(hdr));
    if (rc == 0 && (hdr.magic != SIPAHI_AUDIT_FILE_MAGIC || hdr.version != 1u ||
                    hdr.count > SIPAHI_AUDIT_RING_MAX))
        rc = -EBADMSG;

    sipahi_audit_entry *tmp = NULL;
    if (rc == 0 && hdr.count > 0u) {
        tmp = calloc(hdr.count, sizeof(sipahi_audit_entry));
        if (!tmp)
            rc = -ENOMEM;
        else
            rc = read_all(fd, tmp, (size_t)hdr.count * sizeof(sipahi_audit_entry));
    }
    close(fd);

    if (rc == 0)
        rc = sipahi_audit_verify_chain(tmp, hdr.count, NULL);
    if (rc == 0 && hdr.count > 0u &&
        !sipahi_ct_equal(tmp[hdr.count - 1u].entry_hash, hdr.head_hash, SIPAHI_HASH_BYTES))
        rc = -EBADMSG;

    if (rc == 0) {
        log->count = hdr.count;
        log->head = hdr.count % SIPAHI_AUDIT_RING_MAX;
        log->next_seq = hdr.next_seq;
        log->dropped_rate_limited = hdr.dropped_rate_limited;
        memcpy(log->head_hash, hdr.head_hash, SIPAHI_HASH_BYTES);
        if (hdr.count > 0u)
            memcpy(log->entries, tmp, (size_t)hdr.count * sizeof(sipahi_audit_entry));
    }
    free(tmp);
    return rc;
}
