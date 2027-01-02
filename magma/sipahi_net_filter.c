#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nopenos/sipahi.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* Bilinen DoH alan adları (baypas önleme). */
static const char *const k_doh_domains[] = {
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.dns.sb",
    "doh.mullvad.net"
};

/* Bilinen DoH çözümleyici IPv4 adresleri. */
static const char *const k_doh_v4[] = {
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15"
};

/* Bilinen DoH çözümleyici IPv6 adresleri. */
static const char *const k_doh_v6[] = {
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9"
};

static int normalize_domain(const char *raw, char out[SIPAHI_DOMAIN_MAX])
{
    if (!raw || !*raw)
        return -EINVAL;
    size_t len = strlen(raw);
    while (len > 0 && raw[len - 1] == '.')
        --len;
    if (len == 0 || len >= SIPAHI_DOMAIN_MAX)
        return -EINVAL;

    size_t label_len = 0;
    bool has_dot = false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63u)
                return -EINVAL;
            label_len = 0;
            has_dot = true;
            out[i] = '.';
            continue;
        }
        if (!(isalnum(c) || c == '-'))
            return -EINVAL;
        if (c == '-' && (label_len == 0 || i + 1 == len || raw[i + 1] == '.'))
            return -EINVAL;
        out[i] = (char)tolower(c);
        label_len++;
    }
    if (label_len == 0 || label_len > 63u || !has_dot)
        return -EINVAL;
    out[len] = '\0';
    return 0;
}

static bool domain_matches_rule(const char *query, const char *rule)
{
    size_t qlen = strlen(query);
    size_t rlen = strlen(rule);
    if (qlen == rlen)
        return strcmp(query, rule) == 0;
    if (qlen > rlen && query[qlen - rlen - 1] == '.')
        return strcmp(query + (qlen - rlen), rule) == 0;
    return false;
}

bool sipahi_net_is_known_doh_domain(const char *domain)
{
    char norm[SIPAHI_DOMAIN_MAX];
    if (normalize_domain(domain, norm) < 0)
        return false;
    for (size_t i = 0; i < sizeof(k_doh_domains) / sizeof(k_doh_domains[0]); ++i) {
        if (domain_matches_rule(norm, k_doh_domains[i]))
            return true;
    }
    return false;
}

bool sipahi_net_is_known_doh_ip(uint8_t family, const uint8_t addr[16])
{
    if (!addr)
        return false;
    if (family == AF_INET) {
        for (size_t i = 0; i < sizeof(k_doh_v4) / sizeof(k_doh_v4[0]); ++i) {
            uint8_t ref[4];
            if (inet_pton(AF_INET, k_doh_v4[i], ref) == 1 && memcmp(addr, ref, 4) == 0)
                return true;
        }
    } else if (family == AF_INET6) {
        for (size_t i = 0; i < sizeof(k_doh_v6) / sizeof(k_doh_v6[0]); ++i) {
            uint8_t ref[16];
            if (inet_pton(AF_INET6, k_doh_v6[i], ref) == 1 && memcmp(addr, ref, 16) == 0)
                return true;
        }
    }
    return false;
}

void sipahi_net_policy_init(sipahi_net_policy *policy, uid_t child_uid)
{
    if (!policy)
        return;
    memset(policy, 0, sizeof(*policy));
    policy->child_uid = child_uid;
    policy->default_deny = 1u;
    policy->block_dot = 1u;
    policy->block_quic = 1u;
    policy->block_doh = 1u;
    struct in_addr proxy;
    if (inet_pton(AF_INET, "127.0.0.53", &proxy) == 1)
        policy->dns_proxy_v4 = proxy.s_addr;
}

static uint32_t clamp_ttl(uint32_t ttl_sec)
{
    if (ttl_sec < SIPAHI_NET_MIN_TTL_SEC)
        return SIPAHI_NET_MIN_TTL_SEC;
    if (ttl_sec > SIPAHI_NET_MAX_TTL_SEC)
        return SIPAHI_NET_MAX_TTL_SEC;
    return ttl_sec;
}

int sipahi_net_allow_domain(sipahi_net_policy *policy, const char *domain, uint32_t ttl_sec)
{
    if (!policy)
        return -EINVAL;
    char norm[SIPAHI_DOMAIN_MAX];
    int rc = normalize_domain(domain, norm);
    if (rc < 0)
        return rc;
    if (policy->block_doh && sipahi_net_is_known_doh_domain(norm))
        return -EACCES;

    uint32_t ttl = clamp_ttl(ttl_sec ? ttl_sec : 120u);
    for (uint32_t i = 0; i < policy->domain_count; ++i) {
        if (strcmp(policy->domains[i].domain, norm) == 0) {
            policy->domains[i].ttl_sec = ttl;
            policy->domains[i].enabled = 1u;
            return 0;
        }
    }
    if (policy->domain_count >= SIPAHI_MAX_ALLOWED_DOMAINS)
        return -ENOSPC;
    sipahi_domain_rule *rule = &policy->domains[policy->domain_count++];
    snprintf(rule->domain, sizeof(rule->domain), "%s", norm);
    rule->ttl_sec = ttl;
    rule->enabled = 1u;
    return 0;
}

int sipahi_net_remove_domain(sipahi_net_policy *policy, const char *domain)
{
    if (!policy)
        return -EINVAL;
    char norm[SIPAHI_DOMAIN_MAX];
    int rc = normalize_domain(domain, norm);
    if (rc < 0)
        return rc;

    for (uint32_t i = 0; i < policy->domain_count; ++i) {
        if (strcmp(policy->domains[i].domain, norm) == 0) {
            /* İlgili DNS IP kiralarını da hemen düşür. */
            uint32_t kept = 0u;
            for (uint32_t k = 0; k < policy->lease_count; ++k) {
                if (policy->leases[k].domain_idx == i)
                    continue;
                sipahi_ip_lease lease = policy->leases[k];
                if (lease.domain_idx > i)
                    lease.domain_idx--;
                policy->leases[kept++] = lease;
            }
            policy->lease_count = kept;

            for (uint32_t j = i + 1u; j < policy->domain_count; ++j)
                policy->domains[j - 1u] = policy->domains[j];
            policy->domain_count--;
            memset(&policy->domains[policy->domain_count], 0, sizeof(policy->domains[0]));
            return 0;
        }
    }
    return -ENOENT;
}

void sipahi_net_prune_expired(sipahi_net_policy *policy, uint64_t now_sec)
{
    if (!policy)
        return;
    uint32_t kept = 0u;
    for (uint32_t i = 0; i < policy->lease_count; ++i) {
        if (policy->leases[i].expires_at > now_sec)
            policy->leases[kept++] = policy->leases[i];
    }
    policy->lease_count = kept;
}

int sipahi_net_record_dns_answer(sipahi_net_policy *policy, const char *domain,
                                 uint8_t family, const uint8_t addr[16],
                                 uint32_t raw_ttl_sec, uint64_t now_sec)
{
    if (!policy || !addr || (family != AF_INET && family != AF_INET6))
        return -EINVAL;
    char norm[SIPAHI_DOMAIN_MAX];
    int rc = normalize_domain(domain, norm);
    if (rc < 0)
        return rc;

    if (policy->block_doh && (sipahi_net_is_known_doh_domain(norm) ||
                              sipahi_net_is_known_doh_ip(family, addr)))
        return -EACCES;

    int matched_idx = -1;
    for (uint32_t i = 0; i < policy->domain_count; ++i) {
        if (policy->domains[i].enabled && domain_matches_rule(norm, policy->domains[i].domain)) {
            matched_idx = (int)i;
            break;
        }
    }
    if (matched_idx < 0)
        return -EACCES;

    sipahi_net_prune_expired(policy, now_sec);

    uint32_t rule_ttl = clamp_ttl(policy->domains[matched_idx].ttl_sec);
    uint32_t ttl = raw_ttl_sec ? clamp_ttl(raw_ttl_sec) : rule_ttl;
    if (ttl > rule_ttl)
        ttl = rule_ttl;
    uint64_t expires = now_sec + (uint64_t)ttl;
    size_t addr_len = (family == AF_INET) ? 4u : 16u;

    for (uint32_t i = 0; i < policy->lease_count; ++i) {
        if (policy->leases[i].family == family &&
            memcmp(policy->leases[i].addr, addr, addr_len) == 0) {
            policy->leases[i].domain_idx = (uint32_t)matched_idx;
            policy->leases[i].expires_at = expires;
            return 0;
        }
    }
    if (policy->lease_count >= SIPAHI_MAX_IP_LEASES)
        return -ENOSPC;
    sipahi_ip_lease *lease = &policy->leases[policy->lease_count++];
    memset(lease, 0, sizeof(*lease));
    lease->family = family;
    memcpy(lease->addr, addr, addr_len);
    lease->domain_idx = (uint32_t)matched_idx;
    lease->expires_at = expires;
    return 0;
}

int sipahi_net_eval_egress(const sipahi_net_policy *policy, uid_t uid,
                           uint8_t proto, uint8_t family, const uint8_t dst_addr[16],
                           uint16_t dst_port, uint64_t now_sec)
{
    if (!policy || !dst_addr || (family != AF_INET && family != AF_INET6))
        return -EINVAL;
    /* Filtre yalnızca çocuk UID'ine uygulanır. */
    if (uid != policy->child_uid)
        return SIPAHI_NET_ALLOW;

    /* Magma yerel DNS politikası vekiline (127.0.0.53:53) izin ver. */
    if (family == AF_INET && dst_port == 53u &&
        (proto == SIPAHI_PROTO_UDP || proto == SIPAHI_PROTO_TCP) &&
        memcmp(dst_addr, &policy->dns_proxy_v4, 4) == 0) {
        return SIPAHI_NET_ALLOW;
    }

    /* Bilinen kaçış yollarını koşulsuz düşür:
     * 1) DoT / DoQ (TCP/UDP 853)
     * 2) İzinsiz QUIC (UDP 443)
     * 3) Bilinen DoH uç noktaları */
    if (policy->block_dot && dst_port == 853u)
        return SIPAHI_NET_DROP_DOT;
    if (policy->block_quic && proto == SIPAHI_PROTO_UDP && dst_port == 443u)
        return SIPAHI_NET_DROP_QUIC;
    if (policy->block_doh && sipahi_net_is_known_doh_ip(family, dst_addr))
        return SIPAHI_NET_DROP_DOH;

    /* Yalnızca Magma DNS'ten çözümlenmiş ve TTL'si geçerli IP'lere TCP 80/443 izni. */
    size_t addr_len = (family == AF_INET) ? 4u : 16u;
    bool seen_expired = false;
    for (uint32_t i = 0; i < policy->lease_count; ++i) {
        const sipahi_ip_lease *lease = &policy->leases[i];
        if (lease->family != family || memcmp(lease->addr, dst_addr, addr_len) != 0)
            continue;
        if (lease->expires_at <= now_sec) {
            seen_expired = true;
            continue;
        }
        if (proto == SIPAHI_PROTO_TCP && (dst_port == 80u || dst_port == 443u))
            return SIPAHI_NET_ALLOW;
        return SIPAHI_NET_DROP_DEFAULT;
    }
    if (seen_expired)
        return SIPAHI_NET_DROP_TTL_EXPIRED;
    return policy->default_deny ? SIPAHI_NET_DROP_RAW_IP : SIPAHI_NET_ALLOW;
}

static int append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos)
        return -ENOSPC;
    *pos += (size_t)n;
    return 0;
}

int sipahi_net_render_nft(const sipahi_net_policy *policy, uint64_t now_sec,
                          char *out, size_t capacity)
{
    if (!policy || !out || capacity < 256u)
        return -EINVAL;
    size_t pos = 0u;
    out[0] = '\0';

    char proxy_str[INET_ADDRSTRLEN] = "127.0.0.53";
    struct in_addr proxy_in = {.s_addr = policy->dns_proxy_v4};
    (void)inet_ntop(AF_INET, &proxy_in, proxy_str, sizeof(proxy_str));

    if (append_fmt(out, capacity, &pos,
                   "table inet nopen_sipahi_child {}\n"
                   "flush table inet nopen_sipahi_child\n"
                   "table inet nopen_sipahi_child {\n"
                   "  set doh_block_v4 {\n"
                   "    type ipv4_addr\n"
                   "    elements = { ") < 0)
        return -ENOSPC;
    for (size_t i = 0; i < sizeof(k_doh_v4) / sizeof(k_doh_v4[0]); ++i) {
        if (append_fmt(out, capacity, &pos, "%s%s", i ? ", " : "", k_doh_v4[i]) < 0)
            return -ENOSPC;
    }
    if (append_fmt(out, capacity, &pos,
                   " }\n  }\n"
                   "  set doh_block_v6 {\n"
                   "    type ipv6_addr\n"
                   "    elements = { ") < 0)
        return -ENOSPC;
    for (size_t i = 0; i < sizeof(k_doh_v6) / sizeof(k_doh_v6[0]); ++i) {
        if (append_fmt(out, capacity, &pos, "%s%s", i ? ", " : "", k_doh_v6[i]) < 0)
            return -ENOSPC;
    }
    if (append_fmt(out, capacity, &pos,
                   " }\n  }\n"
                   "  set allowed_v4 {\n"
                   "    type ipv4_addr\n"
                   "    flags timeout\n") < 0)
        return -ENOSPC;

    bool has_v4 = false;
    for (uint32_t i = 0; i < policy->lease_count; ++i) {
        const sipahi_ip_lease *l = &policy->leases[i];
        if (l->family != AF_INET || l->expires_at <= now_sec)
            continue;
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, l->addr, ip, sizeof(ip)))
            continue;
        uint64_t rem = l->expires_at - now_sec;
        if (rem > SIPAHI_NET_MAX_TTL_SEC)
            rem = SIPAHI_NET_MAX_TTL_SEC;
        if (append_fmt(out, capacity, &pos, "%s%s timeout %llus",
                       has_v4 ? ", " : "    elements = { ",
                       ip, (unsigned long long)rem) < 0)
            return -ENOSPC;
        has_v4 = true;
    }
    if (has_v4 && append_fmt(out, capacity, &pos, " }\n") < 0)
        return -ENOSPC;

    if (append_fmt(out, capacity, &pos,
                   "  }\n"
                   "  set allowed_v6 {\n"
                   "    type ipv6_addr\n"
                   "    flags timeout\n") < 0)
        return -ENOSPC;
    bool has_v6 = false;
    for (uint32_t i = 0; i < policy->lease_count; ++i) {
        const sipahi_ip_lease *l = &policy->leases[i];
        if (l->family != AF_INET6 || l->expires_at <= now_sec)
            continue;
        char ip[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, l->addr, ip, sizeof(ip)))
            continue;
        uint64_t rem = l->expires_at - now_sec;
        if (rem > SIPAHI_NET_MAX_TTL_SEC)
            rem = SIPAHI_NET_MAX_TTL_SEC;
        if (append_fmt(out, capacity, &pos, "%s%s timeout %llus",
                       has_v6 ? ", " : "    elements = { ",
                       ip, (unsigned long long)rem) < 0)
            return -ENOSPC;
        has_v6 = true;
    }
    if (has_v6 && append_fmt(out, capacity, &pos, " }\n") < 0)
        return -ENOSPC;

    if (append_fmt(out, capacity, &pos,
                   "  }\n"
                   "  chain child_egress {\n"
                   "    type filter hook output priority 0; policy accept;\n"
                   "    meta skuid != %u accept\n"
                   "    ip daddr %s udp dport 53 accept\n"
                   "    ip daddr %s tcp dport 53 accept\n"
                   "    tcp dport 853 drop\n"
                   "    udp dport 853 drop\n"
                   "    udp dport 443 drop\n"
                   "    ip daddr @doh_block_v4 drop\n"
                   "    ip6 daddr @doh_block_v6 drop\n"
                   "    ip daddr @allowed_v4 tcp dport { 80, 443 } accept\n"
                   "    ip6 daddr @allowed_v6 tcp dport { 80, 443 } accept\n"
                   "    drop\n"
                   "  }\n"
                   "}\n",
                   (unsigned)policy->child_uid, proxy_str, proxy_str) < 0)
        return -ENOSPC;

    return (int)pos;
}

int sipahi_net_apply_nft(const sipahi_net_policy *policy, uint64_t now_sec)
{
    if (!policy)
        return -EINVAL;
    const char *nft_bin = NULL;
    if (access("/usr/sbin/nft", X_OK) == 0)
        nft_bin = "/usr/sbin/nft";
    else if (access("/sbin/nft", X_OK) == 0)
        nft_bin = "/sbin/nft";
    if (!nft_bin)
        return -ENOENT;

    char rules[SIPAHI_NFT_TEXT_MAX];
    int len = sipahi_net_render_nft(policy, now_sec, rules, sizeof(rules));
    if (len < 0)
        return len;

    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) < 0)
        return -errno;

    pid_t child = fork();
    if (child < 0) {
        int err = -errno;
        close(pipefd[0]);
        close(pipefd[1]);
        return err;
    }
    if (child == 0) {
        close(pipefd[1]);
        if (dup2(pipefd[0], STDIN_FILENO) < 0)
            _exit(127);
        close(pipefd[0]);
        char *const argv[] = {(char *)"nft", (char *)"-f", (char *)"/proc/self/fd/0", NULL};
        execv(nft_bin, argv);
        _exit(127);
    }
    close(pipefd[0]);

    size_t off = 0;
    int write_err = 0;
    while (off < (size_t)len) {
        ssize_t n = write(pipefd[1], rules + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            write_err = -errno;
            break;
        }
        off += (size_t)n;
    }
    close(pipefd[1]);

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR)
            return -errno;
    }
    if (write_err < 0)
        return write_err;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -EPERM;
    return 0;
}
