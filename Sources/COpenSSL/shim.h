#ifndef PRISTINE_COPENSSL_SHIM_H
#define PRISTINE_COPENSSL_SHIM_H

// Linux crypto backend. macOS uses CryptoKit; this target is a Linux-only
// dependency so Homebrew/OpenSSL include paths never leak into the macOS
// build.
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/ocsp.h>
#include <openssl/pkcs12.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

// OpenSSL exposes several of these as macros, which Swift cannot import.
static inline int lisp_ssl_alpn_select_any(SSL *ssl, const unsigned char **out,
                                           unsigned char *outlen,
                                           const unsigned char *in, unsigned int inlen,
                                           void *arg) {
    (void)ssl; (void)arg;
    if (inlen < 1) return SSL_TLSEXT_ERR_NOACK;
    *out = in + 1;
    *outlen = in[0];
    return SSL_TLSEXT_ERR_OK;
}
static inline int lisp_ssl_ctx_min_version(SSL_CTX *ctx, int version) {
    return SSL_CTX_set_min_proto_version(ctx, version);
}

static inline const char *lisp_ssl_cipher_name(SSL *ssl) {
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    return cipher == NULL ? NULL : SSL_CIPHER_get_name(cipher);
}

static inline void lisp_ssl_ctx_harden(SSL_CTX *ctx) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
}

// Explicit X.509 verification policy (N5.1).
//
// Both client and server contexts get the same structural policy:
//   - purpose: SSL server certificates when a client verifies the peer,
//     SSL client certificates when a server verifies a client certificate;
//   - X509_V_FLAG_X509_STRICT: RFC 5280 CA basicConstraints/keyUsage and
//     certificate structure are enforced instead of OpenSSL's permissive
//     compatibility workarounds;
//   - a chain depth cap of PRISTINE_TLS_MAX_CHAIN_DEPTH (8), counted by OpenSSL
//     as the number of CA certificates above the leaf before the trust
//     anchor.
// CRL flags (lisp_ssl_ctx_crl) and host/IP verification
// (lisp_ssl_set_verify_host) are additive and unaffected by this helper.
#define PRISTINE_TLS_MAX_CHAIN_DEPTH 8

static inline int lisp_ssl_ctx_verify_policy(SSL_CTX *ctx, int server) {
    X509_VERIFY_PARAM *param = SSL_CTX_get0_param(ctx);
    if (param == NULL) return 0;
    int purpose = server ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER;
    if (X509_VERIFY_PARAM_set_purpose(param, purpose) != 1) return 0;
    X509_VERIFY_PARAM_set_depth(param, PRISTINE_TLS_MAX_CHAIN_DEPTH);
    if (X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_X509_STRICT) != 1) return 0;
    return 1;
}

static inline int lisp_ssl_set_sni(SSL *ssl, const char *host) {
    return SSL_set_tlsext_host_name(ssl, host);
}

// Verify DNS names with no partial wildcards and never fall back to the
// subject CN when the certificate has no subjectAltName. Literal IPs are
// verified only against IP SANs.
static inline int lisp_ssl_set_verify_host(SSL *ssl, const char *host) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    unsigned char addr[16];
    X509_VERIFY_PARAM_set_hostflags(param,
        X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (inet_pton(AF_INET, host, addr) == 1 || inet_pton(AF_INET6, host, addr) == 1) {
        return X509_VERIFY_PARAM_set1_ip_asc(param, host);
    }
    return X509_VERIFY_PARAM_set1_host(param, host, 0);
}

static inline int lisp_ssl_ctx_alpn(SSL_CTX *ctx, const unsigned char *protos, unsigned int len) {
    return SSL_CTX_set_alpn_protos(ctx, protos, len);
}

static inline void lisp_ssl_ctx_alpn_any(SSL_CTX *ctx) {
    SSL_CTX_set_alpn_select_cb(ctx, lisp_ssl_alpn_select_any, NULL);
}

static inline int lisp_ssl_ctx_crl(SSL_CTX *ctx, const char *file) {
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (store == NULL) return 0;
    if (X509_STORE_load_file(store, file) != 1) return 0;
    return X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(ctx),
                                       X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
}

static inline const unsigned char *lisp_ssl_alpn_selected(SSL *ssl, unsigned int *len) {
    const unsigned char *proto = NULL;
    SSL_get0_alpn_selected(ssl, &proto, len);
    return proto;
}

static inline char *lisp_ssl_peer_subject(SSL *ssl) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (cert == NULL) return NULL;
    char *name = X509_NAME_oneline(X509_get_subject_name(cert), NULL, 0);
    X509_free(cert);
    return name;
}

static inline char *lisp_ssl_peer_issuer(SSL *ssl) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (cert == NULL) return NULL;
    char *name = X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
    X509_free(cert);
    return name;
}

static inline void lisp_ssl_free_string(char *p) {
    OPENSSL_free(p);
}

static inline int lisp_ssl_peer_spki_sha256(SSL *ssl, unsigned char out[32]) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (cert == NULL) return 0;
    X509_PUBKEY *pubkey = X509_get_X509_PUBKEY(cert);
    if (pubkey == NULL) { X509_free(cert); return 0; }
    unsigned char *der = NULL;
    int derlen = i2d_X509_PUBKEY(pubkey, &der);
    if (derlen <= 0 || der == NULL) { X509_free(cert); return 0; }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned int outlen = 0;
    int ok = 0;
    if (md != NULL &&
        EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(md, der, (size_t)derlen) == 1 &&
        EVP_DigestFinal_ex(md, out, &outlen) == 1 &&
        outlen == 32) ok = 1;
    if (md != NULL) EVP_MD_CTX_free(md);
    OPENSSL_free(der);
    X509_free(cert);
    return ok;
}

// PKCS#8 PBES2/AES-256-CBC with an explicit PBKDF2 iteration count. OpenSSL's
// convenience PEM writer hard-codes a legacy 2048-iteration default.
static inline int lisp_pem_write_encrypted_pkcs8(BIO *bio, EVP_PKEY *pkey,
                                                 const char *pass, int passlen,
                                                 int iterations) {
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
    if (p8 == NULL) return 0;
    X509_SIG *sig = PKCS8_encrypt(-1, EVP_aes_256_cbc(), pass, passlen,
                                  NULL, 0, iterations, p8);
    PKCS8_PRIV_KEY_INFO_free(p8);
    if (sig == NULL) return 0;
    int rc = PEM_write_bio_PKCS8(bio, sig);
    X509_SIG_free(sig);
    return rc;
}

static inline int lisp_ssl_request_ocsp(SSL *ssl) {
    return SSL_set_tlsext_status_type(ssl, TLSEXT_STATUSTYPE_ocsp);
}

// ---------------------------------------------------------------------------
// OCSP revocation policy
//
// The client policy is packed into SSL ex-data slot 0 (the documented
// application slot). Packing avoids allocating state that would have to be
// freed after a failed handshake. The magic value keeps an unrelated
// SSL_set_app_data() user from being mistaken for a policy.
// ---------------------------------------------------------------------------

#define PRISTINE_OCSP_POLICY_MAGIC 0x4C36u
#define PRISTINE_OCSP_DEFAULT_TIMEOUT_MS 2000u
#define PRISTINE_OCSP_DEFAULT_MAX_BYTES 65536u

typedef struct {
    int require;              // 1 = hard-fail when revocation data is unavailable
    int fetch;                // 1 = fetch from the certificate AIA responder
    unsigned int timeout_ms;  // overall connect/read deadline
    unsigned int max_bytes;   // response size cap
} lisp_ocsp_policy;

static inline uintptr_t lisp_ocsp_policy_pack(int require, int fetch,
                                              unsigned int timeout_ms,
                                              unsigned int max_bytes) {
    uintptr_t v = ((uintptr_t)PRISTINE_OCSP_POLICY_MAGIC) << 48;
    v |= (uintptr_t)(require & 3);
    v |= (uintptr_t)(fetch & 1) << 2;
    unsigned int t = timeout_ms / 10u;
    unsigned int m = max_bytes / 16u;
    if (t > 0xFFFFu) t = 0xFFFFu;
    if (m > 0xFFFFu) m = 0xFFFFu;
    v |= (uintptr_t)t << 8;
    v |= (uintptr_t)m << 24;
    return v;
}

static inline lisp_ocsp_policy lisp_ocsp_policy_unpack(uintptr_t v, int fallback_require) {
    lisp_ocsp_policy p;
    p.require = fallback_require ? 1 : 0;
    p.fetch = 0;
    p.timeout_ms = PRISTINE_OCSP_DEFAULT_TIMEOUT_MS;
    p.max_bytes = PRISTINE_OCSP_DEFAULT_MAX_BYTES;
    if ((v >> 48) == (uintptr_t)PRISTINE_OCSP_POLICY_MAGIC) {
        p.require = (int)(v & 3u);
        p.fetch = (int)((v >> 2) & 1u);
        unsigned int t = (unsigned int)((v >> 8) & 0xFFFFu);
        unsigned int m = (unsigned int)((v >> 24) & 0xFFFFu);
        if (t > 0) p.timeout_ms = t * 10u;
        if (m > 0) p.max_bytes = m * 16u;
    }
    return p;
}

static inline int lisp_ssl_set_ocsp_policy(SSL *ssl, int require, int fetch,
                                           unsigned int timeout_ms,
                                           unsigned int max_bytes) {
    SSL_set_app_data(ssl, (void *)(uintptr_t)lisp_ocsp_policy_pack(
        require, fetch, timeout_ms, max_bytes));
    return 1;
}

static inline void lisp_ocsp_warn(const char *detail) {
    fprintf(stderr, "pristine: warning: TLS revocation data unavailable");
    if (detail != NULL && detail[0] != '\0') fprintf(stderr, ": %s", detail);
    fprintf(stderr, "\n");
}

// Validate a DER OCSP response against the peer certificate and the verified
// chain. Returns 1 only for a good, fresh, correctly signed response that
// covers the peer. `revoked_out` distinguishes an explicit revocation from
// unavailable/invalid data so callers can make it fatal under every policy.
static inline int lisp_ocsp_validate(SSL *ssl, const unsigned char *der, long len,
                                     int *revoked_out, long *ttl_ms_out,
                                     char *errbuf, size_t errlen) {
    if (revoked_out != NULL) *revoked_out = 0;
    if (ttl_ms_out != NULL) *ttl_ms_out = 0;
    if (der == NULL || len <= 0) {
        snprintf(errbuf, errlen, "empty OCSP response");
        return 0;
    }
    const unsigned char *p = der;
    OCSP_RESPONSE *response = d2i_OCSP_RESPONSE(NULL, &p, len);
    if (response == NULL) { snprintf(errbuf, errlen, "malformed OCSP response"); return 0; }
    int ok = 0;
    OCSP_BASICRESP *basic = NULL;
    OCSP_CERTID *id = NULL;
    X509 *leaf = NULL;
    if (OCSP_response_status(response) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        snprintf(errbuf, errlen, "OCSP response status is not successful");
        goto done;
    }
    basic = OCSP_response_get1_basic(response);
    if (basic == NULL) { snprintf(errbuf, errlen, "OCSP response has no basic response"); goto done; }
    STACK_OF(X509) *chain = SSL_get0_verified_chain(ssl);
    X509_STORE *store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
    if (store == NULL || OCSP_basic_verify(basic, chain, store, 0) <= 0) {
        snprintf(errbuf, errlen, "OCSP response signature/chain verification failed");
        goto done;
    }
    leaf = SSL_get1_peer_certificate(ssl);
    X509 *issuer = (chain != NULL && sk_X509_num(chain) > 1) ? sk_X509_value(chain, 1) : NULL;
    if (leaf == NULL || issuer == NULL) {
        snprintf(errbuf, errlen, "OCSP response has no issuer chain");
        goto done;
    }
    id = OCSP_cert_to_id(NULL, leaf, issuer);
    if (id == NULL) { snprintf(errbuf, errlen, "OCSP cert id allocation failed"); goto done; }
    int status = -1, reason = -1;
    ASN1_GENERALIZEDTIME *revtime = NULL, *thisupd = NULL, *nextupd = NULL;
    if (OCSP_resp_find_status(basic, id, &status, &reason, &revtime, &thisupd, &nextupd) != 1) {
        snprintf(errbuf, errlen, "OCSP response does not cover the peer certificate");
        goto done;
    }
    if (status == V_OCSP_CERTSTATUS_REVOKED) {
        if (revoked_out != NULL) *revoked_out = 1;
        snprintf(errbuf, errlen, "OCSP certificate status is revoked");
        goto done;
    }
    if (status != V_OCSP_CERTSTATUS_GOOD) {
        snprintf(errbuf, errlen, "OCSP certificate status is unknown");
        goto done;
    }
    if (OCSP_check_validity(thisupd, nextupd, 300, -1) != 1) {
        snprintf(errbuf, errlen, "OCSP response is stale or not yet valid");
        goto done;
    }
    if (ttl_ms_out != NULL && nextupd != NULL) {
        int days = 0, secs = 0;
        if (ASN1_TIME_diff(&days, &secs, NULL, nextupd) == 1) {
            long long ms = ((long long)days * 86400LL + (long long)secs) * 1000LL;
            if (ms > 0) {
                if (ms > 300000LL) ms = 300000LL; // cache at most 5 minutes
                *ttl_ms_out = (long)ms;
            }
        }
    }
    ok = 1;
done:
    OCSP_CERTID_free(id);
    X509_free(leaf);
    OCSP_BASICRESP_free(basic);
    OCSP_RESPONSE_free(response);
    return ok;
}

// ---------------------------------------------------------------------------
// Small in-process OCSP response cache.
//
// The cache stores only validated "good" responses and never past nextUpdate
// (and never longer than five minutes). It is intentionally tiny and is only
// touched from lisp_ssl_ocsp_check, which the reactor calls on its single
// thread, so no lock is needed. The state is a function-local static so the
// header does not emit a file-scope symbol that Swift would try to link; the
// sole caller is PristineCore.swift.
// ---------------------------------------------------------------------------

#define PRISTINE_OCSP_CACHE_SLOTS 16
#define PRISTINE_OCSP_CACHE_KEY_MAX 128
#define PRISTINE_OCSP_CACHE_ENTRY_MAX 16384

typedef struct {
    int used;
    int keylen;
    int derlen;
    long valid_until_ms;
    unsigned long seq;
    unsigned char key[PRISTINE_OCSP_CACHE_KEY_MAX];
    unsigned char *der;
} lisp_ocsp_cache_entry;

typedef struct {
    lisp_ocsp_cache_entry slots[PRISTINE_OCSP_CACHE_SLOTS];
    unsigned long seq;
} lisp_ocsp_cache_state;

static inline lisp_ocsp_cache_state *lisp_ocsp_cache_get(void) {
    static lisp_ocsp_cache_state state;
    return &state;
}

static inline void lisp_ocsp_cache_remove(lisp_ocsp_cache_entry *e) {
    if (e->der != NULL) OPENSSL_free(e->der);
    memset(e, 0, sizeof(*e));
}

static inline unsigned char *lisp_ocsp_cache_lookup(const unsigned char *key, int keylen,
                                                    long now_ms, int *outlen) {
    lisp_ocsp_cache_state *state = lisp_ocsp_cache_get();
    for (int i = 0; i < PRISTINE_OCSP_CACHE_SLOTS; i++) {
        lisp_ocsp_cache_entry *e = &state->slots[i];
        if (!e->used) continue;
        if (e->keylen != keylen) continue;
        if (memcmp(e->key, key, (size_t)keylen) != 0) continue;
        if (now_ms >= e->valid_until_ms) { lisp_ocsp_cache_remove(e); return NULL; }
        *outlen = e->derlen;
        return e->der;
    }
    return NULL;
}

static inline void lisp_ocsp_cache_drop(const unsigned char *key, int keylen) {
    lisp_ocsp_cache_state *state = lisp_ocsp_cache_get();
    for (int i = 0; i < PRISTINE_OCSP_CACHE_SLOTS; i++) {
        lisp_ocsp_cache_entry *e = &state->slots[i];
        if (e->used && e->keylen == keylen && memcmp(e->key, key, (size_t)keylen) == 0) {
            lisp_ocsp_cache_remove(e);
            return;
        }
    }
}

static inline void lisp_ocsp_cache_store(const unsigned char *key, int keylen,
                                         const unsigned char *der, int derlen,
                                         long ttl_ms, long now_ms) {
    if (derlen <= 0 || derlen > PRISTINE_OCSP_CACHE_ENTRY_MAX) return;
    if (keylen <= 0 || keylen > PRISTINE_OCSP_CACHE_KEY_MAX) return;
    if (ttl_ms <= 0) return;
    lisp_ocsp_cache_state *state = lisp_ocsp_cache_get();
    lisp_ocsp_cache_entry *slot = NULL;
    unsigned long oldest = 0;
    for (int i = 0; i < PRISTINE_OCSP_CACHE_SLOTS; i++) {
        if (!state->slots[i].used) { slot = &state->slots[i]; break; }
        if (slot == NULL || state->slots[i].seq < oldest) {
            oldest = state->slots[i].seq;
            slot = &state->slots[i];
        }
    }
    if (slot == NULL) return;
    lisp_ocsp_cache_remove(slot);
    slot->der = OPENSSL_malloc((size_t)derlen);
    if (slot->der == NULL) return;
    memcpy(slot->der, der, (size_t)derlen);
    memcpy(slot->key, key, (size_t)keylen);
    slot->keylen = keylen;
    slot->derlen = derlen;
    slot->valid_until_ms = now_ms + ttl_ms;
    slot->seq = ++state->seq;
    slot->used = 1;
}

// ---------------------------------------------------------------------------
// Bounded OCSP-over-HTTP client.
//
// OCSP responses are signed by the responder, so plain HTTP is acceptable.
// HTTPS responders are rejected rather than silently skipped. Every socket
// operation is bounded by an overall monotonic deadline and the response is
// capped before allocation; no network length is trusted.
// ---------------------------------------------------------------------------

// OPENSSL_free is a macro, so it cannot be passed directly to
// sk_OPENSSL_STRING_pop_free.
static inline void lisp_ocsp_string_free(char *s) {
    OPENSSL_free(s);
}

static inline long lisp_ocsp_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
}

static inline int lisp_ocsp_wait_fd(int fd, short events, long deadline) {
    for (;;) {
        long remain = deadline - lisp_ocsp_now_ms();
        if (remain <= 0) return 0;
        if (remain > 60000L) remain = 60000L;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, (int)remain);
        if (rc > 0) return 1;
        if (rc < 0 && errno == EINTR) continue;
        return 0;
    }
}

static inline void lisp_ocsp_set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

static inline int lisp_ocsp_connect(const char *host, const char *port, long deadline,
                                    char *errbuf, size_t errlen) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0) {
        snprintf(errbuf, errlen, "OCSP responder resolve failed: %s", gai_strerror(gai));
        return -1;
    }
    int result = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            close(fd);
            continue;
        }
        lisp_ocsp_set_nosigpipe(fd);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0) {
            if (errno != EINPROGRESS) { close(fd); continue; }
            if (!lisp_ocsp_wait_fd(fd, POLLOUT, deadline)) {
                snprintf(errbuf, errlen, "OCSP responder connect timed out");
                close(fd);
                continue;
            }
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
                close(fd);
                continue;
            }
        }
        result = fd;
        break;
    }
    freeaddrinfo(res);
    if (result < 0 && errbuf[0] == '\0') {
        snprintf(errbuf, errlen, "OCSP responder unreachable");
    }
    return result;
}

static inline int lisp_ocsp_send_all(int fd, const unsigned char *buf, size_t len,
                                     long deadline) {
    size_t off = 0;
    while (off < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, buf + off, len - off, 0);
#endif
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!lisp_ocsp_wait_fd(fd, POLLOUT, deadline)) return 0;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return 0;
    }
    return 1;
}

static inline int lisp_ocsp_ci_prefix(const unsigned char *p, size_t n, const char *s) {
    size_t i = 0;
    for (; s[i] != '\0'; i++) {
        if (i >= n || p[i] != (unsigned char)tolower((unsigned char)s[i])) return 0;
    }
    return 1;
}

static inline long lisp_ocsp_parse_status(const unsigned char *buf, size_t header_end) {
    size_t line_end = 0;
    while (line_end < header_end && buf[line_end] != '\r' && buf[line_end] != '\n') line_end++;
    size_t i = 0;
    while (i < line_end && buf[i] != ' ') i++;
    if (i >= line_end) return -1;
    while (i < line_end && buf[i] == ' ') i++;
    long status = 0;
    int digits = 0;
    while (i < line_end && buf[i] >= '0' && buf[i] <= '9') {
        status = status * 10 + (buf[i] - '0');
        i++;
        digits++;
    }
    return digits == 3 ? status : -1;
}

static inline long lisp_ocsp_parse_content_length(const unsigned char *buf, size_t header_end) {
    const char *name = "content-length:";
    size_t pos = 0;
    while (pos < header_end) {
        size_t line_end = pos;
        while (line_end + 1 < header_end &&
               !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) line_end++;
        size_t len = line_end - pos;
        if (lisp_ocsp_ci_prefix(buf + pos, len, name)) {
            size_t k = pos + strlen(name);
            while (k < line_end && (buf[k] == ' ' || buf[k] == '\t')) k++;
            long value = 0;
            int digits = 0;
            while (k < line_end && buf[k] >= '0' && buf[k] <= '9') {
                if (value > 100000000L) return -1;
                value = value * 10 + (buf[k] - '0');
                k++;
                digits++;
            }
            return digits > 0 ? value : -1;
        }
        pos = line_end + 2;
    }
    return -1;
}

static inline long lisp_ocsp_read_http(int fd, unsigned char *buf, size_t cap,
                                       long deadline, char *errbuf, size_t errlen) {
    size_t used = 0;
    size_t header_end = 0;
    long content_length = -1;
    for (;;) {
        if (header_end == 0 && used >= 4) {
            for (size_t i = 3; i < used; i++) {
                if (buf[i - 3] == '\r' && buf[i - 2] == '\n' &&
                    buf[i - 1] == '\r' && buf[i] == '\n') {
                    header_end = i + 1;
                    break;
                }
            }
            if (header_end != 0) {
                long status = lisp_ocsp_parse_status(buf, header_end);
                if (status != 200) {
                    snprintf(errbuf, errlen, "OCSP responder returned HTTP status %ld", status);
                    return -1;
                }
                content_length = lisp_ocsp_parse_content_length(buf, header_end);
                if (content_length > (long)(cap - header_end)) {
                    snprintf(errbuf, errlen, "OCSP response exceeds %zu byte cap", cap);
                    return -1;
                }
            }
        }
        if (header_end != 0 && content_length >= 0 &&
            used - header_end >= (size_t)content_length) {
            memmove(buf, buf + header_end, (size_t)content_length);
            return content_length;
        }
        if (used >= cap) {
            snprintf(errbuf, errlen, "OCSP response exceeds %zu byte cap", cap);
            return -1;
        }
        ssize_t n = recv(fd, buf + used, cap - used, 0);
        if (n > 0) { used += (size_t)n; continue; }
        if (n == 0) {
            if (header_end == 0) {
                snprintf(errbuf, errlen, "OCSP responder closed before headers");
                return -1;
            }
            size_t have = used - header_end;
            if (content_length >= 0) {
                if (have < (size_t)content_length) {
                    snprintf(errbuf, errlen, "OCSP responder response truncated");
                    return -1;
                }
                memmove(buf, buf + header_end, (size_t)content_length);
                return content_length;
            }
            memmove(buf, buf + header_end, have);
            return (long)have;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!lisp_ocsp_wait_fd(fd, POLLIN, deadline)) {
                snprintf(errbuf, errlen, "OCSP responder read timed out");
                return -1;
            }
            continue;
        }
        if (errno == EINTR) continue;
        snprintf(errbuf, errlen, "OCSP responder read failed");
        return -1;
    }
}

// POST a DER OCSP request and return the DER response body in `out`. The
// caller owns `out` and must size it to the configured cap.
static inline long lisp_ocsp_http_post(const char *url,
                                       const unsigned char *body, size_t bodylen,
                                       unsigned char *out, size_t cap,
                                       unsigned int timeout_ms,
                                       char *errbuf, size_t errlen) {
    errbuf[0] = '\0';
    if (url == NULL || url[0] == '\0') {
        snprintf(errbuf, errlen, "no OCSP responder URL");
        return -1;
    }
    if (strlen(url) > 2048) {
        snprintf(errbuf, errlen, "OCSP responder URL is too long");
        return -1;
    }
    for (const unsigned char *u = (const unsigned char *)url; *u != '\0'; u++) {
        if (*u < 0x20 || *u == 0x7F) {
            snprintf(errbuf, errlen, "invalid OCSP responder URL");
            return -1;
        }
    }
    if (!lisp_ocsp_ci_prefix((const unsigned char *)url, strlen(url), "http://")) {
        snprintf(errbuf, errlen, "unsupported OCSP responder URL (http only)");
        return -1;
    }
    char *host = NULL, *port = NULL, *path = NULL;
    int use_ssl = 0;
    if (OCSP_parse_url((char *)url, &host, &port, &path, &use_ssl) != 1) {
        snprintf(errbuf, errlen, "invalid OCSP responder URL");
        return -1;
    }
    long result = -1;
    if (use_ssl) {
        snprintf(errbuf, errlen, "https OCSP responders are not supported");
        goto done_url;
    }
    if (host == NULL || host[0] == '\0') {
        snprintf(errbuf, errlen, "invalid OCSP responder URL");
        goto done_url;
    }
    if (port == NULL || port[0] == '\0') port = (char *)"80";
    if (path == NULL || path[0] == '\0') path = (char *)"/";
    if (path[0] != '/') {
        snprintf(errbuf, errlen, "invalid OCSP responder path");
        goto done_url;
    }
    long deadline = lisp_ocsp_now_ms() + (long)timeout_ms;
    int fd = lisp_ocsp_connect(host, port, deadline, errbuf, errlen);
    if (fd < 0) goto done_url;

    size_t hostcap = strlen(host) + strlen(port) + 8;
    char *hostport = OPENSSL_malloc(hostcap);
    if (hostport == NULL) {
        snprintf(errbuf, errlen, "OCSP request allocation failed");
        close(fd);
        goto done_url;
    }
    if (strcmp(port, "80") == 0) snprintf(hostport, hostcap, "%s", host);
    else snprintf(hostport, hostcap, "%s:%s", host, port);

    size_t reqcap = strlen(path) + strlen(hostport) + bodylen + 256;
    unsigned char *req = OPENSSL_malloc(reqcap);
    if (req == NULL) {
        snprintf(errbuf, errlen, "OCSP request allocation failed");
        OPENSSL_free(hostport);
        close(fd);
        goto done_url;
    }
    int rl = snprintf((char *)req, reqcap,
                      "POST %s HTTP/1.0\r\n"
                      "Host: %s\r\n"
                      "Content-Type: application/ocsp-request\r\n"
                      "Accept: application/ocsp-response\r\n"
                      "Content-Length: %lu\r\n"
                      "Connection: close\r\n\r\n",
                      path, hostport, (unsigned long)bodylen);
    if (rl <= 0 || (size_t)rl + bodylen > reqcap) {
        snprintf(errbuf, errlen, "OCSP request is too large");
        OPENSSL_free(req);
        OPENSSL_free(hostport);
        close(fd);
        goto done_url;
    }
    memcpy(req + rl, body, bodylen);
    size_t reqlen = (size_t)rl + bodylen;
    if (!lisp_ocsp_send_all(fd, req, reqlen, deadline)) {
        snprintf(errbuf, errlen, "OCSP responder write failed");
        OPENSSL_free(req);
        OPENSSL_free(hostport);
        close(fd);
        goto done_url;
    }
    result = lisp_ocsp_read_http(fd, out, cap, deadline, errbuf, errlen);
    OPENSSL_free(req);
    OPENSSL_free(hostport);
    close(fd);
done_url:
    OPENSSL_free(host);
    OPENSSL_free(port);
    OPENSSL_free(path);
    return result;
}

// Fetch and validate the peer's status from up to four AIA OCSP responders.
// Explicit revocation is always fatal. Unavailable data is fatal when
// `require` is set and a visible warning otherwise.
static inline int lisp_ssl_ocsp_fetch(SSL *ssl, int require,
                                      unsigned int timeout_ms, unsigned int max_bytes,
                                      char *errbuf, size_t errlen) {
    errbuf[0] = '\0';
    X509 *leaf = SSL_get1_peer_certificate(ssl);
    if (leaf == NULL) {
        snprintf(errbuf, errlen, "no peer certificate for OCSP");
        return require ? 0 : (lisp_ocsp_warn(errbuf), 1);
    }
    STACK_OF(X509) *chain = SSL_get0_verified_chain(ssl);
    X509 *issuer = (chain != NULL && sk_X509_num(chain) > 1) ? sk_X509_value(chain, 1) : NULL;
    if (issuer == NULL) {
        snprintf(errbuf, errlen, "cannot determine OCSP issuer");
        X509_free(leaf);
        return require ? 0 : (lisp_ocsp_warn(errbuf), 1);
    }
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, leaf, issuer);
    if (id == NULL) {
        snprintf(errbuf, errlen, "OCSP cert id allocation failed");
        X509_free(leaf);
        return require ? 0 : (lisp_ocsp_warn(errbuf), 1);
    }
    unsigned char keybuf[PRISTINE_OCSP_CACHE_KEY_MAX];
    unsigned char *keyp = keybuf;
    int keylen = i2d_OCSP_CERTID(id, &keyp);
    if (keylen <= 0 || keylen > (int)sizeof(keybuf)) {
        snprintf(errbuf, errlen, "OCSP cert id encoding failed");
        OCSP_CERTID_free(id);
        X509_free(leaf);
        return require ? 0 : (lisp_ocsp_warn(errbuf), 1);
    }

    int result = -1;
    int revoked = 0;
    char lasterr[256];
    snprintf(lasterr, sizeof(lasterr), "no OCSP responder URL in certificate");

    long now = lisp_ocsp_now_ms();
    int cached_len = 0;
    unsigned char *cached = lisp_ocsp_cache_lookup(keybuf, keylen, now, &cached_len);
    if (cached != NULL) {
        int rev = 0;
        long ttl = 0;
        if (lisp_ocsp_validate(ssl, cached, cached_len, &rev, &ttl, errbuf, errlen)) {
            result = 1;
            goto done;
        }
        if (rev) { revoked = 1; result = 0; goto done; }
        lisp_ocsp_cache_drop(keybuf, keylen);
    }

    OCSP_REQUEST *req = OCSP_REQUEST_new();
    OCSP_CERTID *reqid = OCSP_cert_to_id(NULL, leaf, issuer);
    if (req == NULL || reqid == NULL || OCSP_request_add0_id(req, reqid) == NULL) {
        OCSP_CERTID_free(reqid);
        OCSP_REQUEST_free(req);
        snprintf(errbuf, errlen, "OCSP request allocation failed");
        result = require ? 0 : (lisp_ocsp_warn(errbuf), 1);
        goto done;
    }
    unsigned char *reqder = NULL;
    int reqlen = i2d_OCSP_REQUEST(req, &reqder);
    if (reqlen <= 0 || reqder == NULL) {
        OPENSSL_free(reqder);
        OCSP_REQUEST_free(req);
        snprintf(errbuf, errlen, "OCSP request encoding failed");
        result = require ? 0 : (lisp_ocsp_warn(errbuf), 1);
        goto done;
    }
    STACK_OF(OPENSSL_STRING) *urls = X509_get1_ocsp(leaf);
    int urlcount = urls == NULL ? 0 : sk_OPENSSL_STRING_num(urls);
    if (urlcount > 4) urlcount = 4;
    for (int i = 0; i < urlcount && result < 0; i++) {
        const char *url = sk_OPENSSL_STRING_value(urls, i);
        unsigned char *body = OPENSSL_malloc(max_bytes);
        if (body == NULL) {
            snprintf(lasterr, sizeof(lasterr), "OCSP response buffer allocation failed");
            continue;
        }
        long blen = lisp_ocsp_http_post(url, reqder, (size_t)reqlen, body, max_bytes,
                                        timeout_ms, lasterr, sizeof(lasterr));
        if (blen > 0) {
            int rev = 0;
            long ttl = 0;
            char verr[256];
            if (lisp_ocsp_validate(ssl, body, blen, &rev, &ttl, verr, sizeof(verr))) {
                lisp_ocsp_cache_store(keybuf, keylen, body, (int)blen, ttl, lisp_ocsp_now_ms());
                result = 1;
            } else if (rev) {
                snprintf(lasterr, sizeof(lasterr), "%s", verr);
                revoked = 1;
                result = 0;
            } else {
                snprintf(lasterr, sizeof(lasterr), "%s", verr);
            }
        }
        OPENSSL_free(body);
    }
    if (urls != NULL) sk_OPENSSL_STRING_pop_free(urls, lisp_ocsp_string_free);
    OPENSSL_free(reqder);
    OCSP_REQUEST_free(req);

    if (result < 0) {
        if (revoked) result = 0;
        else if (require) {
            snprintf(errbuf, errlen, "%s", lasterr);
            result = 0;
        } else {
            lisp_ocsp_warn(lasterr);
            result = 1;
        }
    }
done:
    if (revoked) snprintf(errbuf, errlen, "OCSP certificate status is revoked");
    OCSP_CERTID_free(id);
    X509_free(leaf);
    return result;
}

// require=1 rejects an absent response (hard-fail); require=0 accepts absence
// but still rejects a present malformed/invalid/revoked response. A present
// response is always validated. When absent, the packed policy may allow an
// AIA fetch; a fetched explicit revocation is fatal under every policy.
static inline int lisp_ssl_ocsp_check(SSL *ssl, int require, char *errbuf, size_t errlen) {
    const unsigned char *resp = NULL;
    long len = SSL_get_tlsext_status_ocsp_resp(ssl, &resp);
    lisp_ocsp_policy policy = lisp_ocsp_policy_unpack(
        (uintptr_t)SSL_get_app_data(ssl), require);
    if (resp != NULL && len > 0) {
        int revoked = 0;
        return lisp_ocsp_validate(ssl, resp, len, &revoked, NULL, errbuf, errlen);
    }
    if (!policy.fetch) {
        if (policy.require) {
            snprintf(errbuf, errlen, "no stapled OCSP response");
            return 0;
        }
        lisp_ocsp_warn("no stapled OCSP response");
        return 1;
    }
    return lisp_ssl_ocsp_fetch(ssl, policy.require, policy.timeout_ms,
                               policy.max_bytes, errbuf, errlen);
}

// ---------------------------------------------------------------------------
// Server-side OCSP stapling.
//
// A DER response file is validated once, copied, and attached to the context
// through a private ex-data index whose free callback releases both the copy
// and the wrapper. The status callback hands OpenSSL a fresh copy per
// handshake, as required by SSL_set_tlsext_status_ocsp_resp.
// ---------------------------------------------------------------------------

typedef struct {
    unsigned char *der;
    long len;
} lisp_ocsp_staple;

static inline void lisp_ocsp_staple_free_cb(void *parent, void *ptr,
                                            CRYPTO_EX_DATA *ad, int idx,
                                            long argl, void *argp) {
    (void)parent; (void)ad; (void)idx; (void)argl; (void)argp;
    lisp_ocsp_staple *s = (lisp_ocsp_staple *)ptr;
    if (s == NULL) return;
    if (s->der != NULL) OPENSSL_free(s->der);
    OPENSSL_free(s);
}

// One ex-data index for the whole process. Allocating an index per context
// would grow OpenSSL's global index table for every listener recreate.
static inline int *lisp_ocsp_staple_index_slot(void) {
    static int index = -1;
    return &index;
}

static inline void lisp_ocsp_staple_index_init(void) {
    *lisp_ocsp_staple_index_slot() =
        SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, lisp_ocsp_staple_free_cb);
}

static inline int lisp_ocsp_staple_index(void) {
    static CRYPTO_ONCE once = CRYPTO_ONCE_STATIC_INIT;
    CRYPTO_THREAD_run_once(&once, lisp_ocsp_staple_index_init);
    return *lisp_ocsp_staple_index_slot();
}

// Resolve the issuer of the leaf installed in ctx, for building the CertID
// that a stapled response must cover. SSL_CTX_get0_chain_certs() returns only
// the extra chain certificates; the leaf is not part of that stack. Both the
// leaf and the returned issuer are borrowed from ctx and must not be freed.
// A self-issued (normally self-signed) leaf is its own issuer; this is checked
// by name because X509_check_issued() also enforces keyUsage keyCertSign,
// which an ordinary server leaf lacks.
static inline X509 *lisp_ssl_ctx_staple_issuer(SSL_CTX *ctx, X509 *leaf) {
    STACK_OF(X509) *chain = NULL;
    if (SSL_CTX_get0_chain_certs(ctx, &chain) == 1 && chain != NULL) {
        int count = sk_X509_num(chain);
        for (int i = 0; i < count; i++) {
            X509 *candidate = sk_X509_value(chain, i);
            if (candidate == NULL || X509_cmp(candidate, leaf) == 0) continue;
            if (X509_check_issued(candidate, leaf) == X509_V_OK) return candidate;
        }
    }
    if (X509_NAME_cmp(X509_get_subject_name(leaf), X509_get_issuer_name(leaf)) == 0) {
        return leaf;
    }
    return NULL;
}

static inline int lisp_ocsp_staple_cb(SSL *ssl, void *arg) {
    lisp_ocsp_staple *s = (lisp_ocsp_staple *)arg;
    if (s == NULL || s->der == NULL || s->len <= 0) return SSL_TLSEXT_ERR_NOACK;
    unsigned char *copy = OPENSSL_malloc((size_t)s->len);
    if (copy == NULL) return SSL_TLSEXT_ERR_ALERT_FATAL;
    memcpy(copy, s->der, (size_t)s->len);
    if (SSL_set_tlsext_status_ocsp_resp(ssl, copy, (int)s->len) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

static inline int lisp_ssl_ctx_set_ocsp_response(SSL_CTX *ctx,
                                                 const unsigned char *der, long len,
                                                 char *errbuf, size_t errlen) {
    if (der == NULL || len <= 0) {
        snprintf(errbuf, errlen, "empty OCSP response file");
        return 0;
    }
    if (len > 262144) {
        snprintf(errbuf, errlen, "OCSP response file exceeds 262144 bytes");
        return 0;
    }
    const unsigned char *p = der;
    OCSP_RESPONSE *response = d2i_OCSP_RESPONSE(NULL, &p, len);
    if (response == NULL) {
        snprintf(errbuf, errlen, "malformed OCSP response file");
        return 0;
    }
    OCSP_BASICRESP *basic = NULL;
    if (OCSP_response_status(response) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        snprintf(errbuf, errlen, "OCSP response file status is not successful");
        goto fail;
    }
    basic = OCSP_response_get1_basic(response);
    if (basic == NULL) {
        snprintf(errbuf, errlen, "OCSP response file has no basic response");
        goto fail;
    }
    if (OCSP_resp_count(basic) < 1) {
        snprintf(errbuf, errlen, "OCSP response file has no single response");
        goto fail;
    }
    OCSP_SINGLERESP *single = OCSP_resp_get0(basic, 0);
    int reason = -1;
    ASN1_GENERALIZEDTIME *revtime = NULL, *thisupd = NULL, *nextupd = NULL;
    if (single == NULL) {
        snprintf(errbuf, errlen, "OCSP response file has no status");
        goto fail;
    }
    int status = OCSP_single_get0_status(single, &reason, &revtime, &thisupd, &nextupd);
    if (status == -1) {
        snprintf(errbuf, errlen, "OCSP response file has no status");
        goto fail;
    }
    if (status != V_OCSP_CERTSTATUS_GOOD) {
        snprintf(errbuf, errlen, "OCSP response file status is not good");
        goto fail;
    }
    if (OCSP_check_validity(thisupd, nextupd, 300, -1) != 1) {
        snprintf(errbuf, errlen, "OCSP response file is stale or not yet valid");
        goto fail;
    }
    // The response must cover the certificate this context will present.
    // Coverage is a CertID match (issuer name hash, issuer key hash, and leaf
    // serial); a response signed for some other certificate is rejected even
    // when it is otherwise fresh and good. There is no server-side trust store
    // here: signature/trust validation remains the client's job.
    X509 *leaf = SSL_CTX_get0_certificate(ctx);
    if (leaf == NULL) {
        snprintf(errbuf, errlen, "TLS context has no configured certificate");
        goto fail;
    }
    X509 *issuer = lisp_ssl_ctx_staple_issuer(ctx, leaf);
    if (issuer == NULL) {
        snprintf(errbuf, errlen,
                 "cannot determine the issuer of the configured certificate; "
                 "include the issuer chain in :cert");
        goto fail;
    }
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, leaf, issuer);
    if (id == NULL) {
        snprintf(errbuf, errlen, "OCSP cert id allocation failed");
        goto fail;
    }
    int cover_status = -1;
    ASN1_GENERALIZEDTIME *cover_thisupd = NULL, *cover_nextupd = NULL;
    int covered = OCSP_resp_find_status(basic, id, &cover_status, &reason,
                                        &revtime, &cover_thisupd, &cover_nextupd);
    OCSP_CERTID_free(id);
    if (covered != 1) {
        snprintf(errbuf, errlen, "OCSP response does not cover the configured certificate");
        goto fail;
    }
    if (cover_status != V_OCSP_CERTSTATUS_GOOD) {
        snprintf(errbuf, errlen, "OCSP response file status is not good");
        goto fail;
    }
    if (OCSP_check_validity(cover_thisupd, cover_nextupd, 300, -1) != 1) {
        snprintf(errbuf, errlen, "OCSP response file is stale or not yet valid");
        goto fail;
    }
    OCSP_BASICRESP_free(basic);
    OCSP_RESPONSE_free(response);

    lisp_ocsp_staple *staple = OPENSSL_zalloc(sizeof(*staple));
    if (staple == NULL) {
        snprintf(errbuf, errlen, "OCSP staple allocation failed");
        return 0;
    }
    staple->der = OPENSSL_malloc((size_t)len);
    if (staple->der == NULL) {
        OPENSSL_free(staple);
        snprintf(errbuf, errlen, "OCSP staple allocation failed");
        return 0;
    }
    memcpy(staple->der, der, (size_t)len);
    staple->len = len;
    int idx = lisp_ocsp_staple_index();
    if (idx < 0 || SSL_CTX_set_ex_data(ctx, idx, staple) != 1) {
        OPENSSL_free(staple->der);
        OPENSSL_free(staple);
        snprintf(errbuf, errlen, "cannot attach OCSP staple to context");
        return 0;
    }
    SSL_CTX_set_tlsext_status_cb(ctx, lisp_ocsp_staple_cb);
    SSL_CTX_set_tlsext_status_arg(ctx, staple);
    return 1;

fail:
    OCSP_BASICRESP_free(basic);
    OCSP_RESPONSE_free(response);
    return 0;
}

static inline long lisp_ssl_verify_result(SSL *ssl) {
    return SSL_get_verify_result(ssl);
}


#endif /* PRISTINE_COPENSSL_SHIM_H */
