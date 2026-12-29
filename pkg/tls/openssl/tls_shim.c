/* Minimal C11 memory-BIO shim for pkg/tls/openssl (OpenSSL 3.0+, TLS 1.3 client only).
 *
 * Isolation and ownership properties:
 * - Suppresses implicit OpenSSL config loading via OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG)
 *   before creating any context (OpenSSL 3.0's SSL_CTX_new_ex otherwise opens OPENSSL_CONF or the
 *   system openssl.cnf on first init). Never calls OPENSSL_init_ssl, OSSL_LIB_CTX_load_config,
 *   SSL_CTX_set_default_verify_paths, or X509_STORE_set_default_paths*.
 * - Creates one OSSL_LIB_CTX per provider context with only the "default" provider loaded, and one
 *   SSL_CTX per connection with an explicit X509_STORE populated solely by add_anchor.
 * - Returns opaque heap pointers owned exclusively by live.blood's mutex-guarded SlotMap, which
 *   enforces handle generations, single-caller exclusion per connection, deferred close, and
 *   context teardown only after every connection and in-flight open finishes.
 * - Never retains borrowed caller slice pointers past return, never prints, and never aborts/exits.
 * - Clears the thread-local OpenSSL error queue on entry and calls ERR_clear_error followed by
 *   OPENSSL_thread_stop_ex on every exit path that touches a non-default OSSL_LIB_CTX so persistent
 *   worker threads may safely outlive a provider scope.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#if !defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x30000000L
#error "pkg/tls/openssl requires OpenSSL 3.0 or newer"
#endif
#ifndef OPENSSL_THREADS
#error "pkg/tls/openssl requires OpenSSL built with OPENSSL_THREADS"
#endif

enum {
    STATUS_OK = 0,
    STATUS_NEED_MORE = 1,
    STATUS_ESTABLISHED = 2,
    STATUS_DATA = 3,
    STATUS_HANDLED = 4,
    STATUS_PEER_CLOSED = 5,
    STATUS_SHUTDOWN_SENT = 6,

    STATUS_ERR_INVALID_ARG = -1,
    STATUS_ERR_NOMEM = -2,
    STATUS_ERR_STATE = -5,
    STATUS_ERR_BUF_TOO_SMALL = -6,
    STATUS_ERR_TLS = -7
};

enum {
    NAME_KIND_DNS = 0,
    NAME_KIND_IP4 = 1,
    NAME_KIND_IP6 = 2
};

enum {
    ERR_KIND_NONE = 0,
    ERR_KIND_CERT = 1,
    ERR_KIND_ALERT = 2,
    ERR_KIND_PROTOCOL = 3,
    ERR_KIND_TRUNCATED = 4
};

enum {
    PHASE_CLIENT_HELLO = 0,
    PHASE_SERVER_HELLO = 1,
    PHASE_ENCRYPTED_EXTENSIONS = 2,
    PHASE_CERTIFICATE = 3,
    PHASE_CERTIFICATE_VERIFY = 4,
    PHASE_FINISHED = 5,
    PHASE_CONNECTED = 6
};

enum {
    CERT_BAD_ENCODING = 0,
    CERT_NOT_VERSION3 = 1,
    CERT_UNSUPPORTED_KEY = 2,
    CERT_UNSUPPORTED_SIGNATURE = 3,
    CERT_BAD_SIGNATURE = 4,
    CERT_NOT_YET_VALID = 5,
    CERT_EXPIRED = 6,
    CERT_UNKNOWN_ISSUER = 7,
    CERT_NOT_CA = 8,
    CERT_CA_AS_LEAF = 9,
    CERT_PATH_LEN_EXCEEDED = 10,
    CERT_CHAIN_TOO_DEEP = 11,
    CERT_KEY_USAGE = 12,
    CERT_EXTENDED_KEY_USAGE = 13,
    CERT_UNKNOWN_CRITICAL_EXT = 14,
    CERT_NAME_MISMATCH = 15,
    CERT_NAME_CONSTRAINTS = 16
};

enum {
    RULE_BAD_RECORD = 0,
    RULE_RECORD_OVERFLOW = 1,
    RULE_BAD_RECORD_MAC = 2,
    RULE_SEQ_OVERFLOW = 3,
    RULE_UNEXPECTED_MESSAGE = 4,
    RULE_DECODE = 5,
    RULE_ILLEGAL_PARAMETER = 6,
    RULE_VERSION_DOWNGRADE = 7,
    RULE_UNSUPPORTED_EXTENSION = 8,
    RULE_MISSING_EXTENSION = 9,
    RULE_NO_APPLICATION_PROTOCOL = 10,
    RULE_NO_COMMON_SUITE = 11,
    RULE_NO_COMMON_SIGNATURE = 12,
    RULE_NO_COMMON_GROUP = 13,
    RULE_BAD_KEY_SHARE = 14,
    RULE_BAD_SIGNATURE_SCHEME = 15,
    RULE_BAD_CERTIFICATE_VERIFY = 16,
    RULE_BAD_FINISHED = 17,
    RULE_CHAIN_TOO_LARGE = 18,
    RULE_RENEGOTIATION = 19,
    RULE_BAD_CHANGE_CIPHER_SPEC = 20,
    RULE_INTERNAL_ERROR = 21
};

enum {
    STATE_INIT = 0,
    STATE_HANDSHAKING = 1,
    STATE_ESTABLISHED = 2,
    STATE_CLOSED = 3,
    STATE_FAILED = 4
};

#define MAX_PLAIN_RECORD 16384u
#define MAX_WRITE_CHUNK (MAX_PLAIN_RECORD * 64u)
#define MAX_DNS_LEN 253u
#define MAX_ALPN_PROTO_LEN 255u
#define MAX_CERT_LIST_BYTES 65536L
/* Matches pkg/tls X509_MAX_DEPTH = 8 (1 leaf + up to 7 intermediates below the anchor). */
#define MAX_VERIFY_DEPTH 7
#define MAX_SIG_SCHEMES 9u

static const char TLS13_CIPHERSUITES[] =
    "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
static const char TLS13_GROUPS[] = "X25519:P-256:P-384";
/* Matches tls.SIG_CERT_ONLY (RFC 8446 section 4.2.3): offered for certificate signatures only;
 * OpenSSL and map_peer_sig_scheme both reject RSASSA-PKCS1-v1_5 in TLS 1.3 CertificateVerify. */
static const char CERT_ONLY_SIGALGS[] = ":rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512";

typedef struct {
    uint32_t kind;
    uint32_t code;
    uint32_t phase;
    uint32_t depth;
} raw_error;

typedef struct {
    uint64_t consumed;
    uint64_t tx_pending;
    int64_t not_after;
    uint32_t verified_count;
    uint32_t chain_len;
    uint16_t suite_code;
    uint16_t group_code;
    uint16_t scheme_code;
    uint16_t alpn_len;
} raw_step_out;

typedef struct {
    uint64_t consumed;
    uint64_t plain_len;
    uint64_t tx_pending;
    uint32_t has_pending;
    uint32_t peer_closed;
} raw_open_out;

_Static_assert(sizeof(void *) <= sizeof(uint64_t), "opaque handle fits in u64");
_Static_assert(sizeof(raw_error) == 16u, "raw_error ABI size");
_Static_assert(sizeof(raw_step_out) == 40u, "raw_step_out ABI size");
_Static_assert(offsetof(raw_step_out, suite_code) == 32u, "raw_step_out suite_code offset");
_Static_assert(sizeof(raw_open_out) == 32u, "raw_open_out ABI size");

typedef struct blood_tls_ctx {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *default_prov;
} blood_tls_ctx;

typedef struct blood_tls_conn {
    OSSL_LIB_CTX *libctx; /* borrowed from owning blood_tls_ctx; outlives this connection */
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    BIO *rbio; /* owned by ssl once SSL_set_bio runs */
    BIO *wbio; /* owned by ssl once SSL_set_bio runs */
    uint8_t *alpn_wire;
    size_t alpn_len;
    int verify_err;
    uint8_t verify_depth;
    uint8_t rx_alert_seen;
    uint8_t rx_alert_code;
    uint8_t saw_app_data;
    uint8_t peer_closed;
    uint8_t state;
} blood_tls_conn;

static void leave_libctx(OSSL_LIB_CTX *libctx) {
    ERR_clear_error();
    if (libctx != NULL) OPENSSL_thread_stop_ex(libctx);
}

static void set_proto_err(raw_error *err, uint32_t rule, uint32_t phase) {
    if (err == NULL) return;
    err->kind = ERR_KIND_PROTOCOL;
    err->code = rule;
    err->phase = phase;
    err->depth = 0u;
}

static void set_cert_err(raw_error *err, uint32_t fault, uint32_t depth) {
    if (err == NULL) return;
    err->kind = ERR_KIND_CERT;
    err->code = fault;
    err->phase = PHASE_CERTIFICATE;
    err->depth = depth > 255u ? 255u : depth;
}

static void set_alert_err(raw_error *err, uint8_t code, uint32_t phase) {
    if (err == NULL) return;
    err->kind = ERR_KIND_ALERT;
    err->code = (uint32_t)code;
    err->phase = phase;
    err->depth = 0u;
}

static void clear_err(raw_error *err) {
    if (err != NULL) memset(err, 0, sizeof(*err));
}

static void ctx_destroy(blood_tls_ctx *ctx) {
    if (ctx == NULL) return;
    /* Stop per-thread state (such as DRBGs) while the provider is still loaded, then again
     * right before freeing libctx in case unloading touched thread-local state. */
    leave_libctx(ctx->libctx);
    if (ctx->default_prov != NULL) (void)OSSL_PROVIDER_unload(ctx->default_prov);
    if (ctx->libctx != NULL) {
        leave_libctx(ctx->libctx);
        OSSL_LIB_CTX_free(ctx->libctx);
    }
    ERR_clear_error();
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
}

static void conn_destroy(blood_tls_conn *c) {
    if (c == NULL) return;
    if (c->wbio != NULL) (void)BIO_reset(c->wbio);
    if (c->ssl != NULL) SSL_free(c->ssl);
    if (c->ssl_ctx != NULL) SSL_CTX_free(c->ssl_ctx);
    if (c->alpn_wire != NULL) {
        OPENSSL_cleanse(c->alpn_wire, c->alpn_len);
        free(c->alpn_wire);
    }
    OPENSSL_cleanse(c, sizeof(*c));
    free(c);
}

static int fits_time_t(int64_t secs, time_t *out) {
    const int is_unsigned = ((time_t)-1 > (time_t)0);
    if (is_unsigned && secs < 0) return 0;
    if (sizeof(time_t) < sizeof(int64_t)) {
        if (sizeof(time_t) != 4u) return 0;
        if (is_unsigned) {
            if (secs > (int64_t)UINT32_MAX) return 0;
        } else if (secs < (int64_t)INT32_MIN || secs > (int64_t)INT32_MAX) {
            return 0;
        }
    }
    *out = (time_t)secs;
    return 1;
}

static int alpn_wire_contains(const uint8_t *wire, size_t wire_len,
                              const uint8_t *proto, size_t proto_len) {
    size_t off = 0u;
    while (off < wire_len) {
        size_t plen = (size_t)wire[off];
        if (plen > wire_len - off - 1u) return 0;
        if (plen == proto_len && memcmp(wire + off + 1u, proto, plen) == 0) return 1;
        off += 1u + plen;
    }
    return 0;
}

static const char *sig_code_name(uint16_t code) {
    switch (code) {
        case 0x0403u: return "ecdsa_secp256r1_sha256";
        case 0x0503u: return "ecdsa_secp384r1_sha384";
        case 0x0807u: return "ed25519";
        case 0x0804u: return "rsa_pss_rsae_sha256";
        case 0x0805u: return "rsa_pss_rsae_sha384";
        case 0x0806u: return "rsa_pss_rsae_sha512";
        case 0x0809u: return "rsa_pss_pss_sha256";
        case 0x080au: return "rsa_pss_pss_sha384";
        case 0x080bu: return "rsa_pss_pss_sha512";
        default: return NULL;
    }
}

static int format_sigalgs(const uint16_t *codes, size_t count, char *buf, size_t cap) {
    if (codes == NULL || count == 0u || count > MAX_SIG_SCHEMES) return 0;
    size_t pos = 0u;
    for (size_t i = 0u; i < count; i++) {
        const char *name = sig_code_name(codes[i]);
        if (name == NULL) return 0;
        size_t nlen = strlen(name);
        size_t need = nlen + (i > 0u ? 1u : 0u);
        if (need >= cap - pos) return 0;
        if (i > 0u) buf[pos++] = ':';
        memcpy(buf + pos, name, nlen);
        pos += nlen;
    }
    size_t suffix_len = sizeof(CERT_ONLY_SIGALGS) - 1u;
    if (suffix_len + 1u > cap - pos) return 0;
    memcpy(buf + pos, CERT_ONLY_SIGALGS, suffix_len + 1u);
    return 1;
}

/* Returns X509_V_OK iff cert has valid extensions and basicConstraints CA:TRUE. */
static int check_issuer_ca(X509 *cert) {
    if (cert == NULL) return X509_V_ERR_INVALID_CA;
    int is_ca = X509_check_ca(cert);
    uint32_t ex_flags = X509_get_extension_flags(cert);
    if ((ex_flags & EXFLAG_INVALID) != 0u) return X509_V_ERR_INVALID_EXTENSION;
    if (is_ca != 1 || (ex_flags & EXFLAG_CA) == 0u) return X509_V_ERR_INVALID_CA;
    return X509_V_OK;
}

/* Requires basicConstraints CA:TRUE on issuers (depth >= 1) and records failure code and depth.
 * Never turns a failed preverify_ok into success. */
static int verify_record_cb(int preverify_ok, X509_STORE_CTX *xctx) {
    if (xctx == NULL) return 0;
    int depth = X509_STORE_CTX_get_error_depth(xctx);
    if (preverify_ok && depth >= 1) {
        int verr = check_issuer_ca(X509_STORE_CTX_get_current_cert(xctx));
        if (verr != X509_V_OK) {
            X509_STORE_CTX_set_error(xctx, verr);
            preverify_ok = 0;
        }
    }
    if (!preverify_ok) {
        int idx = SSL_get_ex_data_X509_STORE_CTX_idx();
        SSL *ssl = (idx >= 0) ? (SSL *)X509_STORE_CTX_get_ex_data(xctx, idx) : NULL;
        blood_tls_conn *c = (ssl != NULL) ? (blood_tls_conn *)SSL_get_app_data(ssl) : NULL;
        if (c != NULL) {
            c->verify_err = X509_STORE_CTX_get_error(xctx);
            c->verify_depth = (depth < 0) ? 0u : (depth > 255 ? 255u : (uint8_t)depth);
        }
    }
    return preverify_ok;
}

static void info_alert_cb(const SSL *ssl, int where, int ret) {
    if ((where & SSL_CB_READ_ALERT) != SSL_CB_READ_ALERT || ssl == NULL) return;
    blood_tls_conn *c = (blood_tls_conn *)SSL_get_app_data(ssl);
    if (c == NULL) return;
    int level = (ret >> 8) & 0xff;
    int desc = ret & 0xff;
    if (level == SSL3_AL_FATAL ||
        (desc != SSL_AD_CLOSE_NOTIFY && desc != SSL_AD_USER_CANCELLED)) {
        c->rx_alert_seen = 1u;
        c->rx_alert_code = (uint8_t)desc;
    }
}

/* Marks authenticated inbound TLS 1.3 application-data records so empty ones report STATUS_DATA. */
static void msg_record_cb(int write_p, int version, int content_type,
                          const void *buf, size_t len, SSL *ssl, void *arg) {
    (void)version;
    (void)arg;
    if (write_p == 0 && content_type == SSL3_RT_INNER_CONTENT_TYPE &&
        len == 1u && buf != NULL && ssl != NULL &&
        ((const uint8_t *)buf)[0] == SSL3_RT_APPLICATION_DATA) {
        blood_tls_conn *c = (blood_tls_conn *)SSL_get_app_data(ssl);
        if (c != NULL) c->saw_app_data = 1u;
    }
}

static uint32_t current_phase(const blood_tls_conn *c, uint32_t fallback) {
    if (c->state == STATE_ESTABLISHED) return PHASE_CONNECTED;
    switch (SSL_get_state(c->ssl)) {
        case TLS_ST_BEFORE:
        case TLS_ST_CW_CLNT_HELLO:
            return PHASE_CLIENT_HELLO;
        case TLS_ST_CR_SRVR_HELLO:
        case TLS_ST_CR_CHANGE:
        case TLS_ST_CW_CHANGE:
            return PHASE_SERVER_HELLO;
        case TLS_ST_CR_ENCRYPTED_EXTENSIONS:
            return PHASE_ENCRYPTED_EXTENSIONS;
        case TLS_ST_CR_CERT_REQ:
        case TLS_ST_CR_CERT:
        case TLS_ST_CR_CERT_STATUS:
            return PHASE_CERTIFICATE;
        case TLS_ST_CR_CERT_VRFY:
            return PHASE_CERTIFICATE_VERIFY;
        case TLS_ST_CR_FINISHED:
        case TLS_ST_CW_CERT:
        case TLS_ST_CW_CERT_VRFY:
        case TLS_ST_CW_FINISHED:
            return PHASE_FINISHED;
        case TLS_ST_OK:
        case TLS_ST_CR_SESSION_TICKET:
        case TLS_ST_CR_KEY_UPDATE:
        case TLS_ST_CW_KEY_UPDATE:
            return PHASE_CONNECTED;
        default:
            return fallback;
    }
}

static void map_verify_error(long vr, uint32_t depth, raw_error *err) {
    switch (vr) {
        case X509_V_ERR_CERT_NOT_YET_VALID:
            set_cert_err(err, CERT_NOT_YET_VALID, depth); return;
        case X509_V_ERR_CERT_HAS_EXPIRED:
            set_cert_err(err, CERT_EXPIRED, depth); return;
        case X509_V_ERR_HOSTNAME_MISMATCH:
        case X509_V_ERR_IP_ADDRESS_MISMATCH:
            set_cert_err(err, CERT_NAME_MISMATCH, depth); return;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
        case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
        case X509_V_ERR_CERT_UNTRUSTED:
        case X509_V_ERR_CERT_REJECTED:
        case X509_V_ERR_CERT_REVOKED:
        case X509_V_ERR_SUBJECT_ISSUER_MISMATCH:
        case X509_V_ERR_AKID_SKID_MISMATCH:
        case X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH:
        case X509_V_ERR_NO_ISSUER_PUBLIC_KEY:
            set_cert_err(err, CERT_UNKNOWN_ISSUER, depth); return;
        case X509_V_ERR_CERT_SIGNATURE_FAILURE:
        case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE:
            set_cert_err(err, CERT_BAD_SIGNATURE, depth); return;
        case X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM:
        case X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH:
        case X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY:
        case X509_V_ERR_CA_MD_TOO_WEAK:
            set_cert_err(err, CERT_UNSUPPORTED_SIGNATURE, depth); return;
        case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY:
        case X509_V_ERR_EE_KEY_TOO_SMALL:
        case X509_V_ERR_CA_KEY_TOO_SMALL:
        case X509_V_ERR_EC_KEY_EXPLICIT_PARAMS:
            set_cert_err(err, CERT_UNSUPPORTED_KEY, depth); return;
        case X509_V_ERR_INVALID_CA:
        case X509_V_ERR_PATHLEN_INVALID_FOR_NON_CA:
        case X509_V_ERR_CA_BCONS_NOT_CRITICAL:
            set_cert_err(err, CERT_NOT_CA, depth); return;
        case X509_V_ERR_INVALID_NON_CA:
            set_cert_err(err, CERT_CA_AS_LEAF, depth); return;
        case X509_V_ERR_PATH_LENGTH_EXCEEDED:
        case X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED:
            set_cert_err(err, CERT_PATH_LEN_EXCEEDED, depth); return;
        case X509_V_ERR_CERT_CHAIN_TOO_LONG:
            set_cert_err(err, CERT_CHAIN_TOO_DEEP, depth); return;
        case X509_V_ERR_KEYUSAGE_NO_CERTSIGN:
        case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE:
        case X509_V_ERR_PATHLEN_WITHOUT_KU_KEY_CERT_SIGN:
        case X509_V_ERR_KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA:
        case X509_V_ERR_CA_CERT_MISSING_KEY_USAGE:
            set_cert_err(err, CERT_KEY_USAGE, depth); return;
        case X509_V_ERR_INVALID_PURPOSE:
            set_cert_err(err, CERT_EXTENDED_KEY_USAGE, depth); return;
        case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION:
            set_cert_err(err, CERT_UNKNOWN_CRITICAL_EXT, depth); return;
        case X509_V_ERR_PERMITTED_VIOLATION:
        case X509_V_ERR_EXCLUDED_VIOLATION:
        case X509_V_ERR_SUBTREE_MINMAX:
        case X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE:
        case X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX:
        case X509_V_ERR_UNSUPPORTED_NAME_SYNTAX:
            set_cert_err(err, CERT_NAME_CONSTRAINTS, depth); return;
        case X509_V_ERR_EXTENSIONS_REQUIRE_VERSION_3:
            set_cert_err(err, CERT_NOT_VERSION3, depth); return;
        case X509_V_ERR_OUT_OF_MEM:
        case X509_V_ERR_INVALID_CALL:
        case X509_V_ERR_STORE_LOOKUP:
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CERTIFICATE); return;
        case X509_V_ERR_INVALID_EXTENSION:
        default:
            set_cert_err(err, CERT_BAD_ENCODING, depth); return;
    }
}

static uint32_t map_ssl_reason(int reason, uint32_t phase) {
    switch (reason) {
        case SSL_R_DECRYPTION_FAILED:
        case SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC:
            return RULE_BAD_RECORD_MAC;
        case SSL_R_PACKET_LENGTH_TOO_LONG:
        case SSL_R_ENCRYPTED_LENGTH_TOO_LONG:
        case SSL_R_DATA_LENGTH_TOO_LONG:
            return RULE_RECORD_OVERFLOW;
        case SSL_R_BAD_RECORD_TYPE:
        case SSL_R_RECORD_LENGTH_MISMATCH:
        case SSL_R_UNEXPECTED_RECORD:
            return RULE_BAD_RECORD;
        case SSL_R_BAD_CHANGE_CIPHER_SPEC:
        case SSL_R_UNEXPECTED_CCS_MESSAGE:
            return RULE_BAD_CHANGE_CIPHER_SPEC;
        case SSL_R_UNEXPECTED_MESSAGE:
        case SSL_R_TOO_MANY_KEY_UPDATES:
            return RULE_UNEXPECTED_MESSAGE;
        case SSL_R_BAD_PACKET:
        case SSL_R_BAD_PACKET_LENGTH:
        case SSL_R_BAD_LENGTH:
        case SSL_R_LENGTH_MISMATCH:
        case SSL_R_BAD_DIGEST_LENGTH:
            return RULE_DECODE;
        case SSL_R_UNSUPPORTED_PROTOCOL:
        case SSL_R_VERSION_TOO_LOW:
        case SSL_R_VERSION_TOO_HIGH:
        case SSL_R_WRONG_VERSION_NUMBER:
        case SSL_R_NO_PROTOCOLS_AVAILABLE:
        case SSL_R_INAPPROPRIATE_FALLBACK:
            return RULE_VERSION_DOWNGRADE;
        case SSL_R_UNSOLICITED_EXTENSION:
            return RULE_UNSUPPORTED_EXTENSION;
        case SSL_R_MISSING_SIGALGS_EXTENSION:
        case SSL_R_MISSING_SUPPORTED_GROUPS_EXTENSION:
            return RULE_MISSING_EXTENSION;
        case SSL_R_NO_APPLICATION_PROTOCOL:
            return RULE_NO_APPLICATION_PROTOCOL;
        case SSL_R_NO_SHARED_CIPHER:
        case SSL_R_NO_CIPHERS_AVAILABLE:
            return RULE_NO_COMMON_SUITE;
        case SSL_R_NO_SHARED_SIGNATURE_ALGORITHMS:
        case SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM:
            return RULE_NO_COMMON_SIGNATURE;
        case SSL_R_NO_SHARED_GROUPS:
        case SSL_R_NO_SUITABLE_KEY_SHARE:
            return RULE_NO_COMMON_GROUP;
        case SSL_R_BAD_KEY_SHARE:
            return RULE_BAD_KEY_SHARE;
        case SSL_R_WRONG_SIGNATURE_TYPE:
            return RULE_BAD_SIGNATURE_SCHEME;
        case SSL_R_BAD_SIGNATURE:
            return RULE_BAD_CERTIFICATE_VERIFY;
        case SSL_R_DIGEST_CHECK_FAILED:
            return RULE_BAD_FINISHED;
        case SSL_R_EXCESSIVE_MESSAGE_SIZE:
            return (phase == PHASE_CERTIFICATE) ? RULE_CHAIN_TOO_LARGE : RULE_DECODE;
        case SSL_R_BAD_EXTENSION:
        case SSL_R_INVALID_ALERT:
            return RULE_ILLEGAL_PARAMETER;
        case SSL_R_RENEGOTIATE_EXT_TOO_LONG:
        case SSL_R_RENEGOTIATION_ENCODING_ERR:
        case SSL_R_RENEGOTIATION_MISMATCH:
        case SSL_R_POST_HANDSHAKE_AUTH_ENCODING_ERR:
            return RULE_RENEGOTIATION;
        default:
            return RULE_INTERNAL_ERROR;
    }
}

static void capture_ssl_error(const blood_tls_conn *c, int ssl_err,
                              uint32_t fallback, raw_error *err) {
    uint32_t phase = current_phase(c, fallback);
    int ssl_reason = 0;
    unsigned long code = 0;
    while ((code = ERR_get_error()) != 0u) {
        if (ERR_GET_LIB(code) == ERR_LIB_SSL) {
            int r = ERR_GET_REASON(code);
            if (r == SSL_R_CERTIFICATE_VERIFY_FAILED ||
                (ssl_reason == 0 && r != SSL_R_MISSING_FATAL)) {
                ssl_reason = r;
            }
        }
    }
    if (c->rx_alert_seen) {
        set_alert_err(err, c->rx_alert_code, phase);
        return;
    }
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
        if ((SSL_get_shutdown(c->ssl) & SSL_RECEIVED_SHUTDOWN) != 0) {
            set_alert_err(err, (uint8_t)SSL_AD_CLOSE_NOTIFY, phase);
        } else if (err != NULL) {
            err->kind = ERR_KIND_TRUNCATED;
            err->code = 0u;
            err->phase = phase;
            err->depth = 0u;
        }
        return;
    }
    long vr = SSL_get_verify_result(c->ssl);
    if (c->state != STATE_ESTABLISHED && vr != X509_V_OK &&
        (ssl_reason == SSL_R_CERTIFICATE_VERIFY_FAILED || c->verify_err != X509_V_OK)) {
        uint32_t depth = (c->verify_err == vr) ? (uint32_t)c->verify_depth : 0u;
        map_verify_error(vr, depth, err);
        return;
    }
    if (ssl_reason >= SSL_AD_REASON_OFFSET && ssl_reason <= SSL_AD_REASON_OFFSET + 255) {
        set_alert_err(err, (uint8_t)(ssl_reason - SSL_AD_REASON_OFFSET), phase);
        return;
    }
    set_proto_err(err, map_ssl_reason(ssl_reason, phase), phase);
}

static int asn1_time_to_unix(const ASN1_TIME *t, int64_t *out) {
    if (t == NULL) return 0;
    ASN1_TIME *epoch = ASN1_TIME_new();
    if (epoch == NULL) return 0;
    int ok = 0;
    int days = 0;
    int secs = 0;
    if (ASN1_TIME_set_string_X509(epoch, "19700101000000Z") == 1 &&
        ASN1_TIME_diff(&days, &secs, epoch, t) == 1) {
        int64_t d = (int64_t)days;
        int64_t s = (int64_t)secs;
        if (d <= INT64_MAX / 86400 && d >= INT64_MIN / 86400) {
            int64_t base = d * 86400;
            if ((s >= 0 && base <= INT64_MAX - s) || (s < 0 && base >= INT64_MIN - s)) {
                *out = base + s;
                ok = 1;
            }
        }
    }
    ASN1_TIME_free(epoch);
    return ok;
}

static uint16_t map_group_nid(long nid) {
    switch (nid) {
        case NID_X25519: return 0x001du;
        case NID_X9_62_prime256v1: return 0x0017u;
        case NID_secp384r1: return 0x0018u;
        default: return 0u;
    }
}

static uint16_t map_peer_sig_scheme(SSL *ssl, const X509 *leaf) {
    int md_nid = NID_undef;
    int type_nid = NID_undef;
    if (SSL_get_peer_signature_nid(ssl, &md_nid) != 1 ||
        SSL_get_peer_signature_type_nid(ssl, &type_nid) != 1) {
        return 0u;
    }
    EVP_PKEY *pk = X509_get0_pubkey(leaf);
    if (pk == NULL) return 0u;
    int pk_id = EVP_PKEY_get_id(pk);
    if (type_nid == EVP_PKEY_ED25519 && pk_id == EVP_PKEY_ED25519 && md_nid == NID_undef) {
        return 0x0807u;
    }
    if (type_nid == EVP_PKEY_EC && pk_id == EVP_PKEY_EC) {
        char gname[64];
        size_t glen = 0u;
        if (EVP_PKEY_get_group_name(pk, gname, sizeof(gname), &glen) != 1) return 0u;
        int gnid = OBJ_txt2nid(gname);
        if (md_nid == NID_sha256 && gnid == NID_X9_62_prime256v1) return 0x0403u;
        if (md_nid == NID_sha384 && gnid == NID_secp384r1) return 0x0503u;
        return 0u;
    }
    if (type_nid == EVP_PKEY_RSA_PSS && (pk_id == EVP_PKEY_RSA || pk_id == EVP_PKEY_RSA_PSS)) {
        int is_pss_key = (pk_id == EVP_PKEY_RSA_PSS);
        if (md_nid == NID_sha256) return is_pss_key ? 0x0809u : 0x0804u;
        if (md_nid == NID_sha384) return is_pss_key ? 0x080au : 0x0805u;
        if (md_nid == NID_sha512) return is_pss_key ? 0x080bu : 0x0806u;
    }
    return 0u;
}

static int extract_peer_info(blood_tls_conn *c, uint8_t *alpn_out, size_t alpn_cap,
                             raw_step_out *out, raw_error *err) {
    if (SSL_version(c->ssl) != TLS1_3_VERSION) {
        set_proto_err(err, RULE_VERSION_DOWNGRADE, PHASE_SERVER_HELLO);
        return 0;
    }
    long vr = SSL_get_verify_result(c->ssl);
    if (vr != X509_V_OK) {
        map_verify_error(vr, (uint32_t)c->verify_depth, err);
        return 0;
    }
    STACK_OF(X509) *chain = SSL_get0_verified_chain(c->ssl);
    int count = (chain != NULL) ? sk_X509_num(chain) : 0;
    if (count <= 0) {
        set_cert_err(err, CERT_UNKNOWN_ISSUER, 0u);
        return 0;
    }
    /* pkg/tls PeerInfo.chain_len excludes the signing anchor; a pinned leaf has length 1. */
    int chain_len = (count == 1) ? 1 : (count - 1);
    if (chain_len > 255 || count > 256) {
        set_cert_err(err, CERT_CHAIN_TOO_DEEP, 255u);
        return 0;
    }
    X509 *leaf = sk_X509_value(chain, 0);
    if (leaf == NULL) {
        set_cert_err(err, CERT_UNKNOWN_ISSUER, 0u);
        return 0;
    }
    /* Match pkg/tls: reject any CA certificate as the leaf, including a pinned anchor.
     * X509_check_ca returns 0 for CA:TRUE when keyUsage omits keyCertSign, so also check
     * EXFLAG_CA (and EXFLAG_INVALID) via X509_get_extension_flags. */
    int is_ca = X509_check_ca(leaf);
    uint32_t ex_flags = X509_get_extension_flags(leaf);
    if ((ex_flags & EXFLAG_INVALID) != 0u) {
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        return 0;
    }
    if (is_ca != 0 || (ex_flags & EXFLAG_CA) != 0u) {
        set_cert_err(err, CERT_CA_AS_LEAF, 0u);
        return 0;
    }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(c->ssl);
    uint16_t suite = (cipher != NULL) ? SSL_CIPHER_get_protocol_id(cipher) : 0u;
    if (suite != 0x1301u && suite != 0x1302u && suite != 0x1303u) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_SERVER_HELLO);
        return 0;
    }
    uint16_t group = map_group_nid(SSL_get_negotiated_group(c->ssl));
    if (group == 0u) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_SERVER_HELLO);
        return 0;
    }
    uint16_t scheme = map_peer_sig_scheme(c->ssl, leaf);
    if (scheme == 0u) {
        set_proto_err(err, RULE_BAD_SIGNATURE_SCHEME, PHASE_CERTIFICATE_VERIFY);
        return 0;
    }
    int64_t not_after = 0;
    if (!asn1_time_to_unix(X509_get0_notAfter(leaf), &not_after)) {
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        return 0;
    }
    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0u;
    SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
    if (alpn_len > 0u) {
        if (c->alpn_len == 0u) {
            set_proto_err(err, RULE_UNSUPPORTED_EXTENSION, PHASE_ENCRYPTED_EXTENSIONS);
            return 0;
        }
        if (alpn == NULL || alpn_len > MAX_ALPN_PROTO_LEN ||
            !alpn_wire_contains(c->alpn_wire, c->alpn_len, alpn, (size_t)alpn_len)) {
            set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_ENCRYPTED_EXTENSIONS);
            return 0;
        }
        if (alpn_out == NULL || (size_t)alpn_len > alpn_cap) {
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_ENCRYPTED_EXTENSIONS);
            return 0;
        }
        memcpy(alpn_out, alpn, (size_t)alpn_len);
    }
    out->not_after = not_after;
    out->verified_count = (uint32_t)count;
    out->chain_len = (uint32_t)chain_len;
    out->suite_code = suite;
    out->group_code = group;
    out->scheme_code = scheme;
    out->alpn_len = (uint16_t)alpn_len;
    return 1;
}

static int ssl_write_all(blood_tls_conn *c, const uint8_t *data, size_t len, raw_error *err) {
    size_t off = 0u;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > MAX_WRITE_CHUNK) chunk = MAX_WRITE_CHUNK;
        size_t written = 0u;
        ERR_clear_error();
        int wr = SSL_write_ex(c->ssl, data + off, chunk, &written);
        if (wr != 1 || written != chunk) {
            int se = SSL_get_error(c->ssl, wr);
            capture_ssl_error(c, se, PHASE_CONNECTED, err);
            c->state = STATE_FAILED;
            return 0;
        }
        off += written;
    }
    return 1;
}

blood_tls_ctx *blood_tls_ctx_new(void) {
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
        ERR_clear_error();
        return NULL;
    }
    ERR_clear_error();
    blood_tls_ctx *ctx = calloc(1u, sizeof(*ctx));
    if (ctx == NULL) {
        ERR_clear_error();
        return NULL;
    }
    ctx->libctx = OSSL_LIB_CTX_new();
    if (ctx->libctx == NULL) {
        ctx_destroy(ctx);
        return NULL;
    }
    ctx->default_prov = OSSL_PROVIDER_load(ctx->libctx, "default");
    if (ctx->default_prov == NULL) {
        ctx_destroy(ctx);
        return NULL;
    }
    leave_libctx(ctx->libctx);
    return ctx;
}

void blood_tls_ctx_free(blood_tls_ctx *ctx) {
    if (ctx == NULL) return;
    ctx_destroy(ctx);
}

static int configure_server_name(SSL *ssl, X509_VERIFY_PARAM *param,
                                 uint32_t name_kind, const uint8_t *name, size_t name_len) {
    if (name == NULL) return 0;
    X509_VERIFY_PARAM_set_hostflags(
        param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (name_kind == NAME_KIND_DNS) {
        if (name_len == 0u || name_len > MAX_DNS_LEN) return 0;
        char host[MAX_DNS_LEN + 1u];
        memcpy(host, name, name_len);
        host[name_len] = '\0';
        int ok = (SSL_set_tlsext_host_name(ssl, host) == 1 &&
                  X509_VERIFY_PARAM_set1_host(param, host, name_len) == 1);
        OPENSSL_cleanse(host, name_len + 1u);
        return ok;
    }
    /* RFC 6066: never send SNI for IP literals. */
    if (name_kind == NAME_KIND_IP4 && name_len == 4u) {
        return X509_VERIFY_PARAM_set1_ip(param, name, 4u) == 1;
    }
    if (name_kind == NAME_KIND_IP6 && name_len == 16u) {
        return X509_VERIFY_PARAM_set1_ip(param, name, 16u) == 1;
    }
    return 0;
}

blood_tls_conn *blood_tls_conn_new(blood_tls_ctx *ctx,
                                   uint32_t name_kind, const uint8_t *name, size_t name_len,
                                   const uint8_t *alpn_wire, size_t alpn_len,
                                   const uint16_t *sig_codes, size_t sig_count,
                                   int64_t now_secs, raw_error *err) {
    clear_err(err);
    if (ctx == NULL || ctx->libctx == NULL) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        return NULL;
    }
    time_t check_time = 0;
    char sigalgs[320];
    if (name == NULL ||
        (alpn_len > 0u && (alpn_wire == NULL || alpn_len > (size_t)UINT_MAX)) ||
        !fits_time_t(now_secs, &check_time) ||
        !format_sigalgs(sig_codes, sig_count, sigalgs, sizeof(sigalgs))) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_CLIENT_HELLO);
        return NULL;
    }

    OSSL_LIB_CTX *libctx = ctx->libctx;
    ERR_clear_error();
    uint32_t fail_rule = RULE_INTERNAL_ERROR;
    blood_tls_conn *c = calloc(1u, sizeof(*c));
    if (c == NULL) goto fail;
    c->libctx = libctx;
    c->verify_err = X509_V_OK;
    c->state = STATE_INIT;

    if (alpn_len > 0u) {
        c->alpn_wire = malloc(alpn_len);
        if (c->alpn_wire == NULL) goto fail;
        memcpy(c->alpn_wire, alpn_wire, alpn_len);
        c->alpn_len = alpn_len;
    }

    c->ssl_ctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    if (c->ssl_ctx == NULL) goto fail;
    if (SSL_CTX_get_security_level(c->ssl_ctx) < 2) {
        SSL_CTX_set_security_level(c->ssl_ctx, 2);
    }
    if (SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(c->ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(c->ssl_ctx, TLS13_CIPHERSUITES) != 1 ||
        SSL_CTX_set1_groups_list(c->ssl_ctx, TLS13_GROUPS) != 1) {
        goto fail;
    }
    if (SSL_CTX_set1_sigalgs_list(c->ssl_ctx, sigalgs) != 1) {
        fail_rule = RULE_ILLEGAL_PARAMETER;
        goto fail;
    }
    /* No session caching or resumption; TLS 1.3 NewSessionTicket records are discarded. */
    (void)SSL_CTX_set_session_cache_mode(c->ssl_ctx, SSL_SESS_CACHE_OFF);
    (void)SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_TICKET);
    (void)SSL_CTX_clear_mode(c->ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    (void)SSL_CTX_set_max_cert_list(c->ssl_ctx, MAX_CERT_LIST_BYTES);
    SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, verify_record_cb);
    SSL_CTX_set_verify_depth(c->ssl_ctx, MAX_VERIFY_DEPTH);

    c->ssl = SSL_new(c->ssl_ctx);
    if (c->ssl == NULL || SSL_set_app_data(c->ssl, c) != 1) goto fail;
    SSL_set_info_callback(c->ssl, info_alert_cb);
    SSL_set_msg_callback(c->ssl, msg_record_cb);
    SSL_set_connect_state(c->ssl);

    X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
    if (param == NULL || !configure_server_name(c->ssl, param, name_kind, name, name_len)) {
        fail_rule = RULE_ILLEGAL_PARAMETER;
        goto fail;
    }
    X509_VERIFY_PARAM_set_time(param, check_time);
    if (X509_VERIFY_PARAM_set_flags(
            param, X509_V_FLAG_USE_CHECK_TIME | X509_V_FLAG_PARTIAL_CHAIN |
                   X509_V_FLAG_TRUSTED_FIRST) != 1) {
        goto fail;
    }
    if (alpn_len > 0u && SSL_set_alpn_protos(c->ssl, alpn_wire, (unsigned int)alpn_len) != 0) {
        fail_rule = RULE_ILLEGAL_PARAMETER;
        goto fail;
    }

    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        goto fail;
    }
    (void)BIO_set_mem_eof_return(rbio, -1);
    SSL_set_bio(c->ssl, rbio, wbio);
    c->rbio = rbio;
    c->wbio = wbio;

    leave_libctx(libctx);
    return c;

fail:
    set_proto_err(err, fail_rule, PHASE_CLIENT_HELLO);
    conn_destroy(c);
    leave_libctx(libctx);
    return NULL;
}

int32_t blood_tls_conn_add_anchor(blood_tls_conn *c,
                                  const uint8_t *der, size_t der_len, raw_error *err) {
    clear_err(err);
    if (c == NULL) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        return STATUS_ERR_INVALID_ARG;
    }
    if (der == NULL || der_len == 0u || der_len > (size_t)LONG_MAX) {
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        return STATUS_ERR_INVALID_ARG;
    }
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_INIT) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_STATE;
        goto done;
    }
    X509 *cert = X509_new_ex(c->libctx, NULL);
    if (cert == NULL) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_NOMEM;
        goto done;
    }
    const unsigned char *p = der;
    if (d2i_X509(&cert, &p, (long)der_len) == NULL || p != der + der_len) {
        X509_free(cert);
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        rc = STATUS_ERR_TLS;
        goto done;
    }
    X509_STORE *store = SSL_CTX_get_cert_store(c->ssl_ctx);
    if (store == NULL) {
        X509_free(cert);
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_TLS;
        goto done;
    }
    if (X509_STORE_add_cert(store, cert) != 1) {
        unsigned long e = ERR_peek_last_error();
        if (ERR_GET_LIB(e) != ERR_LIB_X509 ||
            ERR_GET_REASON(e) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            X509_free(cert);
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
            rc = STATUS_ERR_TLS;
            goto done;
        }
    }
    X509_free(cert);

done:
    leave_libctx(c->libctx);
    return rc;
}

/* Feeds at most one caller-framed record (or offending 5-byte header) and runs SSL_do_handshake. */
int32_t blood_tls_conn_step(blood_tls_conn *c,
                            const uint8_t *rec, size_t rec_len,
                            uint8_t *alpn_out, size_t alpn_cap,
                            raw_step_out *out, raw_error *err) {
    clear_err(err);
    if (c == NULL || out == NULL || (rec_len > 0u && rec == NULL) ||
        (alpn_cap > 0u && alpn_out == NULL)) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        return STATUS_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    ERR_clear_error();
    int32_t rc = STATUS_NEED_MORE;
    if (c->state == STATE_INIT) {
        c->state = STATE_HANDSHAKING;
    } else if (c->state != STATE_HANDSHAKING) {
        set_proto_err(err, RULE_INTERNAL_ERROR,
                      c->state == STATE_ESTABLISHED ? PHASE_CONNECTED : PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_STATE;
        goto done;
    }

    if (rec_len > 0u) {
        size_t written = 0u;
        if (BIO_write_ex(c->rbio, rec, rec_len, &written) != 1 || written != rec_len) {
            out->consumed = (uint64_t)written;
            set_proto_err(err, RULE_INTERNAL_ERROR, current_phase(c, PHASE_SERVER_HELLO));
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
            goto finish;
        }
        out->consumed = (uint64_t)written;
    }

    ERR_clear_error();
    int hr = SSL_do_handshake(c->ssl);
    if (hr == 1) {
        if (!extract_peer_info(c, alpn_out, alpn_cap, out, err)) {
            (void)BIO_reset(c->wbio);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
        } else {
            if (c->alpn_wire != NULL) {
                OPENSSL_cleanse(c->alpn_wire, c->alpn_len);
                free(c->alpn_wire);
                c->alpn_wire = NULL;
                c->alpn_len = 0u;
            }
            c->state = STATE_ESTABLISHED;
            /* Leave wbio buffered so the caller checks the deny set before draining. */
            rc = STATUS_ESTABLISHED;
        }
    } else {
        int se = SSL_get_error(c->ssl, hr);
        if (se == SSL_ERROR_WANT_READ) {
            if (err != NULL) err->phase = current_phase(c, PHASE_SERVER_HELLO);
            rc = STATUS_NEED_MORE;
        } else if (se == SSL_ERROR_WANT_WRITE) {
            (void)BIO_reset(c->wbio);
            c->state = STATE_FAILED;
            set_proto_err(err, RULE_INTERNAL_ERROR, current_phase(c, PHASE_FINISHED));
            rc = STATUS_ERR_TLS;
        } else {
            capture_ssl_error(c, se, PHASE_SERVER_HELLO, err);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
        }
    }

finish:
    out->tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);

done:
    leave_libctx(c->libctx);
    return rc;
}

int32_t blood_tls_conn_chain_cert(blood_tls_conn *c, uint32_t index,
                                  uint8_t *out, size_t out_cap, uint64_t *need_len) {
    if (c == NULL || need_len == NULL || (out_cap > 0u && out == NULL)) {
        return STATUS_ERR_INVALID_ARG;
    }
    *need_len = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) { rc = STATUS_ERR_STATE; goto done; }
    STACK_OF(X509) *chain = SSL_get0_verified_chain(c->ssl);
    int count = (chain != NULL) ? sk_X509_num(chain) : 0;
    if (count <= 0 || index >= (uint32_t)count) { rc = STATUS_ERR_INVALID_ARG; goto done; }
    const X509 *cert = sk_X509_value(chain, (int)index);
    if (cert == NULL) { rc = STATUS_ERR_TLS; goto done; }
    int n = i2d_X509(cert, NULL);
    if (n <= 0) { rc = STATUS_ERR_TLS; goto done; }
    *need_len = (uint64_t)n;
    if (out_cap < (size_t)n) { rc = STATUS_ERR_BUF_TOO_SMALL; goto done; }
    unsigned char *p = out;
    int w = i2d_X509(cert, &p);
    rc = (w == n) ? STATUS_OK : STATUS_ERR_TLS;

done:
    leave_libctx(c->libctx);
    return rc;
}

/* Feeds at most one caller-framed record (or offending 5-byte header) unless data is buffered. */
int32_t blood_tls_conn_open_record(blood_tls_conn *c,
                                   const uint8_t *rec, size_t rec_len,
                                   uint8_t *plain_out, size_t plain_cap,
                                   raw_open_out *out, raw_error *err) {
    clear_err(err);
    if (c == NULL || out == NULL || plain_out == NULL || plain_cap == 0u ||
        (rec_len > 0u && rec == NULL)) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        return STATUS_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        rc = STATUS_ERR_STATE;
        goto done;
    }

    size_t wbio_before = BIO_ctrl_pending(c->wbio);
    int had_buffered = (SSL_has_pending(c->ssl) != 0) || (BIO_ctrl_pending(c->rbio) > 0u);
    size_t fed = 0u;
    if (!had_buffered) {
        if (c->peer_closed) {
            rc = STATUS_PEER_CLOSED;
            goto finish;
        }
        if (rec_len == 0u) {
            rc = STATUS_NEED_MORE;
            goto finish;
        }
        size_t written = 0u;
        if (BIO_write_ex(c->rbio, rec, rec_len, &written) != 1 || written != rec_len) {
            out->consumed = (uint64_t)written;
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
            goto finish;
        }
        fed = written;
        out->consumed = (uint64_t)fed;
    }

    size_t read_cap = (plain_cap < MAX_PLAIN_RECORD) ? plain_cap : MAX_PLAIN_RECORD;
    size_t read_n = 0u;
    c->saw_app_data = 0u;
    ERR_clear_error();
    int rr = SSL_read_ex(c->ssl, plain_out, read_cap, &read_n);
    if (rr == 1) {
        out->plain_len = (uint64_t)read_n;
        rc = STATUS_DATA;
    } else {
        int se = SSL_get_error(c->ssl, rr);
        OPENSSL_cleanse(plain_out, read_cap);
        if (se == SSL_ERROR_ZERO_RETURN) {
            c->peer_closed = 1u;
            rc = STATUS_PEER_CLOSED;
        } else if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
            int kut = SSL_get_key_update_type(c->ssl);
            if (kut != SSL_KEY_UPDATE_NONE) {
                /* OpenSSL queues a peer-requested KeyUpdate until the next write; flush now. */
                ERR_clear_error();
                int kr = SSL_key_update(c->ssl, kut);
                int hr = (kr == 1) ? SSL_do_handshake(c->ssl) : 0;
                if (kr != 1 || hr != 1) {
                    int ke = SSL_get_error(c->ssl, kr == 1 ? hr : kr);
                    capture_ssl_error(c, ke, PHASE_CONNECTED, err);
                    c->state = STATE_FAILED;
                    rc = STATUS_ERR_TLS;
                }
            }
            if (rc == STATUS_OK) {
                int rbio_empty = (BIO_ctrl_pending(c->rbio) == 0u);
                int drained_buf = had_buffered && SSL_has_pending(c->ssl) == 0 && rbio_empty;
                if (se == SSL_ERROR_WANT_READ && read_n == 0u && c->saw_app_data && rbio_empty) {
                    out->plain_len = 0u;
                    rc = STATUS_DATA;
                } else if (fed > 0u || BIO_ctrl_pending(c->wbio) > wbio_before || drained_buf) {
                    rc = STATUS_HANDLED;
                } else {
                    rc = STATUS_NEED_MORE;
                }
            }
        } else {
            capture_ssl_error(c, se, PHASE_CONNECTED, err);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
        }
    }

finish:
    out->tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);
    out->has_pending = (SSL_has_pending(c->ssl) != 0 || BIO_ctrl_pending(c->rbio) > 0u) ? 1u : 0u;
    out->peer_closed = c->peer_closed;

done:
    leave_libctx(c->libctx);
    return rc;
}

int32_t blood_tls_conn_seal_pair(blood_tls_conn *c,
                                 const uint8_t *head, size_t head_len,
                                 const uint8_t *body, size_t body_len,
                                 uint64_t *tx_pending, raw_error *err) {
    clear_err(err);
    if (c == NULL || tx_pending == NULL || (head_len > 0u && head == NULL) ||
        (body_len > 0u && body == NULL)) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        return STATUS_ERR_INVALID_ARG;
    }
    *tx_pending = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        rc = STATUS_ERR_STATE;
        goto done;
    }
    int ok = 1;
    if (head_len > 0u && body_len > 0u &&
        head_len <= MAX_PLAIN_RECORD && body_len <= MAX_PLAIN_RECORD - head_len) {
        uint8_t combined[MAX_PLAIN_RECORD];
        size_t total = head_len + body_len;
        memcpy(combined, head, head_len);
        memcpy(combined + head_len, body, body_len);
        ok = ssl_write_all(c, combined, total, err);
        OPENSSL_cleanse(combined, total);
    } else {
        if (head_len > 0u) ok = ssl_write_all(c, head, head_len, err);
        if (ok && body_len > 0u) ok = ssl_write_all(c, body, body_len, err);
    }
    *tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);
    rc = ok ? STATUS_OK : STATUS_ERR_TLS;

done:
    leave_libctx(c->libctx);
    return rc;
}

int32_t blood_tls_conn_update_keys(blood_tls_conn *c, uint32_t request,
                                   uint64_t *tx_pending, raw_error *err) {
    clear_err(err);
    if (c == NULL || tx_pending == NULL || request > 1u) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_CONNECTED);
        return STATUS_ERR_INVALID_ARG;
    }
    *tx_pending = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        rc = STATUS_ERR_STATE;
        goto done;
    }
    int mode = (request == 1u) ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED;
    int kr = SSL_key_update(c->ssl, mode);
    int hr = (kr == 1) ? SSL_do_handshake(c->ssl) : 0;
    if (kr != 1 || hr != 1) {
        int se = SSL_get_error(c->ssl, kr == 1 ? hr : kr);
        capture_ssl_error(c, se, PHASE_CONNECTED, err);
        c->state = STATE_FAILED;
        rc = STATUS_ERR_TLS;
    }
    *tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);

done:
    leave_libctx(c->libctx);
    return rc;
}

int32_t blood_tls_conn_take_tx(blood_tls_conn *c,
                               uint8_t *out, size_t out_cap,
                               uint64_t *read_out, uint64_t *rem_out) {
    if (c == NULL || read_out == NULL || rem_out == NULL || (out_cap > 0u && out == NULL)) {
        return STATUS_ERR_INVALID_ARG;
    }
    *read_out = 0u;
    *rem_out = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    size_t pending = BIO_ctrl_pending(c->wbio);
    if (pending > 0u && out_cap > 0u) {
        size_t want = (pending < out_cap) ? pending : out_cap;
        size_t got = 0u;
        if (BIO_read_ex(c->wbio, out, want, &got) != 1) {
            rc = STATUS_ERR_TLS;
            goto done;
        }
        *read_out = (uint64_t)got;
    }
    *rem_out = (uint64_t)BIO_ctrl_pending(c->wbio);

done:
    leave_libctx(c->libctx);
    return rc;
}

int32_t blood_tls_conn_shutdown(blood_tls_conn *c, uint64_t *tx_pending) {
    if (c == NULL || tx_pending == NULL) return STATUS_ERR_INVALID_ARG;
    *tx_pending = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) goto done;
    int sr = SSL_shutdown(c->ssl);
    if (sr >= 0 && (SSL_get_shutdown(c->ssl) & SSL_SENT_SHUTDOWN) != 0) {
        c->state = STATE_CLOSED;
        *tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);
        rc = STATUS_SHUTDOWN_SENT;
    } else {
        c->state = STATE_FAILED;
    }

done:
    leave_libctx(c->libctx);
    return rc;
}

void blood_tls_conn_free(blood_tls_conn *c) {
    if (c == NULL) return;
    OSSL_LIB_CTX *libctx = c->libctx;
    ERR_clear_error();
    conn_destroy(c);
    leave_libctx(libctx);
}
