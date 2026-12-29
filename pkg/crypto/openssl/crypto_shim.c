/*
 * Narrow C11 shim bridging Blood's `pkg/crypto/openssl` to OpenSSL 3.0+ (`libcrypto`).
 *
 * - Exports strictly the 9 `blood_crypto_*` entry points; all helpers are `static`.
 * - No global mutable state, no handle table, no lock, and no inline assembly.
 * - Each `blood_crypto_ctx` owns an isolated `OSSL_LIB_CTX` with only the `default` provider
 *   loaded and immutable pre-fetched `EVP_MAC`, `EVP_KDF`, and `EVP_CIPHER` handles.
 * - Calls `OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)` before any other OpenSSL call
 *   in `blood_crypto_ctx_new` (one-shot per process).
 * - Drains `ERR_clear_error()` on entry and runs `ERR_clear_error()` then
 *   `OPENSSL_thread_stop_ex(ctx->libctx)` on every exit path so persistent worker threads never
 *   retain per-thread state past `OSSL_LIB_CTX_free`.
 * - Public API validation lives in `live.blood` (including `INT_MAX` length caps mapped to
 *   `InputTooLong` / `InvalidOutputLength`); this file keeps matching C-ABI safety guards.
 */

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#if !defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x30000000L
#error "crypto.openssl requires OpenSSL 3.0 or newer"
#endif
#ifndef OPENSSL_THREADS
#error "crypto.openssl requires OpenSSL built with OPENSSL_THREADS"
#endif

#define BC_OK 0
#define BC_ERR_BACKEND (-1)
#define BC_ERR_AUTH_FAILED (-2)

#define BC_HMAC_SHA256 1u
#define BC_HMAC_SHA384 2u
#define BC_HMAC_SHA512 3u

#define BC_ED25519_KEY_LEN 32u
#define BC_ED25519_SIG_LEN 64u
#define BC_AES128_KEY_LEN 16u
#define BC_AES256_KEY_LEN 32u
#define BC_AES_GCM_NONCE_LEN 12u
#define BC_AES_GCM_TAG_LEN 16u
#define BC_GCM_CHUNK_MAX ((size_t)1u << 30)

_Static_assert(sizeof(unsigned int) >= sizeof(uint32_t), "unsigned int must hold uint32_t");
_Static_assert(INT_MAX == 2147483647, "crypto.openssl expects 32-bit INT_MAX");
_Static_assert(BC_GCM_CHUNK_MAX <= (size_t)INT_MAX, "GCM chunk must fit in int");

static const uint8_t EMPTY = 0;

typedef struct blood_crypto_ctx {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *default_prov;
    EVP_MAC *hmac;
    EVP_KDF *pbkdf2;
    EVP_CIPHER *aes_128_gcm;
    EVP_CIPHER *aes_256_gcm;
} blood_crypto_ctx;

static int valid_buf(const uint8_t *p, size_t n) { return n == 0 || p != NULL; }
static const uint8_t *nonnull_ptr(const uint8_t *p, size_t n) { return n == 0 ? &EMPTY : p; }

static void cleanse_opt(uint8_t *ptr, size_t len) {
    if (ptr != NULL && len > 0) OPENSSL_cleanse(ptr, len);
}

static void finish_thread(OSSL_LIB_CTX *libctx) {
    ERR_clear_error();
    if (libctx != NULL) OPENSSL_thread_stop_ex(libctx);
}

static void destroy_ctx(blood_crypto_ctx *ctx) {
    if (ctx == NULL) return;
    EVP_CIPHER_free(ctx->aes_256_gcm);
    EVP_CIPHER_free(ctx->aes_128_gcm);
    EVP_KDF_free(ctx->pbkdf2);
    EVP_MAC_free(ctx->hmac);
    if (ctx->default_prov != NULL) (void)OSSL_PROVIDER_unload(ctx->default_prov);
    ERR_clear_error();
    if (ctx->libctx != NULL) {
        OPENSSL_thread_stop_ex(ctx->libctx);
        OSSL_LIB_CTX_free(ctx->libctx);
    }
    free(ctx);
}

static const EVP_CIPHER *select_aes_gcm(const blood_crypto_ctx *ctx, size_t key_len) {
    if (key_len == BC_AES128_KEY_LEN) return ctx->aes_128_gcm;
    if (key_len == BC_AES256_KEY_LEN) return ctx->aes_256_gcm;
    return NULL;
}

static int gcm_init(EVP_CIPHER_CTX *cctx, const EVP_CIPHER *cipher, int encrypt,
                    const uint8_t *key, const uint8_t *nonce) {
    int ok = encrypt ? EVP_EncryptInit_ex2(cctx, cipher, NULL, NULL, NULL)
                     : EVP_DecryptInit_ex2(cctx, cipher, NULL, NULL, NULL);
    if (ok != 1) return 0;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, (int)BC_AES_GCM_NONCE_LEN, NULL) != 1)
        return 0;
    ok = encrypt ? EVP_EncryptInit_ex2(cctx, NULL, key, nonce, NULL)
                 : EVP_DecryptInit_ex2(cctx, NULL, key, nonce, NULL);
    return ok == 1;
}

static int gcm_update_chunked(EVP_CIPHER_CTX *cctx, int encrypt,
                              uint8_t *out, const uint8_t *in, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t rem = len - off;
        int chunk = (int)(rem > BC_GCM_CHUNK_MAX ? BC_GCM_CHUNK_MAX : rem);
        int step = 0;
        uint8_t *dst = (out == NULL) ? NULL : (out + off);
        int ok = encrypt ? EVP_EncryptUpdate(cctx, dst, &step, in + off, chunk)
                         : EVP_DecryptUpdate(cctx, dst, &step, in + off, chunk);
        if (ok != 1 || step != chunk) return 0;
        off += (size_t)chunk;
    }
    return 1;
}

blood_crypto_ctx *blood_crypto_ctx_new(void) {
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
        ERR_clear_error();
        return NULL;
    }
    ERR_clear_error();

    blood_crypto_ctx *ctx = (blood_crypto_ctx *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) { ERR_clear_error(); return NULL; }
    ctx->libctx = OSSL_LIB_CTX_new();
    if (ctx->libctx == NULL) goto fail;
    ctx->default_prov = OSSL_PROVIDER_load(ctx->libctx, "default");
    if (ctx->default_prov == NULL) goto fail;

    ctx->hmac = EVP_MAC_fetch(ctx->libctx, "HMAC", NULL);
    ctx->pbkdf2 = EVP_KDF_fetch(ctx->libctx, "PBKDF2", NULL);
    ctx->aes_128_gcm = EVP_CIPHER_fetch(ctx->libctx, "AES-128-GCM", NULL);
    ctx->aes_256_gcm = EVP_CIPHER_fetch(ctx->libctx, "AES-256-GCM", NULL);
    if (ctx->hmac == NULL || ctx->pbkdf2 == NULL ||
        ctx->aes_128_gcm == NULL || ctx->aes_256_gcm == NULL) goto fail;
    finish_thread(ctx->libctx);
    return ctx;

fail:
    destroy_ctx(ctx);
    return NULL;
}

void blood_crypto_ctx_free(blood_crypto_ctx *ctx) {
    if (ctx == NULL) return;
    ERR_clear_error();
    destroy_ctx(ctx);
}

int32_t blood_crypto_hmac(
    const blood_crypto_ctx *ctx, uint32_t alg,
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t *out, size_t out_len
) {
    if (ctx == NULL || ctx->libctx == NULL) { cleanse_opt(out, out_len); return BC_ERR_BACKEND; }
    ERR_clear_error();

    int32_t rc = BC_ERR_BACKEND;
    EVP_MAC_CTX *mctx = NULL;
    char d256[] = "SHA256", d384[] = "SHA384", d512[] = "SHA512";
    char *digest = NULL;
    size_t expect_len = 0;
    switch (alg) {
        case BC_HMAC_SHA256: digest = d256; expect_len = 32u; break;
        case BC_HMAC_SHA384: digest = d384; expect_len = 48u; break;
        case BC_HMAC_SHA512: digest = d512; expect_len = 64u; break;
        default: finish_thread(ctx->libctx); return BC_ERR_BACKEND;
    }
    /*
     * Matches `live.blood` (`InputTooLong` above `INT_MAX`): OpenSSL 3.0's internal
     * HMAC_Init_ex takes an `int` key length. Return before touching `out`.
     */
    if (out == NULL || out_len != expect_len || !valid_buf(key, key_len) ||
        !valid_buf(data, data_len) || key_len > (size_t)INT_MAX) {
        finish_thread(ctx->libctx);
        return BC_ERR_BACKEND;
    }

    mctx = EVP_MAC_CTX_new(ctx->hmac);
    if (mctx == NULL) goto done;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_MAC_init(mctx, nonnull_ptr(key, key_len), key_len, params) != 1) goto done;
    if (EVP_MAC_update(mctx, nonnull_ptr(data, data_len), data_len) != 1) goto done;
    size_t written = 0;
    if (EVP_MAC_final(mctx, out, &written, out_len) != 1 || written != expect_len) goto done;
    rc = BC_OK;

done:
    if (rc != BC_OK) cleanse_opt(out, out_len);
    EVP_MAC_CTX_free(mctx);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_crypto_pbkdf2_sha256(
    const blood_crypto_ctx *ctx,
    const uint8_t *pass, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out, size_t out_len
) {
    if (ctx == NULL || ctx->libctx == NULL) {
        if (out_len <= (size_t)INT_MAX) cleanse_opt(out, out_len);
        return BC_ERR_BACKEND;
    }
    ERR_clear_error();

    int32_t rc = BC_ERR_BACKEND;
    EVP_KDF_CTX *kctx = NULL;
    /*
     * Matches `live.blood` (`InputTooLong` for `pass_len`/`salt_len`, `InvalidOutputLength` for
     * `out_len`): OpenSSL 3.0's PBKDF2 narrows all three to `int`. Return before touching `out`
     * so an oversized `out_len` is never passed to `OPENSSL_cleanse`.
     */
    if (iterations == 0 || out_len == 0 || out == NULL || !valid_buf(pass, pass_len) ||
        !valid_buf(salt, salt_len) || pass_len > (size_t)INT_MAX ||
        salt_len > (size_t)INT_MAX || out_len > (size_t)INT_MAX) {
        finish_thread(ctx->libctx);
        return BC_ERR_BACKEND;
    }

    kctx = EVP_KDF_CTX_new(ctx->pbkdf2);
    if (kctx == NULL) goto done;
    char digest[] = "SHA256";
    unsigned int iter = (unsigned int)iterations;
    int pkcs5 = 1;
    void *pass_ptr = (void *)(uintptr_t)nonnull_ptr(pass, pass_len);
    void *salt_ptr = (void *)(uintptr_t)nonnull_ptr(salt, salt_len);
    OSSL_PARAM params[6] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, pass_ptr, pass_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt_ptr, salt_len),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(kctx, out, out_len, params) != 1) goto done;
    rc = BC_OK;

done:
    if (rc != BC_OK) cleanse_opt(out, out_len);
    EVP_KDF_CTX_free(kctx);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_crypto_ed25519_public_key(
    const blood_crypto_ctx *ctx,
    const uint8_t *seed, size_t seed_len,
    uint8_t *out, size_t out_len
) {
    if (ctx == NULL || ctx->libctx == NULL) { cleanse_opt(out, out_len); return BC_ERR_BACKEND; }
    ERR_clear_error();

    int32_t rc = BC_ERR_BACKEND;
    EVP_PKEY *pkey = NULL;
    if (seed == NULL || seed_len != BC_ED25519_KEY_LEN ||
        out == NULL || out_len != BC_ED25519_KEY_LEN) {
        goto done;
    }
    pkey = EVP_PKEY_new_raw_private_key_ex(ctx->libctx, "ED25519", NULL, seed, BC_ED25519_KEY_LEN);
    if (pkey == NULL) goto done;
    size_t pub_len = BC_ED25519_KEY_LEN;
    if (EVP_PKEY_get_raw_public_key(pkey, out, &pub_len) != 1 || pub_len != BC_ED25519_KEY_LEN)
        goto done;
    rc = BC_OK;

done:
    if (rc != BC_OK) cleanse_opt(out, out_len);
    EVP_PKEY_free(pkey);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_crypto_ed25519_sign(
    const blood_crypto_ctx *ctx,
    const uint8_t *seed, size_t seed_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len
) {
    if (ctx == NULL || ctx->libctx == NULL) { cleanse_opt(out, out_len); return BC_ERR_BACKEND; }
    ERR_clear_error();

    int32_t rc = BC_ERR_BACKEND;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    if (seed == NULL || seed_len != BC_ED25519_KEY_LEN || !valid_buf(msg, msg_len) ||
        out == NULL || out_len != BC_ED25519_SIG_LEN) {
        goto done;
    }
    pkey = EVP_PKEY_new_raw_private_key_ex(ctx->libctx, "ED25519", NULL, seed, BC_ED25519_KEY_LEN);
    if (pkey == NULL) goto done;
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL) goto done;
    if (EVP_DigestSignInit_ex(mctx, NULL, NULL, ctx->libctx, NULL, pkey, NULL) != 1) goto done;
    size_t sig_len = BC_ED25519_SIG_LEN;
    if (EVP_DigestSign(mctx, out, &sig_len, nonnull_ptr(msg, msg_len), msg_len) != 1 ||
        sig_len != BC_ED25519_SIG_LEN) goto done;
    rc = BC_OK;

done:
    if (rc != BC_OK) cleanse_opt(out, out_len);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_crypto_ed25519_verify(
    const blood_crypto_ctx *ctx,
    const uint8_t *pub, size_t pub_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len
) {
    if (ctx == NULL || ctx->libctx == NULL) return 0;
    ERR_clear_error();

    int32_t ok = 0;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    if (pub == NULL || pub_len != BC_ED25519_KEY_LEN || !valid_buf(msg, msg_len) ||
        sig == NULL || sig_len != BC_ED25519_SIG_LEN) {
        goto done;
    }
    pkey = EVP_PKEY_new_raw_public_key_ex(ctx->libctx, "ED25519", NULL, pub, BC_ED25519_KEY_LEN);
    if (pkey == NULL) goto done;
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL) goto done;
    if (EVP_DigestVerifyInit_ex(mctx, NULL, NULL, ctx->libctx, NULL, pkey, NULL) != 1) goto done;
    if (EVP_DigestVerify(mctx, sig, BC_ED25519_SIG_LEN, nonnull_ptr(msg, msg_len), msg_len) == 1)
        ok = 1;

done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    finish_thread(ctx->libctx);
    return ok;
}

int32_t blood_crypto_aes_gcm_seal(
    const blood_crypto_ctx *ctx,
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plain, size_t plain_len,
    uint8_t *out, size_t out_len
) {
    if (ctx == NULL || ctx->libctx == NULL) { cleanse_opt(out, out_len); return BC_ERR_BACKEND; }
    ERR_clear_error();

    int32_t rc = BC_ERR_BACKEND;
    EVP_CIPHER_CTX *cctx = NULL;
    uint8_t final_buf[BC_AES_GCM_TAG_LEN] = {0};
    const EVP_CIPHER *cipher = select_aes_gcm(ctx, key_len);
    if (cipher == NULL || key == NULL || nonce == NULL || nonce_len != BC_AES_GCM_NONCE_LEN ||
        !valid_buf(aad, aad_len) || !valid_buf(plain, plain_len) || out == NULL ||
        plain_len > SIZE_MAX - BC_AES_GCM_TAG_LEN ||
        out_len != plain_len + BC_AES_GCM_TAG_LEN) {
        goto done;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL || !gcm_init(cctx, cipher, 1, key, nonce)) goto done;
    if (!gcm_update_chunked(cctx, 1, NULL, aad, aad_len) ||
        !gcm_update_chunked(cctx, 1, out, plain, plain_len)) goto done;
    int final_len = 0;
    if (EVP_EncryptFinal_ex(cctx, final_buf, &final_len) != 1 || final_len != 0) goto done;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, (int)BC_AES_GCM_TAG_LEN,
                            out + plain_len) != 1) goto done;
    rc = BC_OK;

done:
    if (rc != BC_OK) cleanse_opt(out, out_len);
    OPENSSL_cleanse(final_buf, sizeof(final_buf));
    EVP_CIPHER_CTX_free(cctx);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_crypto_aes_gcm_open(
    const blood_crypto_ctx *ctx,
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t *tag, size_t tag_len,
    uint8_t *out_pt, size_t out_pt_len
) {
    if (ctx == NULL || ctx->libctx == NULL) {
        cleanse_opt(out_pt, out_pt_len);
        return BC_ERR_BACKEND;
    }
    ERR_clear_error();

    int32_t rc = BC_ERR_BACKEND;
    EVP_CIPHER_CTX *cctx = NULL;
    uint8_t final_buf[BC_AES_GCM_TAG_LEN] = {0};
    uint8_t tag_buf[BC_AES_GCM_TAG_LEN] = {0};
    const EVP_CIPHER *cipher = select_aes_gcm(ctx, key_len);
    if (cipher == NULL || key == NULL || nonce == NULL || nonce_len != BC_AES_GCM_NONCE_LEN ||
        !valid_buf(aad, aad_len) || !valid_buf(ct, ct_len) ||
        tag == NULL || tag_len != BC_AES_GCM_TAG_LEN ||
        out_pt_len != ct_len || !valid_buf(out_pt, out_pt_len)) {
        goto done;
    }
    for (size_t i = 0; i < BC_AES_GCM_TAG_LEN; i++) tag_buf[i] = tag[i];

    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL || !gcm_init(cctx, cipher, 0, key, nonce)) goto done;
    if (!gcm_update_chunked(cctx, 0, NULL, aad, aad_len) ||
        !gcm_update_chunked(cctx, 0, out_pt, ct, ct_len)) goto done;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, (int)BC_AES_GCM_TAG_LEN, tag_buf) != 1)
        goto done;
    int final_len = 0;
    if (EVP_DecryptFinal_ex(cctx, final_buf, &final_len) <= 0) {
        rc = BC_ERR_AUTH_FAILED;
        goto done;
    }
    if (final_len != 0) goto done;
    rc = BC_OK;

done:
    if (rc != BC_OK) cleanse_opt(out_pt, out_pt_len);
    OPENSSL_cleanse(final_buf, sizeof(final_buf));
    OPENSSL_cleanse(tag_buf, sizeof(tag_buf));
    EVP_CIPHER_CTX_free(cctx);
    finish_thread(ctx->libctx);
    return rc;
}
