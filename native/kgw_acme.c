#include "kgw_native.h"
#include "kgw_compat.h"

#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int kgw_acme_p256_coordinates(EVP_PKEY *key, unsigned char coordinates[64]) {
    char group[32];
    if (!key || !EVP_PKEY_is_a(key, "EC") || !EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) ||
        (OBJ_txt2nid(group) != NID_X9_62_prime256v1 && strcmp(group, "P-256") != 0)) return 0;
    BIGNUM *x = NULL, *y = NULL;
    int ok = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &x) &&
             EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) &&
             BN_bn2binpad(x, coordinates, 32) == 32 && BN_bn2binpad(y, coordinates + 32, 32) == 32;
    BN_free(x);
    BN_free(y);
    return ok;
}

uint8_t kgw_acme_account_keygen(k_rref der_out) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    PKCS8_PRIV_KEY_INFO *info = key ? EVP_PKEY2PKCS8(key) : NULL;
    unsigned char *der = NULL;
    int size = info ? i2d_PKCS8_PRIV_KEY_INFO(info, &der) : 0;
    if (size > 0) k_bld_append(der_out, der, size);
    if (der) OPENSSL_clear_free(der, size > 0 ? (size_t)size : 0);
    PKCS8_PRIV_KEY_INFO_free(info);
    EVP_PKEY_free(key);
    return size > 0;
}

uint64_t kgw_acme_account_open(kgw_slice der, k_rref xy_out) {
    if (der.len <= 0 || der.len > INT_MAX) return 0;
    const unsigned char *pos = der.data;
    PKCS8_PRIV_KEY_INFO *info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &pos, (long)der.len);
    EVP_PKEY *key = info && pos == der.data + der.len ? EVP_PKCS82PKEY(info) : NULL;
    PKCS8_PRIV_KEY_INFO_free(info);
    unsigned char xy[64];
    if (!kgw_acme_p256_coordinates(key, xy)) {
        EVP_PKEY_free(key);
        return 0;
    }
    k_bld_append(xy_out, xy, sizeof(xy));
    return (uint64_t)(uintptr_t)key;
}

void kgw_acme_account_close(uint64_t handle) {
    EVP_PKEY_free((EVP_PKEY *)(uintptr_t)handle);
}

uint8_t kgw_acme_account_sign(uint64_t handle, kgw_slice data, k_rref out) {
    if (!handle || data.len < 0) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char signature[80], raw[64];
    size_t signature_size = sizeof(signature);
    int ok = ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, (EVP_PKEY *)(uintptr_t)handle) == 1 &&
             EVP_DigestSign(ctx, signature, &signature_size, data.data, (size_t)data.len) == 1;
    const unsigned char *pos = signature;
    ECDSA_SIG *sig = ok ? d2i_ECDSA_SIG(NULL, &pos, (long)signature_size) : NULL;
    const BIGNUM *r, *s;
    ok = sig && pos == signature + signature_size;
    if (ok) {
        ECDSA_SIG_get0(sig, &r, &s);
        ok = BN_bn2binpad(r, raw, 32) == 32 && BN_bn2binpad(s, raw + 32, 32) == 32;
    }
    if (ok) k_bld_append(out, raw, sizeof(raw));
    ECDSA_SIG_free(sig);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int kgw_acme_add_dns_name(GENERAL_NAMES *names, const unsigned char *name, int len) {
    GENERAL_NAME *san = GENERAL_NAME_new();
    ASN1_IA5STRING *dns = ASN1_IA5STRING_new();
    if (!san || !dns || ASN1_STRING_set(dns, name, len) != 1) {
        GENERAL_NAME_free(san);
        ASN1_IA5STRING_free(dns);
        return 0;
    }
    GENERAL_NAME_set0_value(san, GEN_DNS, dns);
    if (!sk_GENERAL_NAME_push(names, san)) {
        GENERAL_NAME_free(san);
        return 0;
    }
    return 1;
}

uint8_t kgw_acme_csr(kgw_slice domains, k_rref der_out, k_rref key_out) {
    if (domains.len <= 0 || domains.len > 32768) return 0;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    X509_REQ *req = X509_REQ_new();
    GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    BIO *key_bio = BIO_new(BIO_s_mem());
    int ok = key && req && names && exts && key_bio;
    for (int64_t start = 0; ok && start < domains.len;) {
        int64_t end = start;
        while (end < domains.len && domains.data[end] != '\n') end++;
        ok = end > start && end - start <= 253 && kgw_acme_add_dns_name(names, domains.data + start, (int)(end - start));
        start = end + 1;
    }
    X509_EXTENSION *san = ok ? X509V3_EXT_i2d(NID_subject_alt_name, 0, names) : NULL;
    if (san && !sk_X509_EXTENSION_push(exts, san)) {
        X509_EXTENSION_free(san);
        san = NULL;
    }
    ok = san && X509_REQ_set_version(req, 0) == 1 && X509_REQ_set_pubkey(req, key) == 1 &&
         X509_REQ_add_extensions(req, exts) == 1 && X509_REQ_sign(req, key, EVP_sha256()) > 0 &&
         PEM_write_bio_PrivateKey(key_bio, key, NULL, NULL, 0, NULL, NULL) == 1;
    unsigned char *der = NULL;
    int size = ok ? i2d_X509_REQ(req, &der) : 0;
    if (size > 0) {
        char *pem = NULL;
        long pem_size = BIO_get_mem_data(key_bio, &pem);
        k_bld_append(der_out, der, size);
        k_bld_append(key_out, pem, pem_size);
    }
    OPENSSL_free(der);
    BIO_free(key_bio);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    GENERAL_NAMES_free(names);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return size > 0;
}

/* Match the certified names and key, and return the actual leaf expiration. */
int64_t kgw_acme_certificate_expiry(kgw_slice cert, kgw_slice key, kgw_slice domains) {
    if (cert.len <= 0 || cert.len > INT_MAX || key.len <= 0 || key.len > INT_MAX) return 0;
    BIO *cert_bio = BIO_new_mem_buf(cert.data, (int)cert.len);
    BIO *key_bio = BIO_new_mem_buf(key.data, (int)key.len);
    X509 *leaf = cert_bio ? PEM_read_bio_X509(cert_bio, NULL, NULL, NULL) : NULL;
    EVP_PKEY *pkey = key_bio ? PEM_read_bio_PrivateKey(key_bio, NULL, NULL, NULL) : NULL;
    int ok = leaf && pkey && X509_check_private_key(leaf, pkey) == 1;
    if (ok && domains.len > 0) ok = X509_cmp_current_time(X509_get0_notBefore(leaf)) < 0;
    for (int64_t start = 0; ok && start < domains.len;) {
        int64_t end = start;
        while (end < domains.len && domains.data[end] != '\n') end++;
        ok = end > start && X509_check_host(leaf, (const char *)domains.data + start, (size_t)(end - start),
                 X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS, NULL) == 1;
        start = end + 1;
    }
    int days, seconds;
    int64_t expiry = 0;
    if (ok && ASN1_TIME_diff(&days, &seconds, NULL, X509_get0_notAfter(leaf))) {
        expiry = (int64_t)time(NULL) + (int64_t)days * 86400 + seconds;
    }
    EVP_PKEY_free(pkey);
    X509_free(leaf);
    BIO_free(key_bio);
    BIO_free(cert_bio);
    return expiry;
}

struct kgw_acme_challenge {
    pthread_mutex_t mutex;
    int64_t epoch;
    unsigned char token[256];
    unsigned char authorization[512];
    int64_t token_size;
    int64_t authorization_size;
};

uint64_t kgw_acme_challenges_new(void) {
    struct kgw_acme_challenge *state = calloc(1, sizeof(*state));
    if (state && pthread_mutex_init(&state->mutex, NULL) != 0) {
        free(state);
        state = NULL;
    }
    return (uint64_t)(uintptr_t)state;
}

void kgw_acme_challenges_free(uint64_t handle) {
    struct kgw_acme_challenge *state = (void *)(uintptr_t)handle;
    if (!state) return;
    pthread_mutex_destroy(&state->mutex);
    free(state);
}

void kgw_acme_challenges_reset(uint64_t handle, int64_t epoch) {
    struct kgw_acme_challenge *state = (void *)(uintptr_t)handle;
    if (!state) return;
    pthread_mutex_lock(&state->mutex);
    state->epoch = epoch;
    state->token_size = 0;
    state->authorization_size = 0;
    pthread_mutex_unlock(&state->mutex);
}

int64_t kgw_acme_challenges_epoch(uint64_t handle) {
    struct kgw_acme_challenge *state = (void *)(uintptr_t)handle;
    if (!state) return 0;
    pthread_mutex_lock(&state->mutex);
    int64_t epoch = state->epoch;
    pthread_mutex_unlock(&state->mutex);
    return epoch;
}

uint8_t kgw_acme_challenge_set(uint64_t handle, int64_t epoch, kgw_slice token, kgw_slice authorization) {
    struct kgw_acme_challenge *state = (void *)(uintptr_t)handle;
    if (!state || epoch <= 0 || token.len < 0 || token.len > (int64_t)sizeof(state->token) ||
        authorization.len < 0 || authorization.len > (int64_t)sizeof(state->authorization)) return 0;
    pthread_mutex_lock(&state->mutex);
    int ok = state->epoch == epoch;
    if (ok) {
        if (token.len > 0) memcpy(state->token, token.data, (size_t)token.len);
        if (authorization.len > 0) memcpy(state->authorization, authorization.data, (size_t)authorization.len);
        state->token_size = token.len;
        state->authorization_size = authorization.len;
    }
    pthread_mutex_unlock(&state->mutex);
    return ok;
}

/* -1 = ACME disabled, 0 = absent token, 1 = copied authorization. */
int32_t kgw_acme_challenge_get(uint64_t handle, kgw_slice token, k_rref out) {
    struct kgw_acme_challenge *state = (void *)(uintptr_t)handle;
    if (!state) return -1;
    pthread_mutex_lock(&state->mutex);
    int result = state->epoch > 0 ? 0 : -1;
    if (result == 0 && token.len > 0 && token.len == state->token_size &&
        memcmp(token.data, state->token, (size_t)token.len) == 0) {
        k_bld_append(out, state->authorization, state->authorization_size);
        result = 1;
    }
    pthread_mutex_unlock(&state->mutex);
    return result;
}
