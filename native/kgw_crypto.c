#include "kgw_native.h"
#include "kgw_compat.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint8_t kgw_sha256_raw(kgw_slice data, k_rref out) {
    uint8_t digest[32];
    unsigned int dlen = 0;
    if (EVP_Digest(data.data ? data.data : (const uint8_t *)"",
                   (size_t)(data.len > 0 ? data.len : 0),
                   digest, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32) {
        kgw_set_error("SHA-256 failed");
        return 0;
    }
    k_bld_append(out, digest, 32);
    return 1;
}

uint8_t kgw_sha256_hex(kgw_slice data, k_rref out) {
    static const char HEX[] = "0123456789abcdef";
    uint8_t digest[32];
    unsigned int dlen = 0;
    if (EVP_Digest(data.data ? data.data : (const uint8_t *)"",
                   (size_t)(data.len > 0 ? data.len : 0),
                   digest, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32) {
        kgw_set_error("SHA-256 failed");
        return 0;
    }
    char hex[64];
    for (int i = 0; i < 32; i++) {
        hex[i * 2] = HEX[(digest[i] >> 4) & 0xf];
        hex[i * 2 + 1] = HEX[digest[i] & 0xf];
    }
    k_bld_append(out, hex, 64);
    return 1;
}

uint8_t kgw_hmac_sha256(kgw_slice key, kgw_slice data, k_rref out) {
    uint8_t mac[32];
    size_t out_len = 0;
    if (!EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL,
                   key.data ? key.data : (const uint8_t *)"",
                   (size_t)(key.len > 0 ? key.len : 0),
                   data.data ? data.data : (const uint8_t *)"",
                   (size_t)(data.len > 0 ? data.len : 0),
                   mac, sizeof(mac), &out_len) || out_len != 32) {
        kgw_set_error("HMAC-SHA256 failed");
        return 0;
    }
    k_bld_append(out, mac, 32);
    return 1;
}

uint8_t kgw_hkdf_sha256_32(kgw_slice ikm, kgw_slice salt, kgw_slice info, k_rref out) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) {
        kgw_set_error("HKDF unavailable");
        return 0;
    }
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) {
        kgw_set_error("HKDF ctx failed");
        return 0;
    }
    OSSL_PARAM params[5];
    int pi = 0;
    params[pi++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    params[pi++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY,
        (void *)(ikm.data ? ikm.data : (const uint8_t *)""),
        (size_t)(ikm.len > 0 ? ikm.len : 0));
    params[pi++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT,
        (void *)(salt.data ? salt.data : (const uint8_t *)""),
        (size_t)(salt.len > 0 ? salt.len : 0));
    params[pi++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO,
        (void *)(info.data ? info.data : (const uint8_t *)""),
        (size_t)(info.len > 0 ? info.len : 0));
    params[pi] = OSSL_PARAM_construct_end();

    uint8_t derived[32];
    int ok = EVP_KDF_derive(ctx, derived, sizeof(derived), params) == 1;
    EVP_KDF_CTX_free(ctx);
    if (!ok) {
        kgw_set_error("HKDF derive failed");
        return 0;
    }
    k_bld_append(out, derived, 32);
    OPENSSL_cleanse(derived, sizeof(derived));
    return 1;
}

uint8_t kgw_random_bytes(int64_t n, k_rref out) {
    if (n < 0 || n > 65536) return 0;
    if (n == 0) return 1;
    uint8_t buf[1024];
    int64_t rem = n;
    while (rem > 0) {
        int chunk = (int)(rem > (int64_t)sizeof(buf) ? (int64_t)sizeof(buf) : rem);
        if (RAND_bytes(buf, chunk) != 1) {
            kgw_set_error("RAND_bytes failed");
            return 0;
        }
        k_bld_append(out, buf, chunk);
        rem -= chunk;
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    return 1;
}

uint8_t kgw_ct_eq(kgw_slice a, kgw_slice b) {
    if (a.len != b.len || a.len < 0) return 0;
    if (a.len == 0) return 1;
    return CRYPTO_memcmp(a.data, b.data, (size_t)a.len) == 0 ? 1 : 0;
}

static uint8_t kgw_append_bio(BIO *bio, k_rref out) {
    BUF_MEM *mem = NULL;
    BIO_get_mem_ptr(bio, &mem);
    if (!mem || mem->length == 0) return 0;
    k_bld_append(out, mem->data, (int64_t)mem->length);
    return 1;
}

uint8_t kgw_ed25519_keygen(k_rref out_priv_pem, k_rref out_pub_pem) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    if (!pkey) {
        kgw_set_error("Ed25519 keygen failed");
        return 0;
    }
    BIO *priv_bio = BIO_new(BIO_s_mem());
    BIO *pub_bio = BIO_new(BIO_s_mem());
    uint8_t ok = priv_bio && pub_bio &&
                 PEM_write_bio_PrivateKey(priv_bio, pkey, NULL, NULL, 0, NULL, NULL) == 1 &&
                 PEM_write_bio_PUBKEY(pub_bio, pkey) == 1 &&
                 kgw_append_bio(priv_bio, out_priv_pem) &&
                 kgw_append_bio(pub_bio, out_pub_pem);
    BIO_free(priv_bio);
    BIO_free(pub_bio);
    EVP_PKEY_free(pkey);
    return ok;
}

uint8_t kgw_ed25519_pubkey_from_priv_pem(kgw_slice priv_pem, k_rref out_pub_pem) {
    if (!priv_pem.data || priv_pem.len <= 0) return 0;
    BIO *in = BIO_new_mem_buf(priv_pem.data, (int)priv_pem.len);
    if (!in) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(in, NULL, NULL, NULL);
    BIO_free(in);
    if (!pkey) return 0;
    BIO *pub_bio = BIO_new(BIO_s_mem());
    uint8_t ok = pub_bio &&
                 PEM_write_bio_PUBKEY(pub_bio, pkey) == 1 &&
                 kgw_append_bio(pub_bio, out_pub_pem);
    BIO_free(pub_bio);
    EVP_PKEY_free(pkey);
    return ok;
}

uint8_t kgw_ed25519_pubkey_from_der(kgw_slice spki_der, k_rref out_pub_pem) {
    if (!spki_der.data || spki_der.len <= 0) return 0;
    const unsigned char *p = spki_der.data;
    EVP_PKEY *pkey = d2i_PUBKEY(NULL, &p, (long)spki_der.len);
    if (!pkey) return 0;
    BIO *pub_bio = BIO_new(BIO_s_mem());
    uint8_t ok = pub_bio &&
                 PEM_write_bio_PUBKEY(pub_bio, pkey) == 1 &&
                 kgw_append_bio(pub_bio, out_pub_pem);
    BIO_free(pub_bio);
    EVP_PKEY_free(pkey);
    return ok;
}

uint8_t kgw_ed25519_sign_pem(kgw_slice priv_pem, kgw_slice msg, k_rref out_sig) {
    if (!priv_pem.data || priv_pem.len <= 0) return 0;
    BIO *in = BIO_new_mem_buf(priv_pem.data, (int)priv_pem.len);
    if (!in) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(in, NULL, NULL, NULL);
    BIO_free(in);
    if (!pkey) return 0;

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    uint8_t sig[64];
    size_t sig_len = sizeof(sig);
    uint8_t ok = md &&
                 EVP_DigestSignInit(md, NULL, NULL, NULL, pkey) == 1 &&
                 EVP_DigestSign(md, sig, &sig_len,
                                msg.data ? msg.data : (const uint8_t *)"",
                                (size_t)(msg.len > 0 ? msg.len : 0)) == 1 &&
                 sig_len == 64;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    if (!ok) {
        kgw_set_error("Ed25519 sign failed");
        return 0;
    }
    k_bld_append(out_sig, sig, 64);
    return 1;
}

uint8_t kgw_ed25519_verify_pem(kgw_slice pub_pem, kgw_slice msg, kgw_slice sig) {
    if (!pub_pem.data || pub_pem.len <= 0 || !sig.data || sig.len != 64) return 0;
    BIO *in = BIO_new_mem_buf(pub_pem.data, (int)pub_pem.len);
    if (!in) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(in, NULL, NULL, NULL);
    BIO_free(in);
    if (!pkey) return 0;

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    uint8_t ok = md &&
                 EVP_DigestVerifyInit(md, NULL, NULL, NULL, pkey) == 1 &&
                 EVP_DigestVerify(md, sig.data, (size_t)sig.len,
                                  msg.data ? msg.data : (const uint8_t *)"",
                                  (size_t)(msg.len > 0 ? msg.len : 0)) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    return ok;
}

uint8_t kgw_ed25519_validate_public_pem(kgw_slice pub_pem) {
    if (!pub_pem.data || pub_pem.len <= 0 || pub_pem.len > 4096) return 0;
    BIO *input = BIO_new_mem_buf(pub_pem.data, (int)pub_pem.len);
    if (!input) return 0;
    EVP_PKEY *key = PEM_read_bio_PUBKEY(input, NULL, NULL, NULL);
    BIO_free(input);
    uint8_t valid = key && EVP_PKEY_base_id(key) == EVP_PKEY_ED25519;
    EVP_PKEY_free(key);
    return valid;
}

uint8_t kgw_x25519_keygen(k_rref out_secret32, k_rref out_pub32) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    if (!pkey) return 0;
    uint8_t priv[32], pub[32];
    size_t priv_len = sizeof(priv), pub_len = sizeof(pub);
    uint8_t ok = EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len) == 1 &&
                 EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) == 1 &&
                 priv_len == 32 && pub_len == 32;
    EVP_PKEY_free(pkey);
    if (ok) {
        k_bld_append(out_secret32, priv, 32);
        k_bld_append(out_pub32, pub, 32);
    }
    OPENSSL_cleanse(priv, sizeof(priv));
    return ok;
}

uint8_t kgw_x25519_pub(kgw_slice secret32, k_rref out_pub32) {
    if (!secret32.data || secret32.len != 32) return 0;
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret32.data, 32);
    if (!pkey) return 0;
    uint8_t pub[32];
    size_t pub_len = sizeof(pub);
    uint8_t ok = EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) == 1 && pub_len == 32;
    EVP_PKEY_free(pkey);
    if (ok) {
        k_bld_append(out_pub32, pub, 32);
    }
    return ok;
}

uint8_t kgw_x25519_dh(kgw_slice secret32, kgw_slice peer_pub32, k_rref out_shared32) {
    if (!secret32.data || secret32.len != 32 || !peer_pub32.data || peer_pub32.len != 32) {
        return 0;
    }
    EVP_PKEY *priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret32.data, 32);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub32.data, 32);
    if (!priv || !peer) {
        EVP_PKEY_free(priv);
        EVP_PKEY_free(peer);
        return 0;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    uint8_t shared[32];
    size_t shared_len = sizeof(shared);
    uint8_t ok = ctx &&
                 EVP_PKEY_derive_init(ctx) == 1 &&
                 EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
                 EVP_PKEY_derive(ctx, shared, &shared_len) == 1 &&
                 shared_len == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    if (!ok) return 0;
    uint8_t nz = 0;
    for (int i = 0; i < 32; i++) nz |= shared[i];
    if (nz == 0) return 0;
    k_bld_append(out_shared32, shared, 32);
    OPENSSL_cleanse(shared, sizeof(shared));
    return 1;
}

uint8_t kgw_chacha20_poly1305_seal(kgw_slice key32, kgw_slice nonce12, kgw_slice pt, k_rref out) {
    if (!key32.data || key32.len != 32 || !nonce12.data || nonce12.len != 12 || pt.len < 0) {
        return 0;
    }
    size_t pt_len = (size_t)pt.len;
    uint8_t *buf = malloc(pt_len + 16);
    if (!buf) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, total = 0;
    uint8_t tag[16];
    uint8_t ok = ctx &&
                 EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
                 EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
                 EVP_EncryptInit_ex(ctx, NULL, NULL, key32.data, nonce12.data) == 1 &&
                 (pt_len == 0 || EVP_EncryptUpdate(ctx, buf, &len, pt.data, (int)pt_len) == 1);
    if (ok) {
        total = len;
        ok = EVP_EncryptFinal_ex(ctx, buf + total, &len) == 1;
    }
    if (ok) {
        total += len;
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok) {
        memcpy(buf + total, tag, 16);
        k_bld_append(out, buf, (int64_t)(total + 16));
    }
    OPENSSL_cleanse(buf, pt_len + 16);
    free(buf);
    return ok;
}

uint8_t kgw_chacha20_poly1305_open(kgw_slice key32, kgw_slice nonce12, kgw_slice ct, k_rref out) {
    if (!key32.data || key32.len != 32 || !nonce12.data || nonce12.len != 12 ||
        !ct.data || ct.len < 16) {
        return 0;
    }
    size_t body_len = (size_t)(ct.len - 16);
    const uint8_t *tag = ct.data + body_len;
    uint8_t *buf = body_len > 0 ? malloc(body_len) : NULL;
    if (body_len > 0 && !buf) return 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, total = 0;
    uint8_t dummy[1];
    uint8_t ok = ctx &&
                 EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
                 EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
                 EVP_DecryptInit_ex(ctx, NULL, NULL, key32.data, nonce12.data) == 1 &&
                 (body_len == 0 || EVP_DecryptUpdate(ctx, buf, &len, ct.data, (int)body_len) == 1);
    if (ok) {
        total = len;
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) == 1 &&
             EVP_DecryptFinal_ex(ctx, body_len > 0 ? buf + total : dummy, &len) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok) {
        total += len;
        if (total > 0) {
            k_bld_append(out, buf, (int64_t)total);
        }
    }
    if (buf) {
        OPENSSL_cleanse(buf, body_len);
        free(buf);
    }
    return ok;
}

/* PHC unpadded Base64 encode/decode */
static size_t kgw_b64_nopad_encode(const uint8_t *in, size_t len, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        if (i + 1 < len) out[o++] = T[(v >> 6) & 63];
        if (i + 2 < len) out[o++] = T[v & 63];
    }
    out[o] = '\0';
    return o;
}

static int kgw_b64_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int kgw_b64_nopad_decode(const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    size_t o = 0;
    size_t i = 0;
    while (i < len) {
        size_t rem = len - i;
        if (rem == 1) return -1;
        int a = kgw_b64_val(in[i]);
        int b = kgw_b64_val(in[i + 1]);
        if (a < 0 || b < 0 || o >= cap) return -1;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12);
        out[o++] = (uint8_t)(v >> 16);
        if (rem >= 3) {
            int c = kgw_b64_val(in[i + 2]);
            if (c < 0 || o >= cap) return -1;
            v |= ((uint32_t)c << 6);
            out[o++] = (uint8_t)(v >> 8);
            if (rem >= 4) {
                int d = kgw_b64_val(in[i + 3]);
                if (d < 0 || o >= cap) return -1;
                v |= (uint32_t)d;
                out[o++] = (uint8_t)v;
                i += 4;
                continue;
            }
            i += 3;
            continue;
        }
        i += 2;
    }
    return (int)o;
}

static uint8_t kgw_argon2id_derive(
    const uint8_t *pw, size_t pw_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t memcost, uint32_t iter, uint32_t lanes, uint32_t version,
    uint8_t *out, size_t out_len) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    if (!kdf) {
        kgw_set_error("OpenSSL ARGON2ID unavailable");
        return 0;
    }
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) return 0;

    uint32_t threads = lanes;
    OSSL_PARAM params[8];
    int pi = 0;
    params[pi++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_PASSWORD, (void *)(pw ? pw : (const uint8_t *)""), pw_len);
    params[pi++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT, (void *)(salt ? salt : (const uint8_t *)""), salt_len);
    params[pi++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost);
    params[pi++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
    params[pi++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    params[pi++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
    params[pi++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version);
    params[pi] = OSSL_PARAM_construct_end();

    uint8_t ok = EVP_KDF_derive(ctx, out, out_len, params) == 1;
    EVP_KDF_CTX_free(ctx);
    return ok;
}

uint8_t kgw_argon2id_hash(kgw_slice password, k_rref out_phc) {
    if (password.len < 0) return 0;
    uint8_t salt[16], digest[32];
    if (RAND_bytes(salt, sizeof(salt)) != 1) return 0;
    if (!kgw_argon2id_derive(password.data, (size_t)password.len,
                             salt, sizeof(salt), 19456, 2, 1, 19,
                             digest, sizeof(digest))) {
        return 0;
    }
    char salt_b64[32], hash_b64[64], phc[160];
    kgw_b64_nopad_encode(salt, sizeof(salt), salt_b64);
    kgw_b64_nopad_encode(digest, sizeof(digest), hash_b64);
    int n = snprintf(phc, sizeof(phc), "$argon2id$v=19$m=19456,t=2,p=1$%s$%s", salt_b64, hash_b64);
    OPENSSL_cleanse(digest, sizeof(digest));
    if (n <= 0) return 0;
    k_bld_append(out_phc, phc, (int64_t)n);
    return 1;
}

uint8_t kgw_argon2id_verify(kgw_slice password, kgw_slice phc) {
    if (password.len < 0 || !phc.data || phc.len < 20 || phc.len >= 512) return 0;
    char buf[512];
    memcpy(buf, phc.data, (size_t)phc.len);
    buf[phc.len] = '\0';

    if (strncmp(buf, "$argon2id$", 10) != 0) return 0;
    char *p = buf + 10;
    uint32_t version = 19;
    if (strncmp(p, "v=", 2) == 0) {
        char *dollar = strchr(p, '$');
        if (!dollar) return 0;
        *dollar = '\0';
        version = (uint32_t)strtoul(p + 2, NULL, 10);
        p = dollar + 1;
    }
    char *dollar_salt = strchr(p, '$');
    if (!dollar_salt) return 0;
    *dollar_salt = '\0';
    uint32_t m = 0, t = 0, lanes = 0;
    if (sscanf(p, "m=%u,t=%u,p=%u", &m, &t, &lanes) != 3 ||
        m < 8 || t < 1 || lanes < 1 || lanes > 64 || m > 262144) {
        return 0;
    }
    p = dollar_salt + 1;
    char *dollar_hash = strchr(p, '$');
    if (!dollar_hash) return 0;
    *dollar_hash = '\0';
    const char *salt_str = p;
    const char *hash_str = dollar_hash + 1;

    uint8_t salt[64], expected[64], derived[64];
    int salt_len = kgw_b64_nopad_decode((const uint8_t *)salt_str, strlen(salt_str), salt, sizeof(salt));
    int hash_len = kgw_b64_nopad_decode((const uint8_t *)hash_str, strlen(hash_str), expected, sizeof(expected));
    if (salt_len <= 0 || hash_len < 16 || hash_len > 64) return 0;

    if (!kgw_argon2id_derive(password.data, (size_t)password.len,
                             salt, (size_t)salt_len, m, t, lanes, version,
                             derived, (size_t)hash_len)) {
        return 0;
    }
    uint8_t eq = CRYPTO_memcmp(derived, expected, (size_t)hash_len) == 0 ? 1 : 0;
    OPENSSL_cleanse(derived, sizeof(derived));
    return eq;
}

enum {
    KGW_KEY_DIGEST_SIZE = 32,
    KGW_MAX_ARGON2_WORKERS = 4,
    KGW_PENDING_KEY_SLOTS = 16,
    KGW_VERIFIED_KEY_SLOTS = 256
};

struct kgw_pending_key {
    uint8_t digest[KGW_KEY_DIGEST_SIZE];
    unsigned waiters;
    uint8_t running;
    uint8_t verified;
};

static pthread_mutex_t kgw_key_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t kgw_key_changed = PTHREAD_COND_INITIALIZER;
static struct kgw_pending_key kgw_pending_keys[KGW_PENDING_KEY_SLOTS];
static uint8_t kgw_verified_keys[KGW_VERIFIED_KEY_SLOTS][KGW_KEY_DIGEST_SIZE];
static size_t kgw_verified_key_count;
static size_t kgw_verified_key_next;

static uint8_t kgw_inference_key_digest(
    kgw_slice token, kgw_slice phc, uint8_t digest[KGW_KEY_DIGEST_SIZE]) {
    // A policy with a different verifier must verify the token again.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return 0;
    const uint8_t separator = 0;
    unsigned int length = 0;
    uint8_t ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, token.data, (size_t)token.len) == 1 &&
        EVP_DigestUpdate(ctx, &separator, sizeof(separator)) == 1 &&
        EVP_DigestUpdate(ctx, phc.data, (size_t)phc.len) == 1 &&
        EVP_DigestFinal_ex(ctx, digest, &length) == 1 && length == KGW_KEY_DIGEST_SIZE;
    EVP_MD_CTX_free(ctx);
    return ok;
}

int32_t kgw_verify_managed_inference_key(kgw_slice token, kgw_slice phc) {
    if (!token.data || token.len <= 0 || !phc.data || phc.len <= 0) return 0;
    uint8_t digest[KGW_KEY_DIGEST_SIZE];
    if (!kgw_inference_key_digest(token, phc, digest)) return -1;

    pthread_mutex_lock(&kgw_key_mutex);
    for (size_t i = 0; i < kgw_verified_key_count; i++) {
        if (CRYPTO_memcmp(kgw_verified_keys[i], digest, sizeof(digest)) == 0) {
            pthread_mutex_unlock(&kgw_key_mutex);
            return 1;
        }
    }
    unsigned active = 0;
    struct kgw_pending_key *available = NULL;
    for (size_t i = 0; i < KGW_PENDING_KEY_SLOTS; i++) {
        struct kgw_pending_key *entry = &kgw_pending_keys[i];
        // Waiters retain the completed result until the last one reads it.
        if (!entry->running && entry->waiters == 0) {
            available = entry;
            continue;
        }
        active += entry->running;
        if (CRYPTO_memcmp(entry->digest, digest, sizeof(digest)) == 0) {
            entry->waiters++;
            while (entry->running) {
                pthread_cond_wait(&kgw_key_changed, &kgw_key_mutex);
            }
            uint8_t verified = entry->verified;
            entry->waiters--;
            pthread_mutex_unlock(&kgw_key_mutex);
            return verified;
        }
    }
    if (!available || active >= KGW_MAX_ARGON2_WORKERS) {
        pthread_mutex_unlock(&kgw_key_mutex);
        return -1;
    }
    memcpy(available->digest, digest, sizeof(digest));
    available->running = 1;
    pthread_mutex_unlock(&kgw_key_mutex);

    uint8_t verified = kgw_argon2id_verify(token, phc);

    pthread_mutex_lock(&kgw_key_mutex);
    available->verified = verified;
    available->running = 0;
    if (verified) {
        memcpy(kgw_verified_keys[kgw_verified_key_next], digest, sizeof(digest));
        kgw_verified_key_next = (kgw_verified_key_next + 1) % KGW_VERIFIED_KEY_SLOTS;
        if (kgw_verified_key_count < KGW_VERIFIED_KEY_SLOTS) kgw_verified_key_count++;
    }
    pthread_cond_broadcast(&kgw_key_changed);
    pthread_mutex_unlock(&kgw_key_mutex);
    return verified;
}
