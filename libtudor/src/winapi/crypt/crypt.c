#include <openssl/evp.h>
#include <openssl/ecdsa.h>
#include <openssl/rand.h>
#include "crypt.h"

__winfnc BOOL CryptAcquireContextA(struct crypt_provider **prov, const char *cont_name, const char *prov_name, DWORD prov_type, DWORD flags) {
    switch(prov_type) {
        case PROV_RSA_AES: *prov = &crypt_prov_rsa_aes; return TRUE;
        case PROV_RSA_FULL: *prov = &crypt_prov_rsa_aes; return TRUE; //hashing (CryptCreateHash) is provider independent here
        default: {
            log_warn("CryptAcquireContextA | Couldn't find provider for container '%s' provider '%s' provider type 0x%x flags 0x%x", cont_name, prov_name, prov_type, flags);
            return FALSE;
        }
    }
}
WINAPI(CryptAcquireContextA)

__winfnc BOOL CryptAcquireContextW(struct crypt_provider **prov, const char16_t *cont_name, const char16_t *prov_name, DWORD prov_type, DWORD flags) {
    char cont[128] = {0}, pname[128] = {0};
    for(int i = 0; cont_name && cont_name[i] && i < 127; i++) cont[i] = cont_name[i] < 0x80 ? (char) cont_name[i] : '?';
    for(int i = 0; prov_name && prov_name[i] && i < 127; i++) pname[i] = prov_name[i] < 0x80 ? (char) prov_name[i] : '?';
    return CryptAcquireContextA(prov, cont_name ? cont : NULL, prov_name ? pname : NULL, prov_type, flags);
}
WINAPI(CryptAcquireContextW)

__winfnc BOOL CryptReleaseContext(struct crypt_provider *prov, DWORD flags) {
    return TRUE;
}
WINAPI(CryptReleaseContext)

__winfnc BOOL CryptImportKey(struct crypt_provider *prov, const BLOBHEADER *data, DWORD data_len, struct crypt_key *pub_key, DWORD flags, struct crypt_key **out) {
    if(!prov->import_key) { winerr_set(); return FALSE; }
    if(pub_key) {
        log_warn("CryptImportKey called with encrypted key data!");
        winerr_set();
        return FALSE;
    }

    if(data_len < sizeof(BLOBHEADER)) { winerr_set_code(ERROR_INSUFFICIENT_BUFFER); return FALSE; }

    //Allocate key
    struct crypt_key *key = (struct crypt_key*) malloc(sizeof(struct crypt_key));
    if(!key) { winerr_set_errno(); return FALSE; }
    key->prov = prov;
    key->key_data = NULL;
    key->alg = data->aiKeyAlg;
    key->mode = 1; //CRYPT_MODE_CBC
    key->padding = 1; //PKCS5_PADDING
    memset(key->iv, 0, sizeof(key->iv));
    memset(key->cur_iv, 0, sizeof(key->cur_iv));
    key->in_progress = FALSE;

    if(data->bType == type_PLAINTEXTKEYBLOB) {
        //Copy plaintext data
        PLAINTEXTKEYBLOB *blob = (PLAINTEXTKEYBLOB*) data;
        if(data_len < sizeof(PLAINTEXTKEYBLOB) + blob->dwKeySize) { winerr_set_code(ERROR_INSUFFICIENT_BUFFER); return FALSE; }

        key->plain_data = malloc(blob->dwKeySize);
        key->plain_size = blob->dwKeySize;
        if(!key->plain_data) {
            winerr_set_errno();
            free(key);
            return FALSE;
        }
        memcpy(key->plain_data, blob+1, blob->dwKeySize);
    } else {
        key->plain_data = NULL;
        key->plain_size = 0;
    }

    //Import key
    if(!prov->import_key(prov, data, data_len, &key->key_data)) {
        winerr_set_errno();
        free(key->plain_data);
        free(key);
        return FALSE;
    }

    *out = key;
    return TRUE;
}
WINAPI(CryptImportKey)

__winfnc BOOL CryptDestroyKey(struct crypt_key *key) {
    if(key->prov->destroy_key) key->prov->destroy_key(key->prov, key->key_data);
    free(key->plain_data);
    free(key);
    return TRUE;
}
WINAPI(CryptDestroyKey)

/* Legacy CryptoAPI AES (used by the 110 driver's palCryptoAesCbc to unwrap pairing data).
 * Semantics follow the Microsoft providers: CBC by default, PKCS#5 padding added/removed on the
 * Final call, and the IV chained across non-final calls (reset to the key IV after Final). */
#define KP_IV 1
#define KP_PADDING 3
#define KP_MODE 4
#define CRYPT_MODE_CBC 1
#define CRYPT_MODE_ECB 2
#define NTE_BAD_DATA 0x80090005
#ifndef ERROR_MORE_DATA
#define ERROR_MORE_DATA 234
#endif
#ifndef ERROR_OUTOFMEMORY
#define ERROR_OUTOFMEMORY 14
#endif
#define NTE_BAD_LEN 0x80090004
#define NTE_BAD_KEY 0x80090003
#define NTE_BAD_TYPE 0x8009000A

__winfnc BOOL CryptSetKeyParam(struct crypt_key *key, DWORD param, const BYTE *data, DWORD flags) {
    switch(param) {
        case KP_IV: memcpy(key->iv, data, 16); memcpy(key->cur_iv, data, 16); key->in_progress = FALSE; return TRUE;
        case KP_MODE: key->mode = *(const DWORD*) data; return TRUE;
        case KP_PADDING: key->padding = *(const DWORD*) data; return TRUE;
        default:
            log_warn("CryptSetKeyParam: unsupported param %u", param);
            winerr_set_code(NTE_BAD_TYPE);
            return FALSE;
    }
}
WINAPI(CryptSetKeyParam)

static const EVP_CIPHER *crypt_aes_cipher(struct crypt_key *key) {
    if(!key->plain_data) return NULL;
    bool ecb = key->mode == CRYPT_MODE_ECB;
    switch(key->plain_size) {
        case 16: return ecb ? EVP_aes_128_ecb() : EVP_aes_128_cbc();
        case 24: return ecb ? EVP_aes_192_ecb() : EVP_aes_192_cbc();
        case 32: return ecb ? EVP_aes_256_ecb() : EVP_aes_256_cbc();
        default: return NULL;
    }
}

//Run AES over whole blocks (no padding); updates the chained IV
static BOOL crypt_aes_blocks(struct crypt_key *key, bool enc, BYTE *data, size_t len) {
    const EVP_CIPHER *cipher = crypt_aes_cipher(key);
    if(!cipher) { log_warn("Crypt%scrypt: unsupported key (alg 0x%x, %zu bytes)", enc ? "En" : "De", key->alg, key->plain_size); winerr_set_code(NTE_BAD_KEY); return FALSE; }
    if(len == 0) return TRUE;
    if(len % 16) { winerr_set_code(NTE_BAD_LEN); return FALSE; }

    BYTE next_iv[16];
    if(!enc) memcpy(next_iv, data + len - 16, 16);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if(!ctx) { winerr_set_code(ERROR_OUTOFMEMORY); return FALSE; }
    int out_len = 0, fin_len = 0;
    bool ok = EVP_CipherInit_ex(ctx, cipher, NULL, key->plain_data, key->mode == CRYPT_MODE_ECB ? NULL : key->cur_iv, enc ? 1 : 0)
        && EVP_CIPHER_CTX_set_padding(ctx, 0)
        && EVP_CipherUpdate(ctx, data, &out_len, data, (int) len)
        && EVP_CipherFinal_ex(ctx, data + out_len, &fin_len);
    EVP_CIPHER_CTX_free(ctx);
    if(!ok) { winerr_set_code(NTE_BAD_DATA); return FALSE; }

    if(enc) memcpy(key->cur_iv, data + len - 16, 16);
    else memcpy(key->cur_iv, next_iv, 16);
    return TRUE;
}

__winfnc BOOL CryptDecrypt(struct crypt_key *key, HANDLE hash, BOOL final, DWORD flags, BYTE *data, DWORD *data_len) {
    if(hash) log_warn("CryptDecrypt called with a hash object - ignoring it");
    if(!key->in_progress) memcpy(key->cur_iv, key->iv, 16);
    key->in_progress = TRUE;

    size_t len = *data_len;
    if(!crypt_aes_blocks(key, false, data, len)) { key->in_progress = FALSE; return FALSE; }

    if(final) {
        key->in_progress = FALSE;
        if(len < 16) { winerr_set_code(NTE_BAD_DATA); return FALSE; }
        BYTE pad = data[len-1];
        if(pad == 0 || pad > 16) { winerr_set_code(NTE_BAD_DATA); return FALSE; }
        for(size_t i = 0; i < pad; i++) if(data[len-1-i] != pad) { winerr_set_code(NTE_BAD_DATA); return FALSE; }
        len -= pad;
    }
    log_debug("CryptDecrypt(alg 0x%x, %zu-bit, final=%d) %u -> %zu bytes", key->alg, key->plain_size * 8, final, *data_len, len);
    *data_len = (DWORD) len;
    return TRUE;
}
WINAPI(CryptDecrypt)

__winfnc BOOL CryptEncrypt(struct crypt_key *key, HANDLE hash, BOOL final, DWORD flags, BYTE *data, DWORD *data_len, DWORD buf_len) {
    if(hash) log_warn("CryptEncrypt called with a hash object - ignoring it");
    size_t len = *data_len, out_len = final ? (len / 16 + 1) * 16 : len;

    //Size query / buffer check
    if(!data) { *data_len = (DWORD) out_len; return TRUE; }
    if(out_len > buf_len) { *data_len = (DWORD) out_len; winerr_set_code(ERROR_MORE_DATA); return FALSE; }

    if(!key->in_progress) memcpy(key->cur_iv, key->iv, 16);
    key->in_progress = TRUE;
    if(final) {
        BYTE pad = (BYTE) (out_len - len);
        memset(data + len, pad, pad);
    }
    if(!crypt_aes_blocks(key, true, data, out_len)) { key->in_progress = FALSE; return FALSE; }
    if(final) key->in_progress = FALSE;
    log_debug("CryptEncrypt(alg 0x%x, %zu-bit, final=%d) %zu -> %zu bytes", key->alg, key->plain_size * 8, final, len, out_len);
    *data_len = (DWORD) out_len;
    return TRUE;
}
WINAPI(CryptEncrypt)

__winfnc BOOL CryptCreateHash(struct crypt_provider *prov, ALG_ID alg_id, struct crypt_key *key, DWORD flags, struct crypt_hash **out) {
    //Get the algorithm
    struct crypt_hash_algorithm *algo;
    switch(alg_id) {
        case CALG_SHA1: algo = (struct crypt_hash_algorithm*) &crypt_hash_algo_sha1; break;
        case CALG_SHA_256: algo = (struct crypt_hash_algorithm*) &crypt_hash_algo_sha256; break;
        case CALG_SHA_384: algo = (struct crypt_hash_algorithm*) &crypt_hash_algo_sha384; break;
        case CALG_SHA_512: algo = (struct crypt_hash_algorithm*) &crypt_hash_algo_sha512; break;
        case CALG_HMAC: algo = &crypt_hash_algo_hmac; break;
        default: {
            log_warn("CryptCreateHash | Couldn't find algorithm id 0x%x flags 0x%x", alg_id, flags);
            return FALSE;
        }
    }

    //Allocate and create hash
    struct crypt_hash *hash = (struct crypt_hash*) malloc(sizeof(struct crypt_hash));
    if(!hash) { winerr_set_errno(); return FALSE; }
    hash->algo = algo;
    hash->hash_data = NULL;

    if(!algo->create_hash(algo, key, &hash->hash_data)) {
        free(hash);
        return FALSE;
    }

    *out = hash;
    return TRUE;
}
WINAPI(CryptCreateHash)

__winfnc BOOL CryptDestroyHash(struct crypt_hash *hash) {
    if(hash->algo->destroy_hash) hash->algo->destroy_hash(hash->algo, hash->hash_data);
    free(hash);
    return TRUE;
}
WINAPI(CryptDestroyHash)

__winfnc BOOL CryptDuplicateHash(struct crypt_hash *hash, DWORD *reserved, DWORD flags, struct crypt_hash **out) {
    //Allocate and duplicate hash
    struct crypt_hash *nhash = (struct crypt_hash*) malloc(sizeof(struct crypt_hash));
    if(!nhash) { winerr_set_errno(); return FALSE; }
    nhash->algo = hash->algo;
    nhash->hash_data = NULL;

    if(!hash->algo->duplicate_hash(hash->algo, hash->hash_data, &nhash->hash_data)) {
        free(nhash);
        return FALSE;
    }

    *out = nhash;
    return TRUE;
}
WINAPI(CryptDuplicateHash)

__winfnc BOOL CryptGetHashParam(struct crypt_hash *hash, DWORD param, BYTE *data, DWORD *data_len, DWORD flags) {
    size_t buf_size = *data_len;
    BOOL suc = hash->algo->get_hash_param(hash->algo, hash->hash_data, param, data, &buf_size);
    *data_len = (size_t) buf_size;
    return suc;
}
WINAPI(CryptGetHashParam)

__winfnc BOOL CryptSetHashParam(struct crypt_hash *hash, DWORD param, const BYTE *data, DWORD flags) {
    return hash->algo->set_hash_param(hash->algo, hash->hash_data, param, data);
}
WINAPI(CryptSetHashParam)

__winfnc BOOL CryptHashData(struct crypt_hash *hash, const BYTE *data, DWORD data_len, DWORD flags) {
    return hash->algo->update_hash(hash->algo, hash->hash_data, data, data_len);
}
WINAPI(CryptHashData)

__winfnc BOOL CryptEncodeObject(DWORD cert_enc_type, const char *struct_type, void *struct_info, BYTE *enc, DWORD *enc_size) {
    //Handle integer constants
    if(!(((uintptr_t) struct_type) & (128llu << sizeof(uintptr_t)))) {
        switch((uintptr_t) struct_type) {
            case X509_ECC_SIGNATURE: {
                CERT_ECC_SIGNATURE *ecc_sig = (CERT_ECC_SIGNATURE*) struct_info;

                //Create signature
                ECDSA_SIG *sig;
                LIBCRYPTO_ERR(sig = ECDSA_SIG_new());

                BIGNUM *sig_r, *sig_s;
                LIBCRYPTO_ERR(sig_r = BN_new());
                LIBCRYPTO_ERR(sig_s = BN_new());
                LIBCRYPTO_ERR(BN_lebin2bn(ecc_sig->r.pbData, ecc_sig->r.cbData, sig_r));
                LIBCRYPTO_ERR(BN_lebin2bn(ecc_sig->s.pbData, ecc_sig->s.cbData, sig_s));
                LIBCRYPTO_ERR(ECDSA_SIG_set0(sig, sig_r, sig_s));

                //Encode signature
                int sig_size = i2d_ECDSA_SIG(sig, NULL);
                if(enc && *enc_size >= sig_size) {
                    i2d_ECDSA_SIG(sig, &enc);
                } else if(enc) {
                    ECDSA_SIG_free(sig);
                    winerr_set_code(ERROR_INSUFFICIENT_BUFFER);
                    return FALSE;
                }

                ECDSA_SIG_free(sig);
                *enc_size = sig_size;
                return TRUE;
            }
            default: {
                log_debug("CryptEncodeObject | Unsupported arguments! cert_enc_type %x struct_type %lx", cert_enc_type, (uintptr_t) struct_type);
                winerr_set();
                return FALSE;
            }
        }
    }

    log_debug("CryptEncodeObject | Unsupported arguments! cert_enc_type %x struct_type '%s'", cert_enc_type, struct_type);
    winerr_set();
    return FALSE;
}
WINAPI(CryptEncodeObject)

__winfnc BOOL CryptDecodeObject(DWORD cert_enc_type, const char *struct_type, const BYTE *enc, DWORD enc_size, DWORD flags, void *struct_info, DWORD *struct_info_size) {
    //Handle integer constants
    if(!(((uintptr_t) struct_type) & (128llu << sizeof(uintptr_t)))) {
        switch((uintptr_t) struct_type) {
            case X509_ECC_SIGNATURE: {
                //Decode signature
                ECDSA_SIG *sig;
                LIBCRYPTO_ERR(sig = d2i_ECDSA_SIG(NULL, &enc, (long) enc_size));

                //Store signature
                const BIGNUM *sig_r = ECDSA_SIG_get0_r(sig), *sig_s = ECDSA_SIG_get0_s(sig);
                int sig_size = sizeof(CERT_ECC_SIGNATURE) + BN_num_bytes(sig_r) + BN_num_bytes(sig_s);
                if(struct_info && *struct_info_size >= sig_size) {
                    CERT_ECC_SIGNATURE *ecc_sig = (CERT_ECC_SIGNATURE*) struct_info;
                    ecc_sig->r.cbData = BN_num_bytes(sig_r);
                    ecc_sig->r.pbData = (BYTE*) struct_info + sizeof(CERT_ECC_SIGNATURE);
                    ecc_sig->s.cbData = BN_num_bytes(sig_s);
                    ecc_sig->s.pbData = (BYTE*) struct_info + sizeof(CERT_ECC_SIGNATURE) + ecc_sig->r.cbData;
                    LIBCRYPTO_ERR(BN_bn2lebinpad(sig_r, ecc_sig->r.pbData, ecc_sig->r.cbData));
                    LIBCRYPTO_ERR(BN_bn2lebinpad(sig_s, ecc_sig->s.pbData, ecc_sig->s.cbData));
                } else if(struct_info) { winerr_set_code(ERROR_INSUFFICIENT_BUFFER); return FALSE; }

                *struct_info_size = sig_size;
                ECDSA_SIG_free(sig);
                return TRUE;
            }
            default: {
                log_debug("CryptDecodeObject | Unsupported arguments! cert_enc_type %x struct_type %lx", cert_enc_type, (uintptr_t) struct_type);
                winerr_set();
                return FALSE;
            }
        }
    }

    log_debug("CryptDecodeObject | Unsupported arguments! cert_enc_type %x struct_type '%s'", cert_enc_type, struct_type);
    winerr_set();
    return FALSE;
}
WINAPI(CryptDecodeObject)

__winfnc BOOL CryptProtectData(DATA_BLOB *in, const char16_t *descr, DATA_BLOB *entropy, void *reserved, void *prompt_struct, DWORD flags, DATA_BLOB *out) {
    out->cbData = in->cbData;
    out->pbData = (BYTE*) malloc(in->cbData);
    if(!out->pbData) { winerr_set_errno(); return FALSE; }
    memcpy(out->pbData, in->pbData, in->cbData);
    return TRUE;
}
WINAPI(CryptProtectData)

__winfnc BOOL CryptUnprotectData(DATA_BLOB *in, const char16_t *descr, DATA_BLOB *entropy, void *reserved, void *prompt_struct, DWORD flags, DATA_BLOB *out) {
    out->cbData = in->cbData;
    out->pbData = (BYTE*) malloc(in->cbData);
    if(!out->pbData) { winerr_set_errno(); return FALSE; }
    memcpy(out->pbData, in->pbData, in->cbData);
    return TRUE;
}
WINAPI(CryptUnprotectData)

__winfnc BOOL CryptProtectMemory(void *data, DWORD size, DWORD flags) {
    return TRUE;
}
WINAPI(CryptProtectMemory);

__winfnc BOOL CryptUnprotectMemory(void *data, DWORD size, DWORD flags) {
    return TRUE;
}
WINAPI(CryptUnprotectMemory);

__winfnc BOOL CryptGenRandom(HANDLE prov, DWORD len, BYTE *buf) {
    LIBCRYPTO_ERR(RAND_bytes(buf, (int) len));
    return TRUE;
}
WINAPI(CryptGenRandom)