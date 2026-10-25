#include "key.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <pthread.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/crypto.h>
#include "log.h"
#include "misc.h"
#include "database.h"

/* Static initialization also makes signing safe before explicit initialization. */
static pthread_mutex_t key_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t key_load_lock = PTHREAD_MUTEX_INITIALIZER;
struct key public_key = {0};
struct key private_key = {0};

void MAGICNET_keys_init(void)
{
}

struct key *MAGICNET_public_key(void)
{
    return &public_key;
}

struct key *MAGICNET_private_key(void)
{
    return &private_key;
}

struct key MAGICNET_key_from_string(const char *key)
{
    struct key result = {0};
    if (!key)
        return result;
    size_t size = strnlen(key, sizeof(result.key));
    if (size == sizeof(result.key))
        return result;
    memcpy(result.key, key, size);
    result.size = size;
    return result;
}

const char *MAGICNET_key_to_string(struct key *key, char *key_str_out, size_t size)
{
    if (!key || !key_str_out)
        return NULL;
    size_t length = strnlen(key->key, sizeof(key->key));
    if (length == sizeof(key->key) || size <= length)
        return NULL;
    memcpy(key_str_out, key->key, length + 1);
    return key_str_out;
}

bool key_loaded(struct key *key)
{
    struct key blank_key = {0};
    return key && memcmp(key, &blank_key, sizeof(*key)) != 0;
}

bool key_cmp(struct key *key, struct key *key2)
{
    return key && key2 && strncmp(key->key, key2->key, sizeof(key->key)) == 0;
}

bool MAGICNET_key_valid(struct key *key)
{
    if (!key || key->size < 60 || key->size >= sizeof(key->key))
        return false;
    return strnlen(key->key, sizeof(key->key)) == key->size &&
           is_hex(key->key, sizeof(key->key));
}

static bool signature_part_valid(const char *part, size_t capacity)
{
    size_t length = strnlen(part, capacity);
    return length > 0 && length < capacity && is_hex(part, capacity);
}

int public_verify(struct key *public_key, const char *data, size_t size, struct signature *sig_in)
{
    int res = -1;
    EC_KEY *eckey = NULL;
    EC_POINT *point = NULL;
    BN_CTX *ctx = NULL;
    ECDSA_SIG *sig = NULL;
    BIGNUM *r = NULL;
    BIGNUM *s = NULL;

    /* Packet fields are fixed-width arrays, not necessarily C strings. */
    if (!MAGICNET_key_valid(public_key) || !sig_in || !data || size > INT_MAX ||
        !signature_part_valid(sig_in->pr_sig, sizeof(sig_in->pr_sig)) ||
        !signature_part_valid(sig_in->ps_sig, sizeof(sig_in->ps_sig)))
        goto out;

    eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    ctx = BN_CTX_new();
    if (!eckey || !ctx)
        goto out;
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    point = EC_POINT_new(group);
    if (!point || !EC_POINT_hex2point(group, public_key->key, point, ctx) ||
        EC_POINT_is_on_curve(group, point, ctx) != 1 ||
        EC_POINT_is_at_infinity(group, point) ||
        EC_KEY_set_public_key(eckey, point) != 1 ||
        EC_KEY_check_key(eckey) != 1)
        goto out;

    sig = ECDSA_SIG_new();
    if (!sig || BN_hex2bn(&r, sig_in->pr_sig) <= 0 ||
        BN_hex2bn(&s, sig_in->ps_sig) <= 0 || ECDSA_SIG_set0(sig, r, s) != 1)
        goto out;
    /* Ownership transfers only after a successful set0. */
    r = NULL;
    s = NULL;
    if (ECDSA_do_verify((const unsigned char *)data, (int)size, sig, eckey) == 1)
        res = 0;
out:
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(sig);
    EC_POINT_free(point);
    BN_CTX_free(ctx);
    EC_KEY_free(eckey);
    return res;
}

int public_verify_key_sig_hash(struct key_signature_hash *key_sig_hash, const char *hash_to_compare)
{
    if (!key_sig_hash || !hash_to_compare)
        return -1;
    int res = public_verify(&key_sig_hash->key, key_sig_hash->data_hash,
                            sizeof(key_sig_hash->data_hash), &key_sig_hash->signature);
    if (res < 0)
        return res;
    return memcmp(hash_to_compare, key_sig_hash->data_hash, SHA256_STRING_LENGTH) == 0 ? 0 : -1;
}

struct key *key_from_key_sig_hash(struct key_signature_hash *key_sig_hash)
{
    return key_sig_hash ? &key_sig_hash->key : NULL;
}

int private_sign_key_sig_hash(struct key_signature_hash *key_sig_hash, void *hash)
{
    if (!key_sig_hash || !hash)
        return -1;
    memset(key_sig_hash, 0, sizeof(*key_sig_hash));
    memcpy(key_sig_hash->data_hash, hash, sizeof(key_sig_hash->data_hash));
    int res = private_sign(key_sig_hash->data_hash, SHA256_STRING_LENGTH, &key_sig_hash->signature);
    if (res == 0)
    {
        pthread_mutex_lock(&key_lock);
        key_sig_hash->key = public_key;
        pthread_mutex_unlock(&key_lock);
    }
    return res;
}

int private_sign(const char *data, size_t size, struct signature *sig_out)
{
    if (!data || !sig_out || size > INT_MAX)
        return -1;
    int res = -1;
    EC_KEY *eckey = NULL;
    BIGNUM *pnum = NULL;
    ECDSA_SIG *sig = NULL;
    char *r_hex = NULL;
    char *s_hex = NULL;
    memset(sig_out, 0, sizeof(*sig_out));
    pthread_mutex_lock(&key_lock);
    if (!private_key.size || private_key.size >= sizeof(private_key.key) ||
        strnlen(private_key.key, sizeof(private_key.key)) != private_key.size ||
        !is_hex(private_key.key, sizeof(private_key.key)) || !MAGICNET_key_valid(&public_key))
        goto out;
    eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!eckey || BN_hex2bn(&pnum, private_key.key) <= 0 ||
        EC_KEY_set_private_key(eckey, pnum) != 1)
        goto out;
    sig = ECDSA_do_sign((const unsigned char *)data, (int)size, eckey);
    if (!sig)
        goto out;
    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;
    ECDSA_SIG_get0(sig, &r, &s);
    r_hex = BN_bn2hex(r);
    s_hex = BN_bn2hex(s);
    if (!r_hex || !s_hex || strlen(r_hex) >= sizeof(sig_out->pr_sig) ||
        strlen(s_hex) >= sizeof(sig_out->ps_sig))
        goto out;
    memcpy(sig_out->pr_sig, r_hex, strlen(r_hex) + 1);
    memcpy(sig_out->ps_sig, s_hex, strlen(s_hex) + 1);
    res = 0;
out:
    OPENSSL_free(r_hex);
    OPENSSL_free(s_hex);
    ECDSA_SIG_free(sig);
    BN_clear_free(pnum);
    EC_KEY_free(eckey);
    pthread_mutex_unlock(&key_lock);
    return res;
}

static const char *key_filepath(char *filepath, size_t capacity, const char *filename)
{
    const char *base = magicnet_home_directory();
    if (!base)
        return NULL;
    int length = snprintf(filepath, capacity, "%s/%s%s", base, MAGICNET_DATA_BASE, filename);
    return length >= 0 && (size_t)length < capacity ? filepath : NULL;
}

const char *MAGICNET_private_key_filepath(void)
{
    static _Thread_local char filepath[PATH_MAX];
    return key_filepath(filepath, sizeof(filepath), MAGICNET_PRIVATE_KEY_FILEPATH);
}

const char *MAGICNET_public_key_filepath(void)
{
    static _Thread_local char filepath[PATH_MAX];
    return key_filepath(filepath, sizeof(filepath), MAGICNET_PUBLIC_KEY_FILEPATH);
}

int generate_key(void)
{
    int res = -1;
    EC_KEY *eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BN_CTX *ctx = BN_CTX_new();
    char *private_hex = NULL;
    char *public_hex = NULL;
    struct key generated_public = {0};
    struct key generated_private = {0};
    if (!eckey || !ctx || EC_KEY_generate_key(eckey) != 1)
        goto out;
    private_hex = BN_bn2hex(EC_KEY_get0_private_key(eckey));
    public_hex = EC_POINT_point2hex(EC_KEY_get0_group(eckey), EC_KEY_get0_public_key(eckey),
                                   POINT_CONVERSION_UNCOMPRESSED, ctx);
    if (!private_hex || !public_hex)
        goto out;
    generated_public = MAGICNET_key_from_string(public_hex);
    generated_private = MAGICNET_key_from_string(private_hex);
    if (!key_loaded(&generated_public) || !key_loaded(&generated_private) ||
        magicnet_database_keys_create(&generated_public, &generated_private) != 0 ||
        magicnet_database_keys_set_default(&generated_public) != 0)
        goto out;
    pthread_mutex_lock(&key_lock);
    public_key = generated_public;
    private_key = generated_private;
    pthread_mutex_unlock(&key_lock);
    magicnet_save_peer_info(&(struct magicnet_peer_information){.key = generated_public, .name = "Anonymous"});
    res = 0;
out:
    if (private_hex)
        OPENSSL_clear_free(private_hex, strlen(private_hex));
    OPENSSL_free(public_hex);
    OPENSSL_cleanse(&generated_private, sizeof(generated_private));
    BN_CTX_free(ctx);
    EC_KEY_free(eckey);
    return res;
}

bool MAGICNET_nulled_signature(struct signature *signature)
{
    struct signature nulled_sig = {0};
    return signature && memcmp(signature, &nulled_sig, sizeof(nulled_sig)) == 0;
}

void MAGICNET_load_keypair(void)
{
    pthread_mutex_lock(&key_load_lock);
    pthread_mutex_lock(&key_lock);
    bool loaded = key_loaded(&public_key);
    pthread_mutex_unlock(&key_lock);
    if (!loaded)
    {
        struct key loaded_public = {0};
        struct key loaded_private = {0};
        int res = magicnet_database_keys_get_active(&loaded_public, &loaded_private);
        if (res == MAGICNET_ERROR_NOT_FOUND)
            res = generate_key();
        else if (res == 0)
        {
            pthread_mutex_lock(&key_lock);
            public_key = loaded_public;
            private_key = loaded_private;
            pthread_mutex_unlock(&key_lock);
        }
        OPENSSL_cleanse(&loaded_private, sizeof(loaded_private));
        if (res < 0)
            magicnet_log("%s failed to load the keypair\n", __FUNCTION__);
    }
    pthread_mutex_unlock(&key_load_lock);
}
