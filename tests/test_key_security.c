#include "magicnet.h"
#include "database.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>

static atomic_int key_loads;

/* Keep key generation/signing real, isolate persistence and logging. */
int magicnet_log(const char *format, ...) { (void)format; return 0; }
int magicnet_database_keys_create(struct key *pub, struct key *pri)
{
    assert(pub->size == 130 && pri->size > 0 && pri->size <= 64);
    return 0;
}
int magicnet_database_keys_set_default(struct key *key) { (void)key; return 0; }
int magicnet_database_keys_get_active(struct key *pub, struct key *pri)
{
    (void)pub; (void)pri; atomic_fetch_add(&key_loads, 1);
    return MAGICNET_ERROR_NOT_FOUND;
}
int magicnet_save_peer_info(struct magicnet_peer_information *peer) { (void)peer; return 0; }


static void *load_key(void *unused)
{
    (void)unused; MAGICNET_load_keypair(); return NULL;
}

static void *sign_and_verify(void *unused)
{
    (void)unused;
    char hash[SHA256_STRING_LENGTH];
    memset(hash, 'A', sizeof(hash)); hash[sizeof(hash) - 1] = 0;
    for (int i = 0; i < 100; i++)
    {
        struct signature signature;
        assert(private_sign(hash, sizeof(hash), &signature) == 0);
        assert(public_verify(MAGICNET_public_key(), hash, sizeof(hash), &signature) == 0);
    }
    return NULL;
}

int main(void)
{
    pthread_t threads[4];
    for (size_t i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, load_key, NULL) == 0);
    for (size_t i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
    assert(atomic_load(&key_loads) == 1);
    assert(MAGICNET_key_valid(MAGICNET_public_key()));
    char hash[SHA256_STRING_LENGTH];
    memset(hash, 'A', sizeof(hash)); hash[sizeof(hash) - 1] = 0;
    struct signature signature;
    assert(private_sign(hash, sizeof(hash), &signature) == 0);
    assert(public_verify(MAGICNET_public_key(), hash, sizeof(hash), &signature) == 0);
    hash[0] = 'B';
    assert(public_verify(MAGICNET_public_key(), hash, sizeof(hash), &signature) < 0);
    hash[0] = 'A';
    struct signature malformed = signature;
    memset(malformed.pr_sig, 'A', sizeof(malformed.pr_sig));
    assert(public_verify(MAGICNET_public_key(), hash, sizeof(hash), &malformed) < 0);
    malformed = signature; malformed.ps_sig[0] = '-';
    assert(public_verify(MAGICNET_public_key(), hash, sizeof(hash), &malformed) < 0);
    struct key invalid = *MAGICNET_public_key();
    memset(invalid.key, 'A', sizeof(invalid.key)); invalid.size = sizeof(invalid.key);
    assert(public_verify(&invalid, hash, sizeof(hash), &signature) < 0);
    invalid = *MAGICNET_public_key(); invalid.size--;
    assert(!MAGICNET_key_valid(&invalid));
    assert(private_sign(hash, (size_t)INT_MAX + 1, &signature) < 0);
    assert(private_sign(NULL, 0, &signature) < 0);
    char oversized[MAGICNET_MAX_KEY_LENGTH + 10];
    memset(oversized, 'A', sizeof(oversized)); oversized[sizeof(oversized) - 1] = 0;
    invalid = MAGICNET_key_from_string(oversized);
    assert(!key_loaded(&invalid));
    char tiny[2];
    assert(!MAGICNET_key_to_string(MAGICNET_public_key(), tiny, sizeof(tiny)));
    struct key_signature_hash signed_hash;
    assert(private_sign_key_sig_hash(&signed_hash, hash) == 0);
    assert(public_verify_key_sig_hash(&signed_hash, hash) == 0);
    for (size_t i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, sign_and_verify, NULL) == 0);
    for (size_t i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
    puts("Key security tests passed");
    return 0;
}
