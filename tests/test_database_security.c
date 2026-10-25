#include "magicnet.h"
#include "database.h"
#include "misc.h"
#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <direct.h>
#endif

/* Standalone persistence tests: stub unrelated server and block services. */
extern sqlite3 *db;
extern int magicnet_database_create(void);
extern int magicnet_database_load_transfer_votes_no_locks(int transfer_id, struct council_certificate_transfer_vote *votes, size_t capacity);
static int allocated_certificates;

struct magicnet_council_certificate *magicnet_council_certificate_create(void)
{
    allocated_certificates++;
    return calloc(1, sizeof(struct magicnet_council_certificate));
}
void magicnet_council_certificate_free(struct magicnet_council_certificate *certificate)
{
    assert(certificate);
    if (certificate->signed_data.transfer.certificate)
        magicnet_council_certificate_free(certificate->signed_data.transfer.certificate);
    for (size_t i = 0; i < certificate->signed_data.transfer.total_voters; i++)
        if (certificate->signed_data.transfer.voters[i].voter_certificate)
            magicnet_council_certificate_free(certificate->signed_data.transfer.voters[i].voter_certificate);
    free(certificate->signed_data.transfer.voters);
    free(certificate);
    allocated_certificates--;
}

int magicnet_log(const char *format, ...) { (void)format; return 0; }

int magicnet_save_peer_info(struct magicnet_peer_information *peer)
{
    return magicnet_database_peer_update_or_create(peer);
}
struct block_transaction *block_transaction_new(void) { return calloc(1, sizeof(struct block_transaction)); }
int block_transaction_add(struct block_transaction_group *group, struct block_transaction *transaction)
{
    if (group->total_transactions >= MAGICNET_MAX_TOTAL_TRANSACTIONS_IN_BLOCK) return -1;
    group->transactions[group->total_transactions++] = transaction;
    return 0;
}
bool sha256_empty(const char *hash)
{
    char empty[SHA256_STRING_LENGTH] = {0};
    return !memcmp(hash, empty, sizeof(empty));
}

static void execute(const char *sql)
{
    char *error = NULL;
    int result = sqlite3_exec(db, sql, NULL, NULL, &error);
    if (result != SQLITE_OK) fprintf(stderr, "%s\n", error);
    sqlite3_free(error);
    assert(result == SQLITE_OK);
}

static void assert_no_statements(void) { assert(sqlite3_next_stmt(db, NULL) == NULL); }

static void test_settings(void)
{
    char large[MAGICNET_MAX_SETTING_VALUE_SIZE + 1];
    memset(large, '7', sizeof(large));
    large[sizeof(large) - 1] = 0;
    assert(magicnet_database_setting_set("too-large", large) < 0);
    large[MAGICNET_MAX_SETTING_VALUE_SIZE - 1] = 0;
    assert(magicnet_database_setting_set("large", large) == 0);
    int value = 42;
    assert(magicnet_setting_get_int("large", &value) < 0);
    assert(value == 42);
    assert(magicnet_database_setting_set("normal", "123") == 0);
    assert(magicnet_setting_get_int("normal", &value) == 0 && value == 123);
    execute("INSERT INTO settings(key,value) VALUES('corrupt',printf('%0600d',1))");
    struct { char value[MAGICNET_MAX_SETTING_VALUE_SIZE]; unsigned long canary; } out;
    memset(&out, 0, sizeof(out)); out.canary = 0x12345678;
    assert(magicnet_database_setting_get("corrupt", out.value) < 0);
    assert(out.canary == 0x12345678);
    assert_no_statements();
}

static void test_key_rows(void)
{
    struct key first = MAGICNET_key_from_string("AA");
    struct key second = MAGICNET_key_from_string("BB");
    struct key secret = MAGICNET_key_from_string("CC");
    assert(magicnet_database_keys_create(&first, &secret) == 0);
    assert(magicnet_database_keys_create(&second, &secret) == 0);
    assert(magicnet_database_keys_set_default(&first) == 0);
    struct key loaded = {0}, loaded_secret = {0};
    assert(magicnet_database_keys_get_active(&loaded, &loaded_secret) == 0 && key_cmp(&loaded, &first));
    struct key absent = MAGICNET_key_from_string("DD");
    assert(magicnet_database_keys_set_default(&absent) < 0);
    assert(magicnet_database_keys_get_active(&loaded, &loaded_secret) == 0 && key_cmp(&loaded, &first));
    assert(magicnet_database_keys_set_default(&second) == 0);
    assert(magicnet_database_keys_get_active(&loaded, &loaded_secret) == 0 && key_cmp(&loaded, &second));
    execute("UPDATE keys SET pub_key_size=1000000000 WHERE active=1");
    memset(&loaded, 0x5a, sizeof(loaded));
    struct key original = loaded;
    assert(magicnet_database_keys_get_active(&loaded, &loaded_secret) < 0);
    assert(!memcmp(&loaded, &original, sizeof(loaded)));
    execute("DELETE FROM keys");
    assert_no_statements();
}

static void test_transactions(void)
{
    execute("INSERT INTO transactions(hash,signature,type,key,target_key,prev_block_hash,program_name,time,data_size,data) "
            "VALUES('hash',zeroblob(130),1000,'AABB','CCDD','previous','app',4000000000,3,x'010203')");
    struct block_transaction *transaction = NULL;
    assert(magicnet_database_load_block_transaction("hash", &transaction) == 0);
    assert(transaction && !strcmp(transaction->key.key, "AABB") && !strcmp(transaction->target_key.key, "CCDD"));
    assert(!strcmp(transaction->data.prev_block_hash, "previous") && !strcmp(transaction->data.program_name, "app"));
    assert(transaction->data.time == (time_t)4000000000LL && transaction->data.size == 3);
    assert(!memcmp(transaction->data.ptr, "\x01\x02\x03", 3));
    free(transaction->data.ptr); free(transaction);
    assert_no_statements();
    execute("UPDATE transactions SET data_size=1000000000");
    transaction = NULL;
    assert(magicnet_database_load_block_transaction("hash", &transaction) < 0 && !transaction);
    execute("UPDATE transactions SET data_size=3,signature=x'00'");
    assert(magicnet_database_load_block_transaction("hash", &transaction) < 0 && !transaction);
    execute("DELETE FROM transactions");

    struct block_transaction_group *group = calloc(1, sizeof(*group));
    struct block_transaction valid = {0}, invalid = {0};
    strcpy(group->hash, "group");
    strcpy(valid.hash, "valid");
    invalid.data.size = MAGICNET_MAX_SIZE_FOR_TRANSACTION_DATA + 1;
    group->total_transactions = 2;
    group->transactions[0] = &valid;
    group->transactions[1] = &invalid;
    assert(magincet_database_save_transaction_group(group) < 0);
    sqlite3_stmt *statement = NULL;
    assert(sqlite3_prepare_v2(db, "SELECT (SELECT count(*) FROM transaction_groups)+(SELECT count(*) FROM transactions)", -1, &statement, NULL) == SQLITE_OK);
    assert(sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 0);
    sqlite3_finalize(statement);
    free(group);
    assert_no_statements();
}

static void test_block_columns(void)
{
    execute("INSERT INTO blocks(hash,prev_hash,transaction_group_hash,signing_certificate_hash,time_created) VALUES('block','prev','group','certificate',42)");
    char group[SHA256_STRING_LENGTH] = {0}, certificate[SHA256_STRING_LENGTH] = {0};
    assert(magicnet_database_load_block_from_previous_hash("prev", NULL, NULL, group, certificate, NULL) == 0);
    assert(!strcmp(group, "group") && !strcmp(certificate, "certificate"));
    memset(certificate, 0, sizeof(certificate));
    assert(magicnet_database_load_block_from_previous_hash("prev", NULL, NULL, NULL, certificate, NULL) == 0);
    assert(!strcmp(certificate, "certificate"));
    assert_no_statements();
}

static void *key_reader(void *unused)
{
    (void)unused;
    for (int i = 0; i < 400; i++)
    {
        struct key public = {0}, private = {0};
        assert(magicnet_database_keys_get_active(&public, &private) == 0);
        assert(!strcmp(public.key, "AA") || !strcmp(public.key, "BB"));
    }
    return NULL;
}

static void test_key_switch_threads(void)
{
    struct key first = MAGICNET_key_from_string("AA"), second = MAGICNET_key_from_string("BB"), secret = MAGICNET_key_from_string("CC");
    assert(magicnet_database_keys_create(&first, &secret) == 0);
    assert(magicnet_database_keys_create(&second, &secret) == 0);
    assert(magicnet_database_keys_set_default(&first) == 0);
    pthread_t readers[3];
    for (size_t i = 0; i < 3; i++) assert(pthread_create(&readers[i], NULL, key_reader, NULL) == 0);
    for (int i = 0; i < 200; i++) assert(magicnet_database_keys_set_default(i % 2 ? &first : &second) == 0);
    for (size_t i = 0; i < 3; i++) assert(pthread_join(readers[i], NULL) == 0);
    assert_no_statements();
}

static void test_nested_record_bounds(void)
{
    execute("INSERT INTO council_certificate_transfer_votes(transfer_id) VALUES(7)");
    unsigned long canary = 0x12345678;
    assert(magicnet_database_load_transfer_votes_no_locks(7, (void *)&canary, 0) == MAGICNET_ERROR_OUT_OF_BOUNDS);
    assert(canary == 0x12345678);
    execute("INSERT INTO council_certificate_transfers(id,old_certificate_hash,new_owner_key,total_voters) VALUES(1,'loop','',0)");
    execute("INSERT INTO council_certificates(hash,transfer_id) VALUES('loop',1)");
    struct magicnet_council_certificate certificate = {0};
    assert(magicnet_database_load_certificate(&certificate, "loop") < 0);
    assert(allocated_certificates == 0);
    assert(certificate.signed_data.transfer.certificate == NULL);
    assert_no_statements();
}

static void test_database_lifecycle(void)
{
    char previous[PATH_MAX];
    assert(getcwd(previous, sizeof(previous)));
    const char *environment = getenv("HOME");
    char *old_home = environment ? strdup(environment) : NULL;
#ifdef _WIN32
    char temporary[MAX_PATH], directory[MAX_PATH];
    assert(GetTempPathA(sizeof(directory), directory));
    assert(GetTempFileNameA(directory, "mnt", 0, temporary));
    assert(DeleteFileA(temporary));
    assert(_mkdir(temporary) == 0);
#else
    char temporary[] = "/tmp/magicnet-persistence-XXXXXX";
    assert(mkdtemp(temporary));
#endif
    assert(chdir(temporary) == 0);
#ifdef _WIN32
    assert(_mkdir(".magicnet") == 0);
    assert(_putenv_s("HOME", temporary) == 0);
#else
    assert(mkdir(".magicnet", 0700) == 0);
    assert(setenv("HOME", temporary, 1) == 0);
#endif
    assert(magicnet_database_load() == 0);
    time_t timestamp = 0;
    assert(magicnet_setting_get_timestamp("first_run", &timestamp) == 0 && timestamp > 0);
    assert_no_statements();
#ifndef _WIN32
    struct stat permissions;
    assert(stat(".magicnet/database.db", &permissions) == 0 && (permissions.st_mode & 0777) == 0600);
#endif
    magicnet_database_close();
    assert(magicnet_database_load() == 0);
    assert(magicnet_setting_get_timestamp("first_run", &timestamp) == 0);
    magicnet_database_close();
    /* The supported local database override must be equally private. */
    FILE *input = fopen(".magicnet/database.db", "rb");
    FILE *output = fopen("database.db", "wb");
    assert(input && output);
    char data[4096];
    size_t amount;
    while ((amount = fread(data, 1, sizeof(data), input)))
        assert(fwrite(data, 1, amount, output) == amount);
    assert(!ferror(input));
    assert(fclose(input) == 0 && fclose(output) == 0);
#ifndef _WIN32
    assert(chmod("database.db", 0644) == 0);
#endif
    assert(magicnet_database_load() == 0);
    assert(magicnet_setting_get_timestamp("first_run", &timestamp) == 0);
#ifdef _WIN32
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL acl = NULL;
    assert(GetNamedSecurityInfoA("database.db", SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, &acl, NULL, &descriptor) == ERROR_SUCCESS);
    assert(acl && acl->AceCount == 1);
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision;
    assert(GetSecurityDescriptorControl(descriptor, &control, &revision));
    assert(control & SE_DACL_PROTECTED);
    LocalFree(descriptor);
#else
    assert(stat("database.db", &permissions) == 0 && (permissions.st_mode & 0777) == 0600);
#endif
    magicnet_database_close();
    assert(unlink("database.db") == 0);
    assert(unlink(".magicnet/database.db") == 0);
    assert(rmdir(".magicnet") == 0);
    assert(chdir(previous) == 0);
    assert(rmdir(temporary) == 0);
#ifdef _WIN32
    assert(_putenv_s("HOME", old_home ? old_home : "") == 0);
    free(old_home);
#else
    if (old_home) { assert(setenv("HOME", old_home, 1) == 0); free(old_home); }
    else assert(unsetenv("HOME") == 0);
#endif
}

int main(void)
{
    assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
    assert(magicnet_database_create() == 0);
    test_settings();
    test_key_rows();
    test_transactions();
    test_block_columns();
    test_key_switch_threads();
    test_nested_record_bounds();
    magicnet_database_close();
    assert(db == NULL);
    test_database_lifecycle();
    puts("Persistence security tests passed");
    return 0;
}
