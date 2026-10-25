#include "magicnet.h"
#include "database.h"
#include "log.h"
#include "misc.h"
#include "init.h"
#include <sqlite3.h>
#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <vector.h>
sqlite3 *db = NULL;
pthread_mutex_t db_lock = PTHREAD_MUTEX_INITIALIZER;

/* SQLite values have independent lengths; never trust a stored size field. */
static int database_column_text(sqlite3_stmt *stmt, int column, char *out, size_t capacity)
{
    const unsigned char *value = sqlite3_column_text(stmt, column);
    int bytes = sqlite3_column_bytes(stmt, column);
    if (!out || !capacity || bytes < 0 || (size_t)bytes > capacity ||
        ((size_t)bytes == capacity && value && value[bytes - 1] != '\0'))
        return -1;
    memset(out, 0, capacity);
    if (value && bytes)
        memcpy(out, value, (size_t)bytes);
    return 0;
}

static int database_column_blob(sqlite3_stmt *stmt, int column, void *out, size_t size)
{
    const void *value = sqlite3_column_blob(stmt, column);
    if (!value || sqlite3_column_bytes(stmt, column) != (int)size)
        return -1;
    memcpy(out, value, size);
    return 0;
}

static int database_transaction_from_row(sqlite3_stmt *stmt, struct block_transaction **out)
{
    struct block_transaction *transaction = block_transaction_new();
    if (!transaction)
        return MAGICNET_ERROR_OUT_OF_MEMORY;
    if (database_column_text(stmt, 0, transaction->hash, sizeof(transaction->hash)) < 0 ||
        database_column_blob(stmt, 1, &transaction->signature, sizeof(transaction->signature)) < 0 ||
        database_column_text(stmt, 3, transaction->key.key, sizeof(transaction->key.key)) < 0 ||
        database_column_text(stmt, 4, transaction->target_key.key, sizeof(transaction->target_key.key)) < 0 ||
        database_column_text(stmt, 5, transaction->data.prev_block_hash, sizeof(transaction->data.prev_block_hash)) < 0 ||
        database_column_text(stmt, 6, transaction->data.program_name, sizeof(transaction->data.program_name)) < 0)
        goto invalid;
    transaction->type = sqlite3_column_int(stmt, 2);
    transaction->key.size = strlen(transaction->key.key);
    transaction->target_key.size = strlen(transaction->target_key.key);
    transaction->data.time = (time_t)sqlite3_column_int64(stmt, 7);
    sqlite3_int64 size = sqlite3_column_int64(stmt, 8);
    if (size < 0 || size > MAGICNET_MAX_SIZE_FOR_TRANSACTION_DATA ||
        size != sqlite3_column_bytes(stmt, 9))
        goto invalid;
    transaction->data.size = (size_t)size;
    if (size)
    {
        const void *data = sqlite3_column_blob(stmt, 9);
        if (!data)
            goto invalid;
        transaction->data.ptr = malloc((size_t)size);
        if (!transaction->data.ptr)
        {
            free(transaction);
            return MAGICNET_ERROR_OUT_OF_MEMORY;
        }
        memcpy(transaction->data.ptr, data, (size_t)size);
    }
    *out = transaction;
    return 0;
invalid:
    free(transaction);
    return MAGICNET_ERROR_SECURITY_RISK;
}

static void database_transfer_clear(struct council_certificate_transfer *transfer)
{
    if (transfer->certificate)
        magicnet_council_certificate_free(transfer->certificate);
    if (transfer->voters)
    {
        for (size_t i = 0; i < transfer->total_voters; i++)
            if (transfer->voters[i].voter_certificate)
                magicnet_council_certificate_free(transfer->voters[i].voter_certificate);
        free(transfer->voters);
    }
    transfer->certificate = NULL;
    transfer->voters = NULL;
    transfer->total_voters = 0;
}

const char *create_tables[] = {

    "CREATE TABLE \"councils\" ( \
                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
                                \"name\"	TEXT,  \
                                \"total_certificates\" INTEGER, \
                                \"creation_time\"	INTEGER,  \
                                \"id_hash\" TEXT, \
                                \"hash\" TEXT, \
                                \"creator_signature\" TEXT, \
                                \"creator_key\" TEXT);",

    "CREATE TABLE \"council_certificate_transfer_votes\" ( \
                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
                                \"transfer_id\" INTEGER, \
                                \"certificate_to_transfer_hash\" TEXT, \
                                \"total_voters\" INTEGER, \
                                \"total_for_vote\"  INTEGER, \
                                \"total_against_vote\" INTEGER, \
                                \"certificate_expires_at\" INTEGER, \
                                \"certificate_valid_from\" INTEGER, \
                                \"new_owner_key\" TEXT, \
                                \"winning_key\" TEXT, \
                                \"hash\"    TEXT,   \
                                \"signature\" TEXT, \
                                \"voter_certificate_hash\" TEXT);",

    "CREATE TABLE \"council_certificate_transfers\" ( \
                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
                                \"old_certificate_hash\" TEXT, \
                                \"new_owner_key\" TEXT, \
                                \"total_voters\"  INTEGER);",
    "CREATE TABLE \"council_certificates\" ( \
                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
                                \"local_cert_id\" INTEGER, \
                                \"flags\" INTEGER, \
                                \"council_id_hash\"	TEXT,  \
                                \"expires_at\" TEXT, \
                                \"valid_from\" TEXT, \
                                \"transfer_id\" INTEGER, \
                                \"hash\"	TEXT,  \
                                \"owner_key\"	TEXT,  \
                                \"signature\"	TEXT);",

    "CREATE TABLE \"blocks\" ( \
                                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT, \
                                                \"hash\"	TEXT,\
                                                \"prev_hash\"	TEXT,\
                                                \"blockchain_id\" INTEGER, \
                                                \"transaction_group_hash\" TEXT, \
                                                \"signing_certificate_hash\"	TEXT, \
                                                \"signature\" TEXT, \
                                                \"time_created\" INTEGER);",

    "CREATE TABLE \"blockchains\" ( \
                                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT, \
                                                \"type\" INTEGER , \
                                                \"begin_hash\"	TEXT,\
                                                \"last_hash\"	TEXT,\
                                                \"proven_verified_blocks\"  INTEGER);",

    "CREATE TABLE \"transaction_groups\" ( \
                                \"hash\"	TEXT, \
                                \"total_transactions\"	INTEGER DEFAULT 0, \
                                PRIMARY KEY(\"hash\") \
                            );",

    "CREATE TABLE \"transactions\" ( \
                                \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
                                \"hash\"	TEXT,  \
                                \"transaction_group_hash\" TEXT, \
                                \"signature\"	BLOB,  \
                                \"type\" INTEGER, \
                                \"key\"	TEXT,  \
                                \"target_key\"	TEXT,  \
                                \"prev_block_hash\"	TEXT,  \
                                \"program_name\"	TEXT,  \
                                \"time\"	REAL,   \
                                \"data\"	BLOB,  \
                                \"data_size\"	INTEGER);",

    // Create table on money transactions
    "CREATE TABLE \"money_transactions\" ( \
                                \"transaction_hash\"	TEXT,  \
                                \"from_key\"	BLOB,  \
                                \"recipient_key\"	BLOB,  \
                                \"amount_received\"	DECIMAL,  \
                                \"amount_spent\"	DECIMAL,  \
                                PRIMARY KEY(\"transaction_hash\") \
                                );",

    "CREATE TABLE \"keys\" ( \
                                                        \"pub_key\"	BLOB, \
                                                        \"pri_key\"	BLOB, \
                                                        \"pub_key_size\" INTEGER,   \
                                                        \"pri_key_size\" INTEGER, \
                                                         \"active\"	INTEGER,        \
                                                        PRIMARY KEY(\"pub_key\") \
                            );",

    "CREATE TABLE \"peers\" ( \
                                \"id\"	INTEGER,        \
                                \"ip_address\"	TEXT,   \
                                \"name\"	TEXT,       \
                                \"email\"	TEXT,       \
                                \"key\"	BLOB,           \
                                \"found_at\"	INTEGER, \
                                PRIMARY KEY(\"id\" AUTOINCREMENT) \
                            );",

    // This query creates a table of banned peers
    // that will be used to prevent the server from
    // connecting to them.
    "CREATE TABLE \"banned_peers\" ( \
    \"id\"    INTEGER,        \
    \"ip_address\" TEXT,   \
    \"key\"   BLOB,           \
    \"added_at\" INTEGER, \
    \"banned_until\" INTEGER, \
    PRIMARY KEY(\"id\" AUTOINCREMENT)\
);",

    "CREATE TABLE \"settings\" (    \
	\"id\"	INTEGER,    \
	\"key\"	TEXT,   \
	\"value\"	TEXT,   \
    PRIMARY KEY(\"id\") \
    );",
    NULL};

const char *magicnet_database_path(void)
{
    static _Thread_local char filepath[PATH_MAX];
    int length = snprintf(filepath, sizeof(filepath), ".%s", MAGICNET_DATABASE_SQLITE_FILEPATH);
    if (length < 0 || (size_t)length >= sizeof(filepath))
        return NULL;
    if (file_exists(filepath))
        return filepath;
    const char *base = magicnet_home_directory();
    if (!base)
        return NULL;
    length = snprintf(filepath, sizeof(filepath), "%s/%s%s", base, MAGICNET_DATA_BASE, MAGICNET_DATABASE_SQLITE_FILEPATH);
    return length >= 0 && (size_t)length < sizeof(filepath) ? filepath : NULL;
}

int magicnet_database_setting_set_create_no_locks(const char *key, const char *value)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *insert_setting_sql = "INSERT INTO settings (key, value) VALUES (?, ?);";
    res = sqlite3_prepare_v2(db, insert_setting_sql, strlen(insert_setting_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }
    sqlite3_bind_text(stmt, 1, key, strlen(key), NULL);
    sqlite3_bind_text(stmt, 2, value, strlen(value), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

int magicnet_database_setting_set_update_no_locks(const char *key, const char *value)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *update_setting_sql = "UPDATE settings SET value=? WHERE key=?;";
    res = sqlite3_prepare_v2(db, update_setting_sql, strlen(update_setting_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }
    sqlite3_bind_text(stmt, 1, value, strlen(value), NULL);
    sqlite3_bind_text(stmt, 2, key, strlen(key), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

int magicnet_database_setting_set(const char *key, const char *value)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    if (!key || !value || strnlen(value, MAGICNET_MAX_SETTING_VALUE_SIZE) >= MAGICNET_MAX_SETTING_VALUE_SIZE)
    {
        magicnet_log("%s The setting value is too large\n", __FUNCTION__);
        res = -1;
        goto out;
    }

    // Check if the key exists if it does update it otherwise create it
    const char *get_setting_sql = "SELECT id FROM settings WHERE key=?;";
    res = sqlite3_prepare_v2(db, get_setting_sql, strlen(get_setting_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }
    sqlite3_bind_text(stmt, 1, key, strlen(key), NULL);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_ROW)
    {
        res = magicnet_database_setting_set_update_no_locks(key, value);
        if (res < 0)
        {
            goto out;
        }
    }
    else
    {
        res = magicnet_database_setting_set_create_no_locks(key, value);
        if (res < 0)
        {
            goto out;
        }
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_setting_get(const char *key, char *value_out)
{
    if (!key)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *get_setting_sql = "SELECT value FROM settings WHERE key=?;";
    res = sqlite3_prepare_v2(db, get_setting_sql, strlen(get_setting_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }
    sqlite3_bind_text(stmt, 1, key, strlen(key), NULL);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = -1;
        goto out;
    }

    if (value_out)
    {
        if (database_column_text(stmt, 0, value_out, MAGICNET_MAX_SETTING_VALUE_SIZE) < 0)
        {
            res = -1;
            goto out;
        }
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_peer_add_no_locks(const char *ip_address, struct key *key, const char *name, const char *email)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *insert_peer_sql = "INSERT INTO  peers (found_at, ip_address, key, name, email) VALUES (?,?, ?, ?, ?);";
    res = sqlite3_prepare_v2(db, insert_peer_sql, strlen(insert_peer_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, time(NULL));
    sqlite3_bind_null(stmt, 2);
    if (ip_address)
    {
        sqlite3_bind_text(stmt, 2, ip_address, strlen(ip_address), NULL);
    }
    sqlite3_bind_null(stmt, 3);
    if (key)
    {
        sqlite3_bind_blob(stmt, 3, key->key, sizeof(key->key), NULL);
    }
    sqlite3_bind_null(stmt, 4);
    if (name)
    {
        sqlite3_bind_text(stmt, 4, name, strlen(name), NULL);
    }
    sqlite3_bind_null(stmt, 5);

    if (email)
    {
        sqlite3_bind_text(stmt, 5, email, strlen(email), NULL);
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    sqlite3_finalize(stmt);

    stmt = NULL;
    if (res >= 0)
    {
        res = MAGICNET_CREATED;
    }
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

int magicnet_database_peer_add(const char *ip_address, struct key *key, const char *name, const char *email)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_peer_add_no_locks(ip_address, key, name, email);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_peer_load_by_key_no_locks(struct key *key, struct magicnet_peer_information *peer_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;

    if (!key)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    if (peer_out)
    {
        memset(peer_out, 0, sizeof(*peer_out));
        peer_out->key = *key;
    }
    const char *get_random_ip_sql = "SELECT ip_address, name, email, found_at FROM peers WHERE key=?;";
    res = sqlite3_prepare_v2(db, get_random_ip_sql, strlen(get_random_ip_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    res = sqlite3_bind_blob(stmt, 1, key->key, sizeof(key->key), NULL);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (peer_out)
    {
        if (sqlite3_column_text(stmt, 0))
        {
            if (database_column_text(stmt, 0, peer_out->ip_address, sizeof(peer_out->ip_address)) < 0)
            {
                res = -1;
                goto out;
            }
        }

        if (sqlite3_column_text(stmt, 1))
        {
            if (database_column_text(stmt, 1, peer_out->name, sizeof(peer_out->name)) < 0)
            {
                res = -1;
                goto out;
            }
        }

        if (sqlite3_column_text(stmt, 2))
        {
            if (database_column_text(stmt, 2, peer_out->email, sizeof(peer_out->email)) < 0)
            {
                res = -1;
                goto out;
            }
        }
        peer_out->found_out = sqlite3_column_int(stmt, 3);
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}

int magicnet_database_peer_load_by_key(struct key *key, struct magicnet_peer_information *peer_out)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_peer_load_by_key_no_locks(key, peer_out);
    pthread_mutex_unlock(&db_lock);
    return res;
}
int magicnet_database_peer_update_or_create(struct magicnet_peer_information *peer_info)
{
    if (!peer_info ||
        strnlen(peer_info->ip_address, sizeof(peer_info->ip_address)) == sizeof(peer_info->ip_address) ||
        strnlen(peer_info->name, sizeof(peer_info->name)) == sizeof(peer_info->name) ||
        strnlen(peer_info->email, sizeof(peer_info->email)) == sizeof(peer_info->email))
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    struct magicnet_peer_information tmp_info;
    int load_res = magicnet_database_peer_load_by_key_no_locks(&peer_info->key, &tmp_info);
    if (load_res == MAGICNET_ERROR_NOT_FOUND)
    {
        res = magicnet_database_peer_add_no_locks(peer_info->ip_address, &peer_info->key, peer_info->name, peer_info->email);
        goto out;
    }

    if (load_res < 0)
    {
        res = load_res;
        goto out;
    }
    // Already exists then update?
    const char *update_peer_info = "UPDATE peers SET ip_address=?, name=?, email=?  WHERE key=?;";
    res = sqlite3_prepare_v2(db, update_peer_info, strlen(update_peer_info), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    // Bind them all to NULL
    sqlite3_bind_null(stmt, 1);
    sqlite3_bind_null(stmt, 2);
    sqlite3_bind_null(stmt, 3);
    sqlite3_bind_null(stmt, 4);

    if (peer_info->ip_address[0])
    {
        sqlite3_bind_text(stmt, 1, peer_info->ip_address, strlen(peer_info->ip_address), NULL);
    }
    if (peer_info->name[0])
    {
        sqlite3_bind_text(stmt, 2, peer_info->name, strlen(peer_info->name), NULL);
    }
    if (peer_info->email[0])
    {
        sqlite3_bind_text(stmt, 3, peer_info->email, strlen(peer_info->email), NULL);
    }

    sqlite3_bind_blob(stmt, 4, &peer_info->key.key, sizeof(peer_info->key.key), NULL);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
out:
    if (res >= 0)
    {
        res = MAGICNET_UPDATED;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

/**
 * THis function checks the banned peers table for the given ip address it then sets the output record if it exists which includes all columns and returns 0
 * if it doesnt exist it returns not found
 */
int magicnet_database_banned_peer_load_by_ip(const char *ip_address, struct magicnet_banned_peer_information *peer_out)
{
    if (!ip_address)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    if (peer_out)
        memset(peer_out, 0, sizeof(*peer_out));
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *get_random_ip_sql = "SELECT id, key, ip_address, added_at, banned_until FROM banned_peers WHERE ip_address=?;";
    res = sqlite3_prepare_v2(db, get_random_ip_sql, strlen(get_random_ip_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    res = sqlite3_bind_text(stmt, 1, ip_address, strlen(ip_address), NULL);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (peer_out)
    {
        peer_out->id = sqlite3_column_int(stmt, 0);
        if (sqlite3_column_blob(stmt, 1))
        {
            if (database_column_blob(stmt, 1, peer_out->key.key, sizeof(peer_out->key.key)) < 0)
            {
                res = -1;
                goto out;
            }
            peer_out->key.size = strnlen(peer_out->key.key, sizeof(peer_out->key.key));
        }
        if (sqlite3_column_text(stmt, 2))
        {
            if (database_column_text(stmt, 2, peer_out->ip_address, sizeof(peer_out->ip_address)) < 0)
            {
                res = -1;
                goto out;
            }
        }
        peer_out->banned_at = sqlite3_column_int(stmt, 3);
        peer_out->banned_until = sqlite3_column_int(stmt, 4);
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_peer_get_random_ip(char *ip_address_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;

    pthread_mutex_lock(&db_lock);
    const char *get_random_ip_sql = "SELECT DISTINCT ip_address FROM peers WHERE ip_address != '' order by RANDOM() LIMIT 1;";
    res = sqlite3_prepare_v2(db, get_random_ip_sql, strlen(get_random_ip_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (ip_address_out)
    {
        memset(ip_address_out, 0, MAGICNET_MAX_IP_STRING_SIZE);
        if (database_column_text(stmt, 0, ip_address_out, MAGICNET_MAX_IP_STRING_SIZE) < 0)
        {
            res = -1;
            goto out;
        }
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_create(void)
{
    for (size_t index = 0; create_tables[index]; index++)
    {
        char *error = NULL;
        int result = sqlite3_exec(db, create_tables[index], NULL, NULL, &error);
        if (result != SQLITE_OK)
        {
            magicnet_log("%s issue creating database %s\n", __FUNCTION__, error ? error : "unknown error");
            sqlite3_free(error);
            return -1;
        }
        sqlite3_free(error);
    }
    /* The caller holds db_lock while the database is initialized. */
    int result = magicnet_database_peer_add_no_locks("64.23.154.197", NULL, NULL, "hello@dragonzap.com");
    return result < 0 ? result : 0;
}
int magicnet_database_load(void)
{
    int res = -1;
    pthread_mutex_lock(&db_lock);
    if (db)
        goto out;
    const char *path = magicnet_database_path();
    if (!path)
        goto out;
    bool first_creation = !file_exists(path);
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
#ifdef SQLITE_OPEN_NOFOLLOW
    flags |= SQLITE_OPEN_NOFOLLOW;
#endif
    if (sqlite3_open_v2(path, &db, flags, NULL) != SQLITE_OK || magicnet_private_file(path) < 0)
        goto failed;
    if (first_creation)
    {
        if (sqlite3_exec(db, "BEGIN TRANSACTION", NULL, NULL, NULL) != SQLITE_OK)
            goto failed;
        if (magicnet_database_create() < 0)
            goto failed;
        char first_run[32];
        snprintf(first_run, sizeof(first_run), "%lld", (long long)time(NULL));
        if (magicnet_database_setting_set_create_no_locks("first_run", first_run) < 0 ||
            sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
            goto failed;
    }
    res = 0;
    goto out;
failed:
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close_v2(db);
    db = NULL;
out:
    pthread_mutex_unlock(&db_lock);
    return res;
}

void magicnet_database_close(void)
{
    pthread_mutex_lock(&db_lock);
    if (db)
    {
        sqlite3_close_v2(db);
        db = NULL;
    }
    pthread_mutex_unlock(&db_lock);
}

int magicnet_database_load_block_with_previous_hash(const char *prev_hash, char *hash_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    const char *load_block_sql = "SELECT hash  FROM blocks WHERE prev_hash = ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, prev_hash, strlen(prev_hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (hash_out)
    {
        memset(hash_out, 0, SHA256_STRING_LENGTH);
        if (database_column_text(stmt, 0, hash_out, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    pthread_mutex_unlock(&db_lock);
    return res;
}
int magicnet_database_load_last_block_no_locks(char *hash_out, char *prev_hash_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *load_last_block_sql = "SELECT hash, prev_hash from blocks ORDER BY blocks.id DESC LIMIT 1";
    res = sqlite3_prepare_v2(db, load_last_block_sql, strlen(load_last_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    res = sqlite3_step(stmt);
    if (res != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (hash_out)
    {
        memset(hash_out, 0, SHA256_STRING_LENGTH);
        if (database_column_text(stmt, 0, hash_out, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
    }

    if (prev_hash_out)
    {
        memset(prev_hash_out, 0, SHA256_STRING_LENGTH);
        if (database_column_text(stmt, 1, prev_hash_out, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
    }
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

/**
 * A function that returns the blockchain ID of the active blockchain
 */
int magicnet_database_get_active_blockchain_id()
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    const char *load_last_block_sql = "SELECT id from blockchains ORDER BY proven_verified_blocks desc LIMIT 0,1";
    res = sqlite3_prepare_v2(db, load_last_block_sql, strlen(load_last_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    res = sqlite3_step(stmt);
    if (res != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    res = sqlite3_column_int(stmt, 0);
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_all(struct vector *blockchain_vector_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    const char *blockchain_load_sql = "SELECT id, type, begin_hash, proven_verified_blocks, last_hash from blockchains";
    res = sqlite3_prepare_v2(db, blockchain_load_sql, strlen(blockchain_load_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    while (step == SQLITE_ROW)
    {
        struct blockchain *blockchain = blockchain_new();
        blockchain->id = sqlite3_column_int(stmt, 0);
        blockchain->type = sqlite3_column_int(stmt, 1);
        if (database_column_text(stmt, 2, blockchain->begin_hash, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
        blockchain->proved_verified_blocks = sqlite3_column_int(stmt, 3);
        if (database_column_text(stmt, 4, blockchain->last_hash, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
        vector_push(blockchain_vector_out, &blockchain);
        step = sqlite3_step(stmt);
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_get_active(struct blockchain **blockchain_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    const char *blockchain_load_sql = "SELECT id, type, begin_hash, proven_verified_blocks, last_hash from blockchains ORDER BY proven_verified_blocks desc LIMIT 0,1";
    res = sqlite3_prepare_v2(db, blockchain_load_sql, strlen(blockchain_load_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = -1;
        goto out;
    }
    struct blockchain *blockchain = blockchain_new();
    blockchain->id = sqlite3_column_int(stmt, 0);
    blockchain->type = sqlite3_column_int(stmt, 1);
    if (database_column_text(stmt, 2, blockchain->begin_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }
    blockchain->proved_verified_blocks = sqlite3_column_int(stmt, 3);
    if (database_column_text(stmt, 4, blockchain->last_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }
    *blockchain_out = blockchain;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_blocks_count(int blockchain_id)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *create_blockchain_sql = "SELECT count(*) from blocks where blockchain_id=?";
    res = sqlite3_prepare_v2(db, create_blockchain_sql, strlen(create_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, blockchain_id);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = -1;
        goto out;
    }
    res = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_delete(int blockchain_id)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *create_blockchain_sql = "DELETE FROM blockchains where id=?";
    res = sqlite3_prepare_v2(db, create_blockchain_sql, strlen(create_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, blockchain_id);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blocks_swap_chain(int blockchain_id_to_swap, int blockchain_id_to_swap_to)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *create_blockchain_sql = "UPDATE blocks SET blockchain_id=?  WHERE blockchain_id=?;";
    res = sqlite3_prepare_v2(db, create_blockchain_sql, strlen(create_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, blockchain_id_to_swap_to);
    sqlite3_bind_int(stmt, 2, blockchain_id_to_swap);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_update_last_hash(int blockchain_id, const char *new_last_hash)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *create_blockchain_sql = "UPDATE blockchains SET last_hash=?  WHERE id=?;";
    res = sqlite3_prepare_v2(db, create_blockchain_sql, strlen(create_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, new_last_hash, strlen(new_last_hash), NULL);
    sqlite3_bind_int(stmt, 2, blockchain_id);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_increment_proven_verified_blocks(int blockchain_id)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *update_blockchain_sql = "UPDATE blockchains SET proven_verified_blocks = proven_verified_blocks + 1 WHERE id = ?";
    res = sqlite3_prepare_v2(db, update_blockchain_sql, strlen(update_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, blockchain_id);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_blockchain_save(struct blockchain *blockchain)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *update_blockchain_sql = "UPDATE blockchains SET type=?, begin_hash=?, last_hash=?, proven_verified_blocks=?  WHERE id=?;";
    res = sqlite3_prepare_v2(db, update_blockchain_sql, strlen(update_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }
    sqlite3_bind_int(stmt, 1, blockchain->type);
    sqlite3_bind_text(stmt, 2, blockchain->begin_hash, strlen(blockchain->begin_hash), NULL);
    sqlite3_bind_text(stmt, 3, blockchain->last_hash, strlen(blockchain->last_hash), NULL);
    sqlite3_bind_int(stmt, 4, blockchain->proved_verified_blocks);
    sqlite3_bind_int(stmt, 5, blockchain->id);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    pthread_mutex_unlock(&db_lock);
    return res;
}
int magicnet_database_blockchain_load_from_last_hash(const char *last_hash, struct blockchain *blockchain_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    const char *blockchain_load_sql = "SELECT id, type, begin_hash, proven_verified_blocks, last_hash from blockchains WHERE last_hash = ?";
    res = sqlite3_prepare_v2(db, blockchain_load_sql, strlen(blockchain_load_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, last_hash, strlen(last_hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }
    blockchain_out->id = sqlite3_column_int(stmt, 0);
    blockchain_out->type = sqlite3_column_int(stmt, 1);
    if (database_column_text(stmt, 2, blockchain_out->begin_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }
    blockchain_out->proved_verified_blocks = sqlite3_column_int(stmt, 3);
    if (database_column_text(stmt, 4, blockchain_out->last_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int _magicnet_database_blockchain_load_from_begin_hash(const char *begin_hash, struct blockchain *blockchain_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *blockchain_load_sql = "SELECT id, type, begin_hash,  proven_verified_blocks, last_hash from blockchains WHERE begin_hash = ?";
    res = sqlite3_prepare_v2(db, blockchain_load_sql, strlen(blockchain_load_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, begin_hash, strlen(begin_hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }
    blockchain_out->id = sqlite3_column_int(stmt, 0);
    blockchain_out->type = sqlite3_column_int(stmt, 1);
    if (database_column_text(stmt, 2, blockchain_out->begin_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }
    blockchain_out->proved_verified_blocks = sqlite3_column_int(stmt, 3);
    if (database_column_text(stmt, 4, blockchain_out->last_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

int _magicnet_database_blockchain_load_from_id(int id, struct blockchain *blockchain_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *blockchain_load_sql = "SELECT id, type, begin_hash,  proven_verified_blocks, last_hash from blockchains WHERE id = ?";
    res = sqlite3_prepare_v2(db, blockchain_load_sql, strlen(blockchain_load_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, id);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }
    blockchain_out->id = sqlite3_column_int(stmt, 0);
    blockchain_out->type = sqlite3_column_int(stmt, 1);
    if (database_column_text(stmt, 2, blockchain_out->begin_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }
    blockchain_out->proved_verified_blocks = sqlite3_column_int(stmt, 3);
    if (database_column_text(stmt, 4, blockchain_out->last_hash, SHA256_STRING_LENGTH) < 0)
    {
        res = -1;
        goto out;
    }
    res = blockchain_out->id;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

/**
 * Creates a new blockchain due to the block provided.
 * No checks are preformed you must ensure this is what you want to do before you call this function
 */
int magicnet_database_blockchain_create(BLOCKCHAIN_TYPE type, const char *begin_hash, struct blockchain *blockchain_out)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    int last_insert_id = 0;
    pthread_mutex_lock(&db_lock);

    const char *create_blockchain_sql = "INSERT INTO blockchains (type, begin_hash, last_hash, proven_verified_blocks) VALUES (?, ?, ?, ?);";
    res = sqlite3_prepare_v2(db, create_blockchain_sql, strlen(create_blockchain_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, type);
    sqlite3_bind_text(stmt, 2, begin_hash, strlen(begin_hash), NULL);
    sqlite3_bind_text(stmt, 3, begin_hash, strlen(begin_hash), NULL);
    sqlite3_bind_int(stmt, 4, 0);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    const char *get_max_id_query = "SELECT MAX(id) FROM  blockchains  ";
    res = sqlite3_prepare_v2(db, get_max_id_query, strlen(get_max_id_query), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = -1;
        goto out;
    }

    last_insert_id = sqlite3_column_int(stmt, 0);
    res = _magicnet_database_blockchain_load_from_id(last_insert_id, blockchain_out);
    if (res < 0)
    {
        goto out;
    }
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_keys_get_active(struct key *key_pub_out, struct key *key_pri_out)
{
    if (!key_pub_out || !key_pri_out)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    int res = -1;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    if (sqlite3_prepare_v2(db, "SELECT pub_key, pri_key, pub_key_size, pri_key_size FROM keys WHERE active=1", -1, &stmt, NULL) != SQLITE_OK)
        goto out;
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = step == SQLITE_DONE ? MAGICNET_ERROR_NOT_FOUND : -1;
        goto out;
    }
    sqlite3_int64 pub_size = sqlite3_column_int64(stmt, 2);
    sqlite3_int64 pri_size = sqlite3_column_int64(stmt, 3);
    if (pub_size <= 0 || pub_size >= sizeof(key_pub_out->key) ||
        pri_size <= 0 || pri_size >= sizeof(key_pri_out->key) ||
        pub_size != sqlite3_column_bytes(stmt, 0) || pri_size != sqlite3_column_bytes(stmt, 1) ||
        !sqlite3_column_blob(stmt, 0) || !sqlite3_column_blob(stmt, 1))
        goto out;
    struct key pub = {0}, pri = {0};
    if (database_column_blob(stmt, 0, pub.key, (size_t)pub_size) < 0)
    {
        res = -1;
        goto out;
    }
    if (database_column_blob(stmt, 1, pri.key, (size_t)pri_size) < 0)
    {
        res = -1;
        goto out;
    }
    pub.size = (size_t)pub_size;
    pri.size = (size_t)pri_size;
    if (strlen(pub.key) != pub.size || strlen(pri.key) != pri.size ||
        !is_hex(pub.key, sizeof(pub.key)) || !is_hex(pri.key, sizeof(pri.key)))
        goto out;
    *key_pub_out = pub;
    *key_pri_out = pri;
    res = 0;
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_keys_create(struct key *pub_key, struct key *pri_key)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    int last_insert_id = 0;
    if (!pub_key || !pri_key || !pub_key->size || !pri_key->size ||
        pub_key->size >= sizeof(pub_key->key) || pri_key->size >= sizeof(pri_key->key))
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    pthread_mutex_lock(&db_lock);

    const char *create_key_sql = "INSERT INTO keys (pub_key, pri_key, pub_key_size, pri_key_size, active) VALUES (?, ?, ?, ?, ?);";
    res = sqlite3_prepare_v2(db, create_key_sql, strlen(create_key_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_blob(stmt, 1, pub_key->key, pub_key->size, NULL);
    sqlite3_bind_blob(stmt, 2, pri_key->key, pri_key->size, NULL);
    sqlite3_bind_int(stmt, 3, pub_key->size);
    sqlite3_bind_int(stmt, 4, pri_key->size);
    sqlite3_bind_int(stmt, 5, 0);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_keys_set_default(struct key *pub_key)
{
    if (!pub_key || !pub_key->size || pub_key->size >= sizeof(pub_key->key))
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    int res = -1;
    bool started = false;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    if (sqlite3_exec(db, "BEGIN TRANSACTION", NULL, NULL, NULL) != SQLITE_OK)
        goto out;
    started = true;
    /* One statement prevents readers observing an intermediate no-active-key state. */
    if (sqlite3_prepare_v2(db, "UPDATE keys SET active=(pub_key=?) WHERE EXISTS(SELECT 1 FROM keys WHERE pub_key=?)", -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 1, pub_key->key, (int)pub_key->size, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 2, pub_key->key, (int)pub_key->size, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE || sqlite3_changes(db) == 0)
        goto out;
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        goto out;
    started = false;
    res = 0;
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (started)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_last_block(char *hash_out, char *prev_hash_out)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_last_block_no_locks(hash_out, prev_hash_out);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_block_from_previous_hash(const char *prev_hash, char *hash_out, int *blockchain_id, char *transaction_group_hash, char *signing_certificate_hash, time_t *created_time)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_block_from_previous_hash_no_locks(prev_hash, hash_out, blockchain_id, transaction_group_hash, signing_certificate_hash, created_time);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_block_from_previous_hash_no_locks(const char *prev_hash, char *hash_out, int *blockchain_id, char *transaction_group_hash, char *signing_certificate_hash, time_t *created_time)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *load_block_sql = "SELECT hash, blockchain_id, transaction_group_hash, signing_certificate_hash, time_created FROM blocks WHERE prev_hash = ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, prev_hash, strlen(prev_hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (hash_out)
    {
        memset(hash_out, 0, SHA256_STRING_LENGTH);
        if (database_column_text(stmt, 0, hash_out, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
    }

    if (blockchain_id)
    {
        *blockchain_id = sqlite3_column_int(stmt, 1);
    }

    if (transaction_group_hash)
    {
        memset(transaction_group_hash, 0, SHA256_STRING_LENGTH);
        if (sqlite3_column_text(stmt, 2))
        {
            if (database_column_text(stmt, 2, transaction_group_hash, SHA256_STRING_LENGTH) < 0)
            {
                res = -1;
                goto out;
            }
        }
    }

    if (signing_certificate_hash)
    {
        if (database_column_text(stmt, 3, signing_certificate_hash, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
    }

    if (created_time)
    {
        *created_time = sqlite3_column_int(stmt, 4);
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}

// Load the block transaction no locks
int magicnet_database_load_block_transaction_no_locks(const char *transaction_hash, struct block_transaction **transaction_out)
{
    if (!transaction_hash || !transaction_out)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    *transaction_out = NULL;
    int res = -1;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT hash, signature, type, key, target_key, prev_block_hash, program_name, time, data_size, data FROM transactions WHERE hash=?";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 1, transaction_hash, -1, SQLITE_TRANSIENT) != SQLITE_OK)
        goto out;
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = step == SQLITE_DONE ? MAGICNET_ERROR_NOT_FOUND : -1;
        goto out;
    }
    res = database_transaction_from_row(stmt, transaction_out);
out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

// Load the block transaction
int magicnet_database_load_block_transaction(const char *transaction_hash, struct block_transaction **transaction_out)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_block_transaction_no_locks(transaction_hash, transaction_out);
    pthread_mutex_unlock(&db_lock);
    return res;
}

// Load transactions by condition no locks
int magicnet_database_load_transactions_no_locks(struct magicnet_transactions_request *transactions_request, struct block_transaction_group *transaction_group)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    int param_count = 1;
    int step = 0;
    char load_transactions_sql[512] = "SELECT hash, signature, type, key, target_key, prev_block_hash, program_name, time, data_size, data FROM transactions WHERE 1";
    if (transactions_request->type != -1)
    {
        strcat(load_transactions_sql, " AND type = ?");
    }

    if (!sha256_empty(transactions_request->transaction_group_hash))
    {
        strcat(load_transactions_sql, " AND transaction_group_hash = ?");
    }

    if (transactions_request->flags & MAGICNET_TRANSACTIONS_REQUEST_FLAG_KEY_OR_TARGET_KEY && key_loaded(&transactions_request->key) && key_loaded(&transactions_request->target_key))
    {
        // This is a key or target key request
        strcat(load_transactions_sql, " AND (key=? OR target_key=?)");
    }
    else
    {
        if (key_loaded(&transactions_request->key))
        {
            strcat(load_transactions_sql, " AND key=?");
        }

        if (key_loaded(&transactions_request->target_key))
        {
            strcat(load_transactions_sql, " AND target_key=?");
        }
    }

    res = sqlite3_prepare_v2(db, load_transactions_sql, -1, &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    if (transactions_request->type != -1)
    {
        sqlite3_bind_int(stmt, param_count, transactions_request->type);
        param_count++;
    }

    if (!sha256_empty(transactions_request->transaction_group_hash))
    {
        sqlite3_bind_text(stmt, param_count, transactions_request->transaction_group_hash, strlen(transactions_request->transaction_group_hash), NULL);
        param_count++;
    }

    if (key_loaded(&transactions_request->key))
    {
        sqlite3_bind_text(stmt, param_count, transactions_request->key.key, strnlen(transactions_request->key.key, sizeof(transactions_request->key.key)), NULL);
        param_count++;
    }

    if (key_loaded(&transactions_request->target_key))
    {
        sqlite3_bind_text(stmt, param_count, transactions_request->target_key.key, strnlen(transactions_request->target_key.key, sizeof(transactions_request->target_key.key)), NULL);
        param_count++;
    }

    step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    while (step == SQLITE_ROW)
    {
        struct block_transaction *transaction = NULL;
        res = database_transaction_from_row(stmt, &transaction);
        if (res < 0)
            goto out;
        if (block_transaction_add(transaction_group, transaction) < 0)
        {
            free(transaction->data.ptr);
            free(transaction);
            res = MAGICNET_ERROR_OUT_OF_BOUNDS;
            goto out;
        }
        step = sqlite3_step(stmt);
    }
    if (step != SQLITE_DONE)
        res = -1;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}
// Load transactions by condition
int magicnet_database_load_transactions(struct magicnet_transactions_request *transactions_request, struct block_transaction_group *transaction_group)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_transactions_no_locks(transactions_request, transaction_group);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_block_transactions_no_locks(struct block *block)
{
    int res = 0;
    if (block->transaction_group->total_transactions > 0)
    {
        return MAGICNET_ERROR_ALREADY_EXISTANT;
    }
    sqlite3_stmt *stmt = NULL;
    const char *load_block_sql = "SELECT hash, signature, type, key, target_key, prev_block_hash, program_name, time, data_size, data FROM transactions WHERE transaction_group_hash = ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, block->transaction_group->hash, strlen(block->transaction_group->hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    while (step == SQLITE_ROW)
    {
        struct block_transaction *transaction = NULL;
        res = database_transaction_from_row(stmt, &transaction);
        if (res < 0)
            goto out;
        if (block_transaction_add(block->transaction_group, transaction) < 0)
        {
            free(transaction->data.ptr);
            free(transaction);
            res = MAGICNET_ERROR_OUT_OF_BOUNDS;
            goto out;
        }
        step = sqlite3_step(stmt);
    }
    if (step != SQLITE_DONE)
        res = -1;

out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    block_transaction_group_hash_create(block->transaction_group, block->transaction_group->hash);

    return res;
}

int magicnet_database_load_block_transactions(struct block *block)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_block_transactions_no_locks(block);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_block(const char *hash, char *prev_hash_out, int *blockchain_id, char *transaction_group_hash, char *signing_certificate_hash, struct signature *signature, time_t *created_time)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_block_no_locks(hash, prev_hash_out, blockchain_id, transaction_group_hash, signing_certificate_hash, signature, created_time);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_block_no_locks(const char *hash, char *prev_hash_out, int *blockchain_id, char *transaction_group_hash, char *signing_certificate_hash, struct signature *signature, time_t *created_time)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    const char *load_block_sql = "SELECT prev_hash, blockchain_id, transaction_group_hash, signing_certificate_hash, signature, time_created FROM blocks WHERE hash = ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, hash, strlen(hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (prev_hash_out)
    {
        memset(prev_hash_out, 0, SHA256_STRING_LENGTH);
        if (database_column_text(stmt, 0, prev_hash_out, SHA256_STRING_LENGTH) < 0)
        {
            res = -1;
            goto out;
        }
    }

    if (blockchain_id)
    {
        *blockchain_id = sqlite3_column_int(stmt, 1);
    }

    if (transaction_group_hash)
    {
        memset(transaction_group_hash, 0, SHA256_STRING_LENGTH);
        if (sqlite3_column_text(stmt, 2))
        {
            if (database_column_text(stmt, 2, transaction_group_hash, SHA256_STRING_LENGTH) < 0)
            {
                res = -1;
                goto out;
            }
        }
    }

    if (signing_certificate_hash)
    {
        memset(signing_certificate_hash, 0, SHA256_STRING_LENGTH);
        if (sqlite3_column_text(stmt, 3))
        {
            if (database_column_text(stmt, 3, signing_certificate_hash, SHA256_STRING_LENGTH) < 0)
            {
                res = -1;
                goto out;
            }
        }
    }


    if (signature)
    {
        if (sqlite3_column_blob(stmt, 4))
        {
            if (database_column_blob(stmt, 4, signature, sizeof(struct signature)) < 0)
            {
                res = -1;
                goto out;
            }
        }
    }

    if (created_time)
    {
        // Yes I know this not a long we will deal with it later..
        *created_time = sqlite3_column_int(stmt, 5);
    }

out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}

/**
 * Saves a money transaction into the magicnet database without locks
 * For table with columns
 *   \"transaction_hash\"	TEXT,  \
                                \"from_key\"	BLOB,  \
                                \"recipient_key\"	BLOB,  \
                                \"amount_received\"	DECIMAL,  \
                                \"amount_spent\"	DECIMAL,  \
 *
*/
int magicnet_database_save_money_transaction_no_locks(struct block_transaction *transaction)
{
    int res = 0;
    struct block_transaction_money_transfer money_transaction;
    // Check that this transaction is a coin transfer type, if its not leave
    if (transaction->type != MAGICNET_TRANSACTION_TYPE_COIN_SEND)
    {
        return MAGICNET_ERROR_INCOMPATIBLE;
    }
    sqlite3_stmt *stmt = NULL;
    const char *insert_money_transaction_sql = "INSERT INTO money_transactions (transaction_hash, from_key, recipient_key, amount_received, amount_spent) VALUES (?,?,?,?,?);";
    res = sqlite3_prepare_v2(db, insert_money_transaction_sql, strlen(insert_money_transaction_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    // Cast block transaction into money transaction
    res = magicnet_money_transfer_data(transaction, &money_transaction);
    if (res < 0)
    {
        goto out;
    }

    sqlite3_bind_text(stmt, 1, transaction->hash, strlen(transaction->hash), NULL);
    sqlite3_bind_blob(stmt, 2, &transaction->key.key, sizeof(transaction->key.key), NULL);
    sqlite3_bind_blob(stmt, 3, &money_transaction.recipient_key.key, sizeof(money_transaction.recipient_key.key), NULL);
    sqlite3_bind_double(stmt, 4, money_transaction.amount);
    sqlite3_bind_double(stmt, 5, 0);

    res = sqlite3_step(stmt);
    if (res != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    res = 0;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    return res;
}

int magicnet_database_save_money_transaction(struct block_transaction *transaction)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_save_money_transaction_no_locks(transaction);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magincet_database_save_transaction_group(struct block_transaction_group *transaction_group)
{
    if (!transaction_group || transaction_group->total_transactions > MAGICNET_MAX_TOTAL_TRANSACTIONS_IN_BLOCK ||
        strnlen(transaction_group->hash, sizeof(transaction_group->hash)) == sizeof(transaction_group->hash))
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    int res = 0;
    bool transaction_started = false;
    sqlite3_stmt *stmt = NULL;
    if (transaction_group->total_transactions == 0)
    {
        // What transaction group... Just accept it as if we did something.
        return 0;
    }

    pthread_mutex_lock(&db_lock);
    if (sqlite3_exec(db, "BEGIN TRANSACTION", NULL, NULL, NULL) != SQLITE_OK)
    {
        res = -1;
        goto out;
    }
    transaction_started = true;
    const char *insert_transaction_groups_sql = "INSERT INTO  transaction_groups (hash, total_transactions) VALUES (?,?);";
    res = sqlite3_prepare_v2(db, insert_transaction_groups_sql, strlen(insert_transaction_groups_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, transaction_group->hash, strlen(transaction_group->hash), NULL);
    sqlite3_bind_int(stmt, 2, transaction_group->total_transactions);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    sqlite3_finalize(stmt);

    stmt = NULL;

    for (int i = 0; i < transaction_group->total_transactions; i++)
    {
        const char *insert_transaction_groups_sql = "INSERT INTO  transactions (hash, signature, type, key, target_key, prev_block_hash, program_name, time, data, data_size, transaction_group_hash) VALUES (?,?,?, ?, ?, ?, ?,?,?, ?, ?);";
        res = sqlite3_prepare_v2(db, insert_transaction_groups_sql, strlen(insert_transaction_groups_sql), &stmt, 0);
        if (res != SQLITE_OK)
        {
            // Print a error message
            magicnet_log("%s %d: %s", __FILE__, __LINE__, sqlite3_errmsg(db));
            res = -1;
            goto out;
        }

        struct block_transaction *transaction = transaction_group->transactions[i];
        if (!transaction || transaction->data.size > MAGICNET_MAX_SIZE_FOR_TRANSACTION_DATA ||
            (transaction->data.size && !transaction->data.ptr) ||
            strnlen(transaction->hash, sizeof(transaction->hash)) == sizeof(transaction->hash) ||
            strnlen(transaction->key.key, sizeof(transaction->key.key)) == sizeof(transaction->key.key) ||
            strnlen(transaction->target_key.key, sizeof(transaction->target_key.key)) == sizeof(transaction->target_key.key))
        {
            res = MAGICNET_ERROR_INVALID_PARAMETERS;
            goto out;
        }
        sqlite3_bind_text(stmt, 1, transaction->hash, strlen(transaction->hash), NULL);
        sqlite3_bind_blob(stmt, 2, &transaction->signature, sizeof(transaction->signature), NULL);
        sqlite3_bind_int(stmt, 3, transaction->type);
        sqlite3_bind_text(stmt, 4, transaction->key.key, strlen(transaction->key.key), NULL);
        sqlite3_bind_text(stmt, 5, transaction->target_key.key, strlen(transaction->target_key.key), NULL);
        sqlite3_bind_text(stmt, 6, transaction->data.prev_block_hash, sizeof(transaction->data.prev_block_hash), NULL);
        sqlite3_bind_text(stmt, 7, transaction->data.program_name, sizeof(transaction->data.program_name), NULL);
        sqlite3_bind_int64(stmt, 8, transaction->data.time);
        sqlite3_bind_blob(stmt, 9, transaction->data.ptr, transaction->data.size, NULL);
        sqlite3_bind_int(stmt, 10, transaction->data.size);
        sqlite3_bind_text(stmt, 11, transaction_group->hash, strlen(transaction_group->hash), NULL);
        int step = sqlite3_step(stmt);
        if (step != SQLITE_DONE)
        {
            // Print a error message
            magicnet_log("%s %d: %s", __FILE__, __LINE__, sqlite3_errmsg(db));
            res = -1;
            goto out;
        }

        sqlite3_finalize(stmt);

        stmt = NULL;

      
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (transaction_started)
    {
        if (res < 0)
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        else if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        {
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
            res = -1;
        }
    }
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_delete_all_chains_keep_blocks()
{
    int res = 0;
    pthread_mutex_lock(&db_lock);

    sqlite3_stmt *stmt = NULL;

    const char *delete_block_sql = "DELETE FROM blockchains";
    res = sqlite3_prepare_v2(db, delete_block_sql, strlen(delete_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    sqlite3_finalize(stmt);

    stmt = NULL;

    const char *reset_blockchain_on_blocks_sql = "UPDATE blocks set blockchain_id=0";
    res = sqlite3_prepare_v2(db, reset_blockchain_on_blocks_sql, strlen(reset_blockchain_on_blocks_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    sqlite3_finalize(stmt);

    stmt = NULL;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_certificate_no_locks(struct magicnet_council_certificate *certificate_out, const char *certificate_hash);

/**
 * Loads the councl certificates of a given key
 */
int magicnet_database_load_council_certificates_of_key_no_locks(const char *council_id_hash, struct key* pub_key, struct vector *certificates_vec)
{

    // "CREATE TABLE \"council_certificates\" ( \
        //                         \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
        //                         \"local_cert_id\" INTEGER, \
        //                         \"flags\" INTEGER, \
        //                         \"council_id_hash\"	TEXT,  \
        //                         \"expires_at\" TEXT, \
        //                         \"valid_from\" TEXT, \
        //                         \"transfer_id\" INTEGER, \
        //                         \"hash\"	TEXT,  \
        //                         \"owner_key\"	TEXT,  \
        //                         \"signature\"	TEXT);",
    int res = 0;

    sqlite3_stmt *stmt = NULL;

    // Where the council hash is equal to the provided hash and the MAGICNET_COUNCIL_CERITFICATE_FLAG_GENESIS flag is set
    const char *load_block_sql = "SELECT hash FROM council_certificates WHERE council_id_hash = ? AND owner_key=? AND (flags & ?) = ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, council_id_hash, strlen(council_id_hash), NULL);
    sqlite3_bind_text(stmt, 2, pub_key->key, strlen(pub_key->key), NULL);
    sqlite3_bind_int(stmt, 3, MAGICNET_COUNCIL_CERITFICATE_FLAG_GENESIS);
    sqlite3_bind_int(stmt, 4, MAGICNET_COUNCIL_CERITFICATE_FLAG_GENESIS);

    int step = sqlite3_step(stmt);
    size_t i = 0;
    while (step == SQLITE_ROW)
    {
        struct magicnet_council_certificate *certificate = magicnet_council_certificate_create();
        res = magicnet_database_load_certificate_no_locks(certificate, sqlite3_column_text(stmt, 0));
        if (res < 0)
        {
            magicnet_council_certificate_free(certificate);
            goto out;
        }
        vector_push(certificates_vec, &certificate);
        step = sqlite3_step(stmt);
        i++;
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}

int magicnet_database_load_council_certificates_of_key(const char *council_id_hash, struct key* pub_key, struct vector* certificates_vec)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_council_certificates_of_key_no_locks(council_id_hash, pub_key, certificates_vec);
    pthread_mutex_unlock(&db_lock);
    return res;
}

/**
 * Loads the initial council certificates that existed upon council creation.
 */
int magicnet_database_load_council_certificates_no_locks(const char *council_id_hash, struct magicnet_council_certificate *certificates, size_t max_certificates)
{

    // "CREATE TABLE \"council_certificates\" ( \
        //                         \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
        //                         \"local_cert_id\" INTEGER, \
        //                         \"flags\" INTEGER, \
        //                         \"council_id_hash\"	TEXT,  \
        //                         \"expires_at\" TEXT, \
        //                         \"valid_from\" TEXT, \
        //                         \"transfer_id\" INTEGER, \
        //                         \"hash\"	TEXT,  \
        //                         \"owner_key\"	TEXT,  \
        //                         \"signature\"	TEXT);",
    int res = 0;

    sqlite3_stmt *stmt = NULL;

    // Where the council hash is equal to the provided hash and the MAGICNET_COUNCIL_CERITFICATE_FLAG_GENESIS flag is set
    const char *load_block_sql = "SELECT hash FROM council_certificates WHERE council_id_hash = ? AND (flags & ?) = ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, council_id_hash, strlen(council_id_hash), NULL);
    sqlite3_bind_int(stmt, 2, MAGICNET_COUNCIL_CERITFICATE_FLAG_GENESIS);
    sqlite3_bind_int(stmt, 3, MAGICNET_COUNCIL_CERITFICATE_FLAG_GENESIS);

    int step = sqlite3_step(stmt);
    size_t i = 0;
    while (step == SQLITE_ROW)
    {
        if (i >= max_certificates)
        {
            res = MAGICNET_ERROR_OUT_OF_BOUNDS;
            goto out;
        }

        res = magicnet_database_load_certificate_no_locks(&certificates[i], sqlite3_column_text(stmt, 0));
        if (res < 0)
        {
            goto out;
        }
        step = sqlite3_step(stmt);
        i++;
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}
int magicnet_database_load_council_no_locks(const char *id_hash, struct magicnet_council *council_out)
{

    // "CREATE TABLE \"councils\" ( \
        //                         \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
        //                         \"name\"	TEXT,  \
        //                         \"total_certificates\" INTEGER, \
        //                         \"creation_time\"	INTEGER,  \
        //                         \"id_hash\" TEXT, \
        //                         \"hash\" TEXT, \
        //                         \"creator_signature\" TEXT, \
        //                         \"creator_key\" TEXT);",

    int res = 0;
    sqlite3_stmt *stmt = NULL;
    res = sqlite3_prepare_v2(db, "SELECT id, name, total_certificates, creation_time, id_hash, hash, creator_signature, creator_key FROM councils WHERE id_hash = ?", -1, &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    res = sqlite3_bind_text(stmt, 1, id_hash, strlen(id_hash), NULL);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }
    if (database_column_text(stmt, 1, council_out->signed_data.id_signed_data.name, sizeof(council_out->signed_data.id_signed_data.name)) < 0)
    {
        res = -1;
        goto out;
    }
    council_out->signed_data.id_signed_data.total_certificates = (size_t)sqlite3_column_int64(stmt, 2);
    council_out->signed_data.id_signed_data.creation_time = (time_t)sqlite3_column_int64(stmt, 3);
    if (database_column_text(stmt, 4, council_out->signed_data.id_hash, sizeof(council_out->signed_data.id_hash)) < 0)
    {
        res = -1;
        goto out;
    }
    if (sqlite3_column_int64(stmt, 2) < 0 ||
        (unsigned long long)sqlite3_column_int64(stmt, 2) > (size_t)-1 / sizeof(struct magicnet_council_certificate))
    {
        res = MAGICNET_ERROR_OUT_OF_BOUNDS;
        goto out;
    }
    council_out->signed_data.certificates = magicnet_council_certificate_create_many(council_out->signed_data.id_signed_data.total_certificates);
    if (council_out->signed_data.id_signed_data.total_certificates && !council_out->signed_data.certificates)
    {
        res = MAGICNET_ERROR_OUT_OF_MEMORY;
        goto out;
    }
    res = magicnet_database_load_council_certificates_no_locks(council_out->signed_data.id_hash, council_out->signed_data.certificates, council_out->signed_data.id_signed_data.total_certificates);
    if (res < 0)
    {
        goto out;
    }

    // Set all the council certificates to point to this council
    for (size_t i = 0; i < council_out->signed_data.id_signed_data.total_certificates; i++)
    {
        council_out->signed_data.certificates[i].council = council_out;
    }

    if (database_column_text(stmt, 5, council_out->hash, sizeof(council_out->hash)) < 0)

    {

        res = -1;

        goto out;

    }
    if (database_column_blob(stmt, 6, &council_out->creator.signature, sizeof(council_out->creator.signature)) < 0)
    {
        res = -1;
        goto out;
    }
    council_out->creator.key = MAGICNET_key_from_string(sqlite3_column_text(stmt, 7));
out:

    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    if (res < 0)
    {
        if (council_out->signed_data.certificates)
        {
            magicnet_council_certificate_many_free(council_out->signed_data.certificates, council_out->signed_data.id_signed_data.total_certificates);
            council_out->signed_data.certificates = NULL;
        }
    }
    return res;
}
int magicnet_database_load_council(const char *id_hash, struct magicnet_council *council_out)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_council_no_locks(id_hash, council_out);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_write_council_no_locks(const struct magicnet_council *council_in)
{
    int res = 0;
    int council_id = 0;
    sqlite3_stmt *stmt = NULL;

    // Start a transaction
    res = sqlite3_exec(db, "BEGIN TRANSACTION;", NULL, NULL, NULL);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    // Prepare SQL statement for council insertion
    const char *insert_council_sql = "INSERT INTO councils (name, total_certificates, creation_time, id_hash, hash, creator_signature, creator_key) VALUES (?, ?, ?, ?, ?, ?, ?)";
    res = sqlite3_prepare_v2(db, insert_council_sql, strlen(insert_council_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    // Bind values for the council
    sqlite3_bind_text(stmt, 1, council_in->signed_data.id_signed_data.name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, council_in->signed_data.id_signed_data.total_certificates);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)council_in->signed_data.id_signed_data.creation_time);
    sqlite3_bind_text(stmt, 4, council_in->signed_data.id_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, council_in->hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 6, &council_in->creator.signature, sizeof(council_in->creator.signature), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, council_in->creator.key.key, -1, SQLITE_TRANSIENT);

    // Execute the insert statement
    res = sqlite3_step(stmt);
    if (res != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    // Get the ID of the newly inserted council
    council_id = sqlite3_last_insert_rowid(db);

    // Write the associated certificates
    for (int i = 0; i < council_in->signed_data.id_signed_data.total_certificates; i++)
    {
        res = magicnet_database_write_certificate_no_locks(&council_in->signed_data.certificates[i]);
        if (res < 0)
        {
            goto out;
        }
    }

out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    if (res < 0)
    {
        sqlite3_exec(db, "ROLLBACK TRANSACTION;", NULL, NULL, NULL); // Rollback on error
    }
    else
    {
        sqlite3_exec(db, "COMMIT TRANSACTION;", NULL, NULL, NULL); // Commit if successful
    }

    return res;
}

int magicnet_database_write_council(const struct magicnet_council *council_in)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_write_council_no_locks(council_in);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_write_transfer_votes_no_locks(int transfer_id, struct council_certificate_transfer_vote *certificate_transfer_votes_in, size_t num_elements)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;

    // Prepare SQL statement for insertion
    const char *insert_vote_sql = "INSERT INTO council_certificate_transfer_votes (transfer_id, certificate_to_transfer_hash, total_voters, total_for_vote, total_against_vote, certificate_expires_at, certificate_valid_from, new_owner_key, winning_key, hash, signature, voter_certificate_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    res = sqlite3_prepare_v2(db, insert_vote_sql, -1, &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    for (size_t i = 0; i < num_elements; i++)
    {
        // Bind values for each vote
        sqlite3_bind_int(stmt, 1, transfer_id);
        sqlite3_bind_text(stmt, 2, certificate_transfer_votes_in[i].signed_data.certificate_to_transfer_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, certificate_transfer_votes_in[i].signed_data.total_voters);
        sqlite3_bind_int(stmt, 4, certificate_transfer_votes_in[i].signed_data.total_for_vote);
        sqlite3_bind_int(stmt, 5, certificate_transfer_votes_in[i].signed_data.total_against_vote);
        sqlite3_bind_int64(stmt, 6, (sqlite3_int64)certificate_transfer_votes_in[i].signed_data.certificate_expires_at);
        sqlite3_bind_int64(stmt, 7, (sqlite3_int64)certificate_transfer_votes_in[i].signed_data.certificate_valid_from);
        sqlite3_bind_text(stmt, 8, certificate_transfer_votes_in[i].signed_data.new_owner_key.key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, certificate_transfer_votes_in[i].signed_data.winning_key.key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, certificate_transfer_votes_in[i].hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 11, &certificate_transfer_votes_in[i].signature, sizeof(struct signature), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 12, certificate_transfer_votes_in[i].voter_certificate->hash, -1, SQLITE_TRANSIENT);

        // Execute the insert statement
        res = sqlite3_step(stmt);
        if (res != SQLITE_DONE)
        {
            goto out;
        }

        // Reset the statement for the next vote
        sqlite3_reset(stmt);
    }

    res = 0;
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}
int magicnet_database_load_transfer_votes_no_locks(int transfer_id, struct council_certificate_transfer_vote *certificate_transfer_votes_out, size_t max_elements)
{
    // "CREATE TABLE \"council_certificate_transfer_votes\" ( \
        //                         \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
        //                         \"transfer_id\" INTEGER, \
        //                         \"certificate_to_transfer_hash\" TEXT, \
        //                         \"total_voters\" INTEGER, \
        //                         \"total_for_vote\"  INTEGER, \
        //                         \"total_against_vote\" INTEGER, \
        //                         \"certificate_expires_at\" INTEGER, \
        //                         \"certificate_valid_from\" INTEGER, \
        //                         \"new_owner_key\" TEXT, \
        //                         \"winning_key\" TEXT, \
        //                         \"hash\"    TEXT,   \
        //                         \"signature\" TEXT, \
        //                         \"voter_certificate_hash\" TEXT);",

    int res = 0;
    size_t i = 0;
    int step;
    sqlite3_stmt *stmt = NULL;

    const char *load_transfer_votes_sql = "SELECT id, transfer_id, certificate_to_transfer_hash, total_voters, total_for_vote, total_against_vote, certificate_expires_at, certificate_valid_from, new_owner_key, winning_key, hash, signature, voter_certificate_hash FROM council_certificate_transfer_votes WHERE transfer_id=? ";
    res = sqlite3_prepare_v2(db, load_transfer_votes_sql, strlen(load_transfer_votes_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, transfer_id);
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW)
    {
        if (i >= max_elements)
        {
            res = MAGICNET_ERROR_OUT_OF_BOUNDS;
            goto out;
        }
        if (database_column_text(stmt, 2, certificate_transfer_votes_out[i].signed_data.certificate_to_transfer_hash, sizeof(certificate_transfer_votes_out[i].signed_data.certificate_to_transfer_hash)) < 0)
        {
            res = -1;
            goto out;
        }
        certificate_transfer_votes_out[i].signed_data.total_voters = sqlite3_column_int(stmt, 3);
        certificate_transfer_votes_out[i].signed_data.total_for_vote = sqlite3_column_int(stmt, 4);
        certificate_transfer_votes_out[i].signed_data.total_against_vote = sqlite3_column_int(stmt, 5);
        certificate_transfer_votes_out[i].signed_data.certificate_expires_at = (time_t)sqlite3_column_int64(stmt, 6);
        certificate_transfer_votes_out[i].signed_data.certificate_valid_from = (time_t)sqlite3_column_int64(stmt, 7);

        certificate_transfer_votes_out[i].signed_data.new_owner_key = MAGICNET_key_from_string(sqlite3_column_text(stmt, 8));
        certificate_transfer_votes_out[i].signed_data.winning_key = MAGICNET_key_from_string(sqlite3_column_text(stmt, 9));
        if (database_column_text(stmt, 10, certificate_transfer_votes_out[i].hash, sizeof(certificate_transfer_votes_out[i].hash)) < 0)
        {
            res = -1;
            goto out;
        }
        if (sqlite3_column_blob(stmt, 11))
        {
            if (database_column_blob(stmt, 11, &certificate_transfer_votes_out[i].signature, sizeof(struct signature)) < 0)
            {
                res = -1;
                goto out;
            }
        }

        certificate_transfer_votes_out[i].voter_certificate = magicnet_council_certificate_create();
        if (!certificate_transfer_votes_out[i].voter_certificate)
        {
            res = MAGICNET_ERROR_OUT_OF_MEMORY;
            goto out;
        }
        res = magicnet_database_load_certificate_no_locks(certificate_transfer_votes_out[i].voter_certificate, sqlite3_column_text(stmt, 12));
        if (res < 0)
        {
            magicnet_council_certificate_free(certificate_transfer_votes_out[i].voter_certificate);
            certificate_transfer_votes_out[i].voter_certificate = NULL;
            goto out;
        }

        i++;
    }
    if (step != SQLITE_DONE)
        res = -1;

out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    if (res < 0)
    {
        for (size_t j = 0; j < i; j++)
        {
            if (certificate_transfer_votes_out[j].voter_certificate)
            {
                magicnet_council_certificate_free(certificate_transfer_votes_out[j].voter_certificate);
                certificate_transfer_votes_out[j].voter_certificate = NULL;
            }
        }
    }
    return res;
}

int magicnet_database_write_transfer_no_locks(struct council_certificate_transfer *certificate_transfer_in)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;

    // Prepare SQL statement for insertion
    const char *insert_transfer_sql = "INSERT INTO council_certificate_transfers (old_certificate_hash, new_owner_key, total_voters) VALUES (?, ?, ?)";
    res = sqlite3_prepare_v2(db, insert_transfer_sql, -1, &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_null(stmt, 1);
    // Bind values for the transfer
    if (certificate_transfer_in->certificate)
    {
        sqlite3_bind_text(stmt, 1, certificate_transfer_in->certificate->hash, -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_text(stmt, 2, certificate_transfer_in->new_owner.key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, certificate_transfer_in->total_voters);

    // Execute the insert statement
    res = sqlite3_step(stmt);
    if (res != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    // Get the ID of the newly inserted transfer
    int transfer_id = sqlite3_last_insert_rowid(db);

    if (certificate_transfer_in->voters)
    {
        // Write the associated transfer votes
        res = magicnet_database_write_transfer_votes_no_locks(transfer_id, certificate_transfer_in->voters, certificate_transfer_in->total_voters);
        if (res < 0)
        {
            goto out;
        }
    }

    res = transfer_id;
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}

int magicnet_database_load_transfer_no_locks(struct council_certificate_transfer *certificate_transfer_out, int local_id)
{

    //    "CREATE TABLE \"council_certificate_transfers\" ( \
    //                             \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
    //                             \"old_certificate_hash\" TEXT, \
    //                             \"new_owner_key\" TEXT, \
    //                             \"total_voters\"	LONG);",
    int res = 0;

    const char *load_transfer_sql = "SELECT id, old_certificate_hash, new_owner_key, total_voters FROM council_certificate_transfers WHERE id = ?";
    sqlite3_stmt *stmt = NULL;
    res = sqlite3_prepare_v2(db, load_transfer_sql, strlen(load_transfer_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, local_id);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    sqlite3_int64 voters = sqlite3_column_int64(stmt, 3);
    if (voters < 0 || (unsigned long long)voters > (size_t)-1 / sizeof(struct council_certificate_transfer_vote))
    {
        res = MAGICNET_ERROR_OUT_OF_BOUNDS;
        goto out;
    }
    if (sqlite3_column_text(stmt, 1))
    {
        certificate_transfer_out->certificate = magicnet_council_certificate_create();
        res = magicnet_database_load_certificate_no_locks(certificate_transfer_out->certificate, sqlite3_column_text(stmt, 1));
        if (res < 0)
        {
            goto out;
        }
    }
    certificate_transfer_out->new_owner = MAGICNET_key_from_string(sqlite3_column_text(stmt, 2));
    certificate_transfer_out->total_voters = (size_t)voters;

    certificate_transfer_out->voters = calloc(certificate_transfer_out->total_voters, sizeof(struct council_certificate_transfer_vote));
    if (certificate_transfer_out->total_voters && !certificate_transfer_out->voters)
    {
        res = -1;
        goto out;
    }

    res = magicnet_database_load_transfer_votes_no_locks(local_id, certificate_transfer_out->voters, certificate_transfer_out->total_voters);
    if (res < 0)
    {
        goto out;
    }
out:
    if (res < 0)
        database_transfer_clear(certificate_transfer_out);

    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    return res;
}

int magicnet_database_write_certificate_no_locks(struct magicnet_council_certificate *certificate_in)
{
    int res = 0;
    int transfer_id = 0;
    sqlite3_stmt *stmt = NULL;

    // Start by creating the transfer
    res = magicnet_database_write_transfer_no_locks(&certificate_in->signed_data.transfer);
    if (res < 0)
    {
        goto out;
    }

    transfer_id = res;

    // Prepare SQL statement for insertion
    const char *insert_certificate_sql = "INSERT INTO council_certificates (local_cert_id, flags, council_id_hash, expires_at, valid_from, transfer_id, hash, owner_key, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    res = sqlite3_prepare_v2(db, insert_certificate_sql, -1, &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    // Bind values for the certificate
    sqlite3_bind_int(stmt, 1, certificate_in->signed_data.id);
    sqlite3_bind_int(stmt, 2, certificate_in->signed_data.flags);
    sqlite3_bind_text(stmt, 3, certificate_in->signed_data.council_id_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)certificate_in->signed_data.expires_at);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)certificate_in->signed_data.valid_from);
    sqlite3_bind_int(stmt, 6, transfer_id);
    sqlite3_bind_text(stmt, 7, certificate_in->hash, -1, SQLITE_TRANSIENT); // Assuming hash is available
    sqlite3_bind_text(stmt, 8, certificate_in->owner_key.key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 9, &certificate_in->signature, sizeof(struct signature), SQLITE_TRANSIENT);

    // Execute the insert statement
    res = sqlite3_step(stmt);
    if (res != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    res = 0;
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return res;
}

int magicnet_database_write_certificate(struct magicnet_council_certificate *certificate_in)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_write_certificate_no_locks(certificate_in);
    pthread_mutex_unlock(&db_lock);
    return res;
}

static int database_load_certificate_impl(struct magicnet_council_certificate *certificate_out, const char *certificate_hash);

int magicnet_database_load_certificate_no_locks(struct magicnet_council_certificate *certificate_out, const char *certificate_hash)
{
    static _Thread_local unsigned int load_depth;
    if (!certificate_out || !certificate_hash || load_depth >= 64)
        return MAGICNET_ERROR_OUT_OF_BOUNDS;
    load_depth++;
    int result = database_load_certificate_impl(certificate_out, certificate_hash);
    load_depth--;
    return result;
}

static int database_load_certificate_impl(struct magicnet_council_certificate *certificate_out, const char *certificate_hash)
{
    int res = 0;

    //    "CREATE TABLE \"council_certificates\" ( \
    //                             \"id\"	INTEGER PRIMARY KEY AUTOINCREMENT,  \
    //                             \"local_cert_id\" INTEGER, \
    //                             \"flags\" INTEGER, \
    //                             \"council_id_hash\"	TEXT,  \
    //                             \"expires_at\" TEXT, \
    //                             \"valid_from\" TEXT, \
    //                             \"valid_from\" TEXT, \
    //                             \"transfer_id\" INTEGER, \
    //                             \"hash\"	TEXT,  \
    //                             \"owner_key\"	TEXT,  \
    //                             \"signature\"	TEXT);",
    const char *load_certificate_sql = "SELECT id, local_cert_id, flags, council_id_hash, expires_at, valid_from, transfer_id, hash, owner_key, signature FROM council_certificates WHERE hash = ?";
    sqlite3_stmt *stmt = NULL;
    res = sqlite3_prepare_v2(db, load_certificate_sql, strlen(load_certificate_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, certificate_hash, strlen(certificate_hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }
    certificate_out->signed_data.id = sqlite3_column_int(stmt, 1);
    certificate_out->signed_data.flags = sqlite3_column_int(stmt, 2);
    if (database_column_text(stmt, 3, certificate_out->signed_data.council_id_hash, sizeof(certificate_out->signed_data.council_id_hash)) < 0)
    {
        res = -1;
        goto out;
    }
    certificate_out->signed_data.expires_at = (time_t)sqlite3_column_int64(stmt, 4);
    certificate_out->signed_data.valid_from = (time_t)sqlite3_column_int64(stmt, 5);

    res = magicnet_database_load_transfer_no_locks(&certificate_out->signed_data.transfer, sqlite3_column_int(stmt, 6));
    if (res < 0)
        goto out;
    if (database_column_text(stmt, 7, certificate_out->hash, sizeof(certificate_out->hash)) < 0)
    {
        res = -1;
        goto out;
    }

    certificate_out->owner_key = MAGICNET_key_from_string(sqlite3_column_text(stmt, 8));

    if (sqlite3_column_blob(stmt, 9))
    {
        if (database_column_blob(stmt, 9, &certificate_out->signature, sizeof(struct signature)) < 0)
        {
            res = -1;
            goto out;
        }
    }

out:
    if (res < 0)
        database_transfer_clear(&certificate_out->signed_data.transfer);
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    return res;
}

int magicnet_database_load_certificate(struct magicnet_council_certificate *certificate_out, const char *certificate_hash)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);
    res = magicnet_database_load_certificate_no_locks(certificate_out, certificate_hash);
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_load_blocks(struct vector *block_vec_out, size_t amount)
{
    if (!block_vec_out || amount > INT_MAX)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    int res = 0;
    struct vector *hashes = vector_create(SHA256_STRING_LENGTH);
    if (!hashes)
        return MAGICNET_ERROR_OUT_OF_MEMORY;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);
    if (sqlite3_prepare_v2(db, "SELECT hash FROM blocks ORDER BY id LIMIT ?, ?", -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_int(stmt, 1, vector_count(block_vec_out)) != SQLITE_OK ||
        sqlite3_bind_int(stmt, 2, (int)amount) != SQLITE_OK)
    {
        res = -1;
        goto unlock;
    }
    int step;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW)
    {
        char hash[SHA256_STRING_LENGTH];
        if (database_column_text(stmt, 0, hash, sizeof(hash)) < 0)
        {
            res = -1;
            goto unlock;
        }
        vector_push(hashes, hash);
    }
    if (step != SQLITE_DONE)
        res = -1;
    else if (vector_count(hashes) == 0)
        res = MAGICNET_ERROR_NOT_FOUND;
unlock:
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&db_lock);
    /* block_load performs more database operations; release the lock first. */
    if (res == 0)
    {
        vector_set_peek_pointer(hashes, 0);
        const char *hash;
        while ((hash = vector_peek(hashes)))
        {
            struct block *block = block_load(hash);
            if (!block)
            {
                res = MAGICNET_ERROR_DATA_NO_LONGER_AVAILABLE;
                break;
            }
            vector_push(block_vec_out, &block);
        }
    }
    vector_free(hashes);
    return res;
}

int magicnet_database_load_blocks_with_no_chain(struct vector *block_vec_out, size_t amount)
{
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    struct vector *hash_vec = vector_create(SHA256_STRING_LENGTH);
    pthread_mutex_lock(&db_lock);

    int pos = vector_count(block_vec_out);
    const char *load_block_sql = "SELECT hash FROM blocks WHERE blockchain_id = 0 LIMIT ?, ?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_int(stmt, 1, pos);
    sqlite3_bind_int(stmt, 2, amount);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    while (step == SQLITE_ROW)
    {
        if (sqlite3_column_text(stmt, 0))
        {
            char hash[SHA256_STRING_LENGTH] = {0};
            if (database_column_text(stmt, 0, hash, sizeof(hash)) < 0)
            {
                res = -1;
                goto out;
            }
            vector_push(hash_vec, hash);
        }
        step = sqlite3_step(stmt);
    }
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    pthread_mutex_unlock(&db_lock);

    // Now we no longer have a database lock we must load all the blocks for the hashes we obtained.
    vector_set_peek_pointer(hash_vec, 0);
    const char *hash = vector_peek(hash_vec);
    while (hash)
    {
        struct block *block = block_load(hash);
        if (block)
        {
            block_load_fully(block);
        }
        vector_push(block_vec_out, &block);
        hash = vector_peek(hash_vec);
    }
    vector_free(hash_vec);
    return res;
}

int magicnet_database_count_blocks_with_previous_hash(const char *prev_hash)
{
    if (sha256_empty(prev_hash))
    {
        return 0;
    }
    int res = 0;
    sqlite3_stmt *stmt = NULL;
    pthread_mutex_lock(&db_lock);

    const char *load_block_sql = "SELECT COUNT(*) FROM blocks WHERE prev_hash=?";
    res = sqlite3_prepare_v2(db, load_block_sql, strlen(load_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, prev_hash, strlen(prev_hash), NULL);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    res = sqlite3_column_int(stmt, 0);
out:
    if (stmt)
    {
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_save_block(struct block *block)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);

    sqlite3_stmt *stmt = NULL;

    // Let's see if we already have the block saved
    res = magicnet_database_load_block_no_locks(block->hash, NULL, NULL, NULL, NULL, NULL, NULL);
    if (res >= 0)
    {
        // The block was already saved before
        res = MAGICNET_ERROR_ALREADY_EXISTANT;
        goto out;
    }

    const char *insert_block_sql = "INSERT INTO blocks (hash, prev_hash, blockchain_id, transaction_group_hash, signing_certificate_hash, signature, time_created) VALUES(?, ?, ?, ?, ?, ?, ?)";
    res = sqlite3_prepare_v2(db, insert_block_sql, strlen(insert_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, block->hash, strlen(block->hash), NULL);
    sqlite3_bind_text(stmt, 2, block->prev_hash, strlen(block->prev_hash), NULL);
    sqlite3_bind_int(stmt, 3, block->blockchain_id);

    // transaction group hash is NULL in the case of zero transactions in a group
    if (block->transaction_group->total_transactions != 0)
    {
        sqlite3_bind_text(stmt, 4, block->transaction_group->hash, strlen(block->transaction_group->hash), NULL);
    }
    else
    {
        sqlite3_bind_null(stmt, 4);
    }

    sqlite3_bind_blob(stmt, 5, &block->certificate->hash, sizeof(block->certificate->hash), NULL);
    sqlite3_bind_blob(stmt, 6, &block->signature, sizeof(block->signature), NULL);

    // Yes we bind an int I know its a long we change this later.
    sqlite3_bind_int(stmt, 7, block->time);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}

int magicnet_database_update_block(struct block *block)
{
    int res = 0;
    pthread_mutex_lock(&db_lock);

    sqlite3_stmt *stmt = NULL;

    const char *insert_block_sql = "UPDATE blocks SET prev_hash=?, blockchain_id=?, transaction_group_hash=?, signing_certificate_hash=?,signature=? WHERE hash=?";
    res = sqlite3_prepare_v2(db, insert_block_sql, strlen(insert_block_sql), &stmt, 0);
    if (res != SQLITE_OK)
    {
        res = -1;
        goto out;
    }

    sqlite3_bind_text(stmt, 1, block->prev_hash, strlen(block->prev_hash), NULL);
    sqlite3_bind_int(stmt, 2, block->blockchain_id);

    // transaction group hash is NULL in the case of zero transactions in a group
    if (block->transaction_group->total_transactions != 0)
    {
        sqlite3_bind_text(stmt, 3, block->transaction_group->hash, strlen(block->transaction_group->hash), NULL);
    }
    else
    {
        sqlite3_bind_null(stmt, 3);
    }

    sqlite3_bind_blob(stmt, 4, &block->certificate->hash, sizeof(block->certificate->hash), NULL);
    sqlite3_bind_blob(stmt, 5, &block->signature, sizeof(block->signature), NULL);

    sqlite3_bind_text(stmt, 6, block->hash, strlen(block->hash), NULL);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_DONE)
    {
        res = -1;
        goto out;
    }

    sqlite3_finalize(stmt);

    stmt = NULL;

out:
    sqlite3_finalize(stmt);
    stmt = NULL;
    pthread_mutex_unlock(&db_lock);
    return res;
}
