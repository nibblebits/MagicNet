#include "magicnet.h"
#include "database.h"
#include <errno.h>
#include <limits.h>

int magicnet_setting_set(const char *key, const char *value)
{
    return magicnet_database_setting_set(key, value);
}

int magicnet_setting_set_int(const char *key, int value)
{
    char value_str[256];
    sprintf(value_str, "%d", value);
    return magicnet_database_setting_set(key, value_str);
}

int magicnet_setting_set_timestamp(const char *key, time_t value)
{
    char value_str[256];
    snprintf(value_str, sizeof(value_str), "%lld", (long long)value);
    return magicnet_database_setting_set(key, value_str);
}

int magicnet_setting_get_int(const char *key, int *value_out)
{
    if (!value_out)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    char value[MAGICNET_MAX_SETTING_VALUE_SIZE];
    int result = magicnet_database_setting_get(key, value);
    if (result < 0)
    {
        return result;
    }
    char *end = NULL;
    errno = 0;
    long parsed = strtol(value, &end, 10);
    if (errno || end == value || *end || parsed < INT_MIN || parsed > INT_MAX)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    *value_out = (int)parsed;
    return 0;
}

int magicnet_setting_get_timestamp(const char *key, time_t *value_out)
{
    if (!value_out)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    char value[MAGICNET_MAX_SETTING_VALUE_SIZE];
    int result = magicnet_database_setting_get(key, value);
    if (result < 0)
    {
        return result;
    }
    char *end = NULL;
    errno = 0;
    long long parsed = strtoll(value, &end, 10);
    time_t timestamp = (time_t)parsed;
    if (errno || end == value || *end || (long long)timestamp != parsed)
        return MAGICNET_ERROR_INVALID_PARAMETERS;
    *value_out = timestamp;
    return 0;
}

int magicnet_setting_get(const char *key, char *value_out)
{
    return magicnet_database_setting_get(key, value_out);
}

bool magicnet_setting_exists(const char *key)
{
    char value[MAGICNET_MAX_SETTING_VALUE_SIZE];
    int result = magicnet_database_setting_get(key, value);
    if (result < 0)
    {
        return false;
    }
    return true;
}
