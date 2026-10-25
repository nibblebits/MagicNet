#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "misc.h"
#include "config.h"

const char *magicnet_home_directory(void)
{
    const char *home = getenv(MAGICNET_DATA_BASE_DIRECTORY_ENV);
#ifdef _WIN32
    if (!home || !*home)
        home = getenv("USERPROFILE");
#endif
    return home && *home ? home : NULL;
}


long hash_number(const char *hash)
{
    if (strlen(hash) < 8)
        return -1;

    char eight_bytes[9] = {};
    char *ptr = NULL;
    strncpy(eight_bytes, hash, 8);

    return strtol(eight_bytes, &ptr, 16);
}


void* alloc_memcpy(void* src, size_t size)
{
    void* dest = malloc(size);
    if (dest)
        memcpy(dest, src, size);
    return dest;
}

void alloc_memcpy_free(void* ptr)
{
    if (ptr)
        free(ptr);
}

bool file_exists(const char *filename)
{
    bool exists = false;
    FILE *fp = fopen(filename, "r");
    if (fp)
    {
        exists = true;
        fclose(fp);
    }
    return exists;
}

size_t filesize(const char* filename)
{
    FILE* f = fopen(filename, "r");
    if (!f)
        return -1;

    fseek(f, 0, SEEK_END);

    size_t size = ftell(f);
    fclose(f);
    return size;
}

/**
 * This function checks if the input string is completley hexadecimal
*/
bool is_hex(const char *str, size_t max_size)
{
    size_t i = 0;
    while (i < max_size)
    {
        if (str[i] == '\0')
            return true;
        if (str[i] >= '0' && str[i] <= '9')
            i++;
        else if (str[i] >= 'a' && str[i] <= 'f')
            i++;
        else if (str[i] >= 'A' && str[i] <= 'F')
            i++;
        else
            return false;
    }
    return false;
}

void bin2hex(char *input, size_t input_size, char *output)
{
    static const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < input_size; i++)
    {
        unsigned char byte = (unsigned char)input[i];
        output[2 * i] = digits[byte >> 4];
        output[2 * i + 1] = digits[byte & 15];
    }
    output[2 * input_size] = '\0';
}


int hex_to_int(char c)
{
    int first = c / 16 - 3;
    int second = c % 16;
    int result = first * 10 + second;
    if (result > 9)
        result--;
    return result;
}

int hex_to_ascii(char c, char d)
{
    int high = hex_to_int(c) * 16;
    int low = hex_to_int(d);
    return high + low;
}

int hex2bin(unsigned char *data, const unsigned char *hexstring, unsigned int len)
{
    unsigned const char *pos = hexstring;
    char *endptr;
    size_t count = 0;

    if (!data || !hexstring || len > SIZE_MAX / 2 ||
        strnlen((const char *)hexstring, (size_t)len * 2 + 1) != (size_t)len * 2 || !len) {
        //hexstring contains no data
        //or hexstring has an odd length
        return -1;
    }

    for(count = 0; count < len; count++) {
        char buf[5] = {'0', 'x', pos[0], pos[1], 0};
        data[count] = strtol(buf, &endptr, 0);
        pos += 2 * sizeof(char);

        if (endptr[0] != '\0') {
            //non-hexadecimal character encountered
            return -1;
        }
    }

    return 0;
}
