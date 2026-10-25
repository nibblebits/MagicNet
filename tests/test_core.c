#include "buffer.h"
#include "vector.h"
#include "misc.h"
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void test_buffers(void)
{
    struct buffer *b = buffer_create();
    assert(b);
    char long_text[10001];
    memset(long_text, 'x', sizeof(long_text) - 1);
    long_text[10000] = 0;
    buffer_printf(b, "%s", long_text);
    assert(buffer_len(b) == 10000);
    assert(memcmp(buffer_ptr(b), long_text, 10000) == 0);
    buffer_printf_no_terminator(b, "%s", "z");
    assert(buffer_len(b) == 10001 && b->data[10000] == 'z');
    buffer_printf_no_terminator(b, "%s", "");
    assert(buffer_len(b) == 10001);
    char out;
    assert(buffer_read_bytes(b, &out, SIZE_MAX) == -1);
    assert(b->rindex == 0);
    assert(buffer_write_bytes(b, &out, SIZE_MAX) == -1);
    assert(buffer_insert(b, -1, &out, 1) == -1);
    assert(buffer_insert(b, b->len + 1, &out, 1) == -1);
    assert(buffer_len(b) == 10001);
    assert(buffer_insert(b, 0, b->data + 10000, 1) == 0);
    assert(b->data[0] == 'z' && b->data[1] == 'x');
    buffer_free(b);

    char borrowed[] = {'a', 'b', 'c'};
    b = buffer_wrap(borrowed, sizeof(borrowed));
    struct buffer *clone = buffer_clone(b);
    assert(clone && !(clone->flags & BUFFER_FLAG_WRAPPED));
    assert(buffer_write_bytes(b, b->data, 3) == 3);
    assert(buffer_len(b) == 6 && memcmp(b->data, "abcabc", 6) == 0);
    assert(memcmp(borrowed, "abc", 3) == 0);
    buffer_free(b);
    assert(memcmp(clone->data, "abc", 3) == 0);
    buffer_free(clone);
    assert(buffer_wrap(borrowed, (size_t)INT_MAX + 1) == NULL);
    assert(buffer_wrap(NULL, 1) == NULL);
    b = buffer_wrap(NULL, 0);
    clone = buffer_clone(b);
    assert(clone);
    buffer_free(b);
    buffer_free(clone);
    buffer_free(NULL);
}

static void test_vectors(void)
{
    struct vector *v = vector_create(sizeof(int));
    for (int i = 0; i < 100; i++)
        vector_push(v, &i);
    for (int i = 0; i < 30; i++)
        vector_pop(v);
    struct vector *clone = vector_clone(v);
    assert(clone && clone->saves != v->saves);
    for (int i = 70; i < 150; i++)
        vector_push(clone, &i);
    vector_free(clone);
    vector_save(v);
    for (int i = 70; i < 400; i++)
        vector_push(v, &i);
    vector_restore(v);
    assert(vector_count(v) == 70);
    int tail = 70;
    vector_push(v, &tail);
    vector_pop_at(v, 0);
    for (int i = 0; i < 70; i++)
        assert(*(int *)vector_at(v, i) == i + 1);
    int prefix[] = {-3, -2, -1};
    vector_push_multiple_at(v, 0, prefix, 3);
    assert(vector_count(v) == 73);
    assert(*(int *)vector_at(v, 3) == 1);
    assert(*(int *)vector_at(v, 72) == 70);
    vector_pop_at(v, -1);
    vector_pop_at(v, vector_count(v));
    assert(vector_count(v) == 73);
    vector_clear(v);
    vector_pop(v);
    assert(vector_count(v) == 0);
    vector_free(v);

    v = vector_create(sizeof(int));
    for (int i = 0; i < VECTOR_ELEMENT_INCREMENT - 1; i++)
        vector_push(v, &i);
    vector_push(v, vector_at(v, 0));
    assert(*(int *)vector_at(v, VECTOR_ELEMENT_INCREMENT - 1) == 0);
    vector_push_at(v, 0, vector_at(v, 2));
    assert(*(int *)vector_at(v, 0) == 2 && *(int *)vector_at(v, 3) == 2);
    vector_clear(v);
    for (int i = 0; i < 4; i++)
        vector_push(v, &i);
    assert(vector_insert(v, v, 1) == 0);
    int self_inserted[] = {0, 0, 1, 2, 3, 1, 2, 3};
    assert(vector_count(v) == 8 && memcmp(v->data, self_inserted, sizeof(self_inserted)) == 0);
    vector_free(v);

    v = vector_create(sizeof(void *));
    void *ptr = &tail;
    vector_push(v, &ptr);
    assert(vector_peek_ptr_at(v, 0) == ptr);
    assert(vector_peek_ptr_at(v, 1) == NULL);
    vector_free(v);

    struct vector_group *group = vector_group_new(sizeof(int));
    struct vector *a = vector_create(sizeof(int));
    struct vector *empty = vector_create(sizeof(int));
    struct vector *b = vector_create(sizeof(int));
    int first = 1, second = 2;
    vector_push(a, &first);
    vector_push(b, &second);
    vector_group_vector_add(group, a);
    vector_group_vector_add(group, empty);
    vector_group_vector_add(group, b);
    assert(vector_group_set_peek_pointer(group, 0) == 0);
    assert(*(int *)vector_group_peek(group) == 1);
    assert(*(int *)vector_group_peek(group) == 2);
    assert(vector_group_peek(group) == NULL);
    assert(vector_group_peek(group) == NULL);
    assert(vector_group_set_peek_pointer(group, 1) == 0);
    assert(*(int *)vector_group_peek(group) == 2);
    assert(vector_group_set_peek_pointer(group, -1) == -1);
    vector_group_vector_remove(group, b);
    assert(vector_group_elements_count(group) == 1);
    vector_free(group->vectors);
    free(group);
    vector_free(a);
    vector_free(empty);
    vector_free(b);
}

static void test_hex_conversion(void)
{
    char binary[] = {0, 0x7f, (char)0x80, (char)0xff};
    char text[9];
    unsigned char decoded[4];
    bin2hex(binary, sizeof(binary), text);
    assert(strcmp(text, "007F80FF") == 0);
    assert(hex2bin(decoded, (const unsigned char *)text, 4) == 0);
    assert(memcmp(decoded, binary, 4) == 0);
    assert(hex2bin(decoded, (const unsigned char *)"00", 4) == -1);
    assert(hex2bin(decoded, (const unsigned char *)"0z", 1) == -1);
}

int main(void)
{
    test_buffers();
    test_vectors();
    test_hex_conversion();
    puts("core security regressions passed");
    return 0;
}
