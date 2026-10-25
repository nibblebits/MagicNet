
#include "vector.h"
#include <memory.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <limits.h>

static bool vector_in_bounds_for_at(struct vector *vector, int index)
{
    return (index >= 0 && index < vector->rindex);
}

static bool vector_in_bounds_for_pop(struct vector *vector, int index)
{
    return (index >= 0 && index < vector->mindex);
}

static void vector_assert_bounds_for_pop(struct vector *vector, int index)
{
    assert(vector_in_bounds_for_pop(vector, index));
}

struct vector *vector_create_no_saves(size_t esize)
{
    if (!esize || esize > SIZE_MAX / VECTOR_ELEMENT_INCREMENT)
        return NULL;
    struct vector *vector = calloc(sizeof(struct vector), 1);
    if (!vector)
        return NULL;
    vector->data = malloc(esize * VECTOR_ELEMENT_INCREMENT);
    if (!vector->data)
    {
        free(vector);
        return NULL;
    }
    vector->mindex = VECTOR_ELEMENT_INCREMENT;
    vector->rindex = 0;
    vector->pindex = 0;
    vector->esize = esize;
    vector->count = 0;
    return vector;
}

size_t vector_total_size(struct vector *vector)
{
    return vector->count * vector->esize;
}

size_t vector_element_size(struct vector *vector)
{
    return vector->esize;
}

struct vector *vector_clone(struct vector *vector)
{
    if (!vector || vector->mindex <= 0 || !vector->esize ||
        vector->esize > SIZE_MAX / (size_t)vector->mindex)
        return NULL;
    void *new_data_address = calloc(vector->esize, vector->mindex);
    if (!new_data_address)
        return NULL;
    struct vector *new_vec = calloc(sizeof(struct vector), 1);
    if (!new_vec)
    {
        free(new_data_address);
        return NULL;
    }
    memcpy(new_data_address, vector->data, vector_total_size(vector));
    memcpy(new_vec, vector, sizeof(struct vector));
    new_vec->data = new_data_address;
    // Saved cursors belong to the original vector and must not be shared.
    new_vec->saves = vector->saves ? vector_create_no_saves(sizeof(struct vector)) : NULL;
    if (vector->saves && !new_vec->saves)
    {
        free(new_data_address);
        free(new_vec);
        return NULL;
    }
    return new_vec;
}

struct vector *vector_create(size_t esize)
{
    struct vector *vec = vector_create_no_saves(esize);
    if (!vec)
        return NULL;
    vec->saves = vector_create_no_saves(sizeof(struct vector));
    if (!vec->saves)
    {
        vector_free(vec);
        return NULL;
    }
    return vec;
}

void vector_free(struct vector *vector)
{
    if (!vector)
        return;
    free(vector->data);
    if (vector->saves)
    {
        vector_free(vector->saves);
    }
    free(vector);
}

int vector_current_index(struct vector *vector)
{
    return vector->rindex;
}

void vector_resize_for_index(struct vector *vector, int start_index, int total_elements)
{
    // This legacy void API cannot report allocation failure. Stop before a
    // failed/overflowed allocation could turn the next write into corruption.
    if (start_index < 0 || total_elements < 0 ||
        start_index > INT_MAX - total_elements - VECTOR_ELEMENT_INCREMENT)
        abort();
    if (start_index + total_elements < vector->mindex)
    {
        // Nothing to resize
        return;
    }

    size_t capacity = start_index + total_elements + VECTOR_ELEMENT_INCREMENT;
    if (vector->esize > SIZE_MAX / capacity)
        abort();
    void *data = realloc(vector->data, capacity * vector->esize);
    if (!data)
        abort();
    vector->data = data;
    vector->mindex = start_index + total_elements + VECTOR_ELEMENT_INCREMENT;
}

void vector_resize_for(struct vector *vector, int total_elements)
{
    vector_resize_for_index(vector, vector->rindex, total_elements);
}

void vector_resize(struct vector *vector)
{
    // Zero elements as we want to see if we have already overflowed the index
    vector_resize_for(vector, 0);
}

/**
 * We do not check for overflow because some functions
 * use it to predict future addressing.
 */
void *vector_at(struct vector *vector, int index)
{
    return vector->data + (index * vector->esize);
}

void *vector_at_ptr(struct vector *vector, int index)
{
    void **ptr = vector_at(vector, index);
    if (!ptr)
    {
        return NULL;
    }

    return *ptr;
}

void vector_set_peek_pointer(struct vector *vector, int index)
{
    vector->pindex = index;
}

void vector_set_peek_pointer_end(struct vector *vector)
{
    vector_set_peek_pointer(vector, vector->rindex - 1);
}

void *vector_peek_at(struct vector *vector, int index)
{
    if (!vector_in_bounds_for_at(vector, index))
    {
        return NULL;
    }

    void *ptr = vector_at(vector, index);
    return ptr;
}

void *vector_peek_no_increment(struct vector *vector)
{
    if (!vector_in_bounds_for_at(vector, vector->pindex))
    {
        return NULL;
    }

    void *ptr = vector_at(vector, vector->pindex);
    return ptr;
}

void vector_peek_back(struct vector *vector)
{
    vector->pindex--;
}

void *vector_peek(struct vector *vector)
{
    void *ptr = vector_peek_no_increment(vector);
    if (!ptr)
    {
        return NULL;
    }

    if (vector->flags & VECTOR_FLAG_PEEK_DECREMENT)
        vector->pindex--;
    else
        vector->pindex++;

    return ptr;
}

void vector_set_flag(struct vector *vector, int flag)
{
    vector->flags |= flag;
}

void vector_unset_flag(struct vector *vector, int flag)
{
    vector->flags &= ~flag;
}

void *vector_peek_ptr(struct vector *vector)
{
    void **ptr = vector_peek(vector);
    if (!ptr)
    {
        return NULL;
    }

    return *ptr;
}

void *vector_peek_ptr_at(struct vector *vector, int index)
{
    if (index < 0 || index >= vector->count)
    {
        return NULL;
    }

    void **ptr = vector_at(vector, index);
    if (!ptr)
    {
        return NULL;
    }

    return *ptr;
}

void *vector_back_ptr(struct vector *vector)
{
    void **ptr = vector_back(vector);
    if (!ptr)
    {
        return NULL;
    }

    return *ptr;
}

void vector_save(struct vector *vector)
{
    // Let's save the state of this vector to its self
    struct vector tmp_vec = *vector;
    // We not allowed to modify the saves so set it to NULL
    // when we push it to the save stack.
    tmp_vec.saves = NULL;
    vector_push(vector->saves, &tmp_vec);
}

void vector_restore(struct vector *vector)
{
    if (!vector->saves || vector_empty(vector->saves))
        return;
    struct vector save_vec = *((struct vector *)(vector_back(vector->saves)));
    save_vec.saves = vector->saves;
    // A push since vector_save may have reallocated the backing storage.
    save_vec.data = vector->data;
    save_vec.mindex = vector->mindex;
    *vector = save_vec;
    vector_pop(vector->saves);
}

void vector_save_purge(struct vector *vector)
{
    vector_pop(vector->saves);
}

void vector_pop_last_peek(struct vector *vector)
{
    assert(vector->pindex >= 1);
    vector_pop_at(vector, vector->pindex - 1);
    vector->pindex--;
}

static void *vector_snapshot_alias(struct vector *vector, void *source, size_t bytes)
{
    if (!bytes || (uintptr_t)source < (uintptr_t)vector->data ||
        (uintptr_t)source - (uintptr_t)vector->data >= (size_t)vector->mindex * vector->esize)
        return NULL;
    size_t offset = (uintptr_t)source - (uintptr_t)vector->data;
    size_t used = (size_t)vector->count * vector->esize;
    if (offset > used || bytes > used - offset)
        abort();
    void *copy = malloc(bytes);
    if (!copy)
        abort();
    memcpy(copy, source, bytes);
    return copy;
}

void vector_push(struct vector *vector, void *elem)
{
    void *copy = vector_snapshot_alias(vector, elem, vector->esize);
    if (copy)
        elem = copy;
    vector_resize_for(vector, 1);
    void *ptr = vector_at(vector, vector->rindex);
    memcpy(ptr, elem, vector->esize);
    free(copy);

    vector->rindex++;
    vector->count++;

    if (vector->rindex >= vector->mindex)
    {
        vector_resize(vector);
    }
}

int vector_fread(struct vector *vector, int amount, FILE *fp)
{
    if (!vector || !fp || amount < 0)
        return -1;
    void *element = malloc(vector->esize);
    if (!element)
        return -1;
    for (int i = 0; i < amount; i++)
    {
        if (fread(element, vector->esize, 1, fp) != 1)
            break;
        vector_push(vector, element);
    }
    free(element);
    return ferror(fp) ? -1 : 0;
}

const char *vector_string(struct vector *vec)
{
    return vec->data;
}

void *vector_data_end(struct vector *vector)
{
    return vector->data + vector->rindex * vector->esize;
}

size_t vector_elements_left(struct vector *vector, int index)
{
    return vector->count - index;
}

int vector_elements_until_end(struct vector *vector, int index)
{
    return vector->count - index;
}

void vector_shift_right_in_bounds_no_increment(struct vector *vector, int index, int amount)
{
    if (index < 0 || index > vector->count || amount < 0)
        return;
    vector_resize_for_index(vector, vector->count, amount);
    int eindex = (index + amount);
    size_t bytes_to_move = vector_elements_until_end(vector, index) * vector->esize;
    memmove(vector_at(vector, eindex), vector_at(vector, index), bytes_to_move);
    memset(vector_at(vector, index), 0x00, amount * vector->esize);
}

void vector_shift_right_in_bounds(struct vector *vector, int index, int amount)
{
    if (index < 0 || index > vector->count || amount < 0)
        return;
    vector_shift_right_in_bounds_no_increment(vector, index, amount);
    vector->rindex += amount;
    vector->count += amount;
}

void vector_stretch(struct vector *vector, int index)
{
    if (index < vector->rindex)
        return;

    vector_resize_for_index(vector, index, 0);
    memset(vector_at(vector, vector->count), 0, (size_t)(index - vector->count) * vector->esize);
    vector->count = index;
    vector->rindex = index;
}

int vector_pop_value(struct vector *vector, void *val)
{
    size_t size = vector->esize;
    int index = 0;
    for (size_t i = 0; i < vector->count; i++)
    {
        void *ptr = vector_at(vector, i);
        if (memcmp(ptr, val, size) == 0)
        {
            vector_pop_at(vector, i);
            break;
        }
        index++;
    }
    return index;
}

int vector_pop_ptr_value(struct vector *vector, void *val)
{
    int old_pp = vector->pindex;
    vector_set_peek_pointer(vector, 0);
    void *ptr = vector_peek_ptr(vector);
    int index = 0;
    while (ptr)
    {
        if (ptr == val)
        {
            vector_pop_at(vector, index);
            break;
        }
        ptr = vector_peek_ptr(vector);
        index++;
    }

    vector_set_peek_pointer(vector, old_pp);
    return index;
}

int vector_pop_at_data_address(struct vector *vector, void *address)
{
    int index = (address - vector->data) / vector->esize;
    vector_pop_at(vector, index);
    return index;
}

void vector_shift_right(struct vector *vector, int index, int amount)
{
    if (index < 0 || amount < 0 || index > INT_MAX - amount)
        return;
    if (index < vector->rindex)
    {
        vector_shift_right_in_bounds(vector, index, amount);
        return;
    }

    // We don't need to shift anything because we are out of bounds
    // lets stretch the vector up to index+amount
    vector_stretch(vector, index + amount);
}

void vector_pop_at(struct vector *vector, int index)
{
    if (!vector_in_bounds_for_at(vector, index))
        return;
    void *dst_pos = vector_at(vector, index);
    void *next_element_pos = dst_pos + vector->esize;
    void *end_pos = vector_data_end(vector);
    size_t total = (size_t)end_pos - (size_t)next_element_pos;
    memmove(dst_pos, next_element_pos, total);
    vector->count -= 1;
    vector->rindex -= 1;
}

void vector_peek_pop(struct vector *vector)
{
    // Popping at a peek is an akward one
    // we will need to shift all the elements to the left, annoying...
    // This will also invalidate any pointers pointing directly to the vector data
    vector_pop_at(vector, vector->pindex);
}

void vector_push_multiple_at(struct vector *vector, int dst_index, void *ptr, int total)
{
    if (dst_index < 0 || total < 0 || dst_index > INT_MAX - total || (total && !ptr))
        return;
    if ((size_t)total > SIZE_MAX / vector->esize)
        abort();
    size_t total_bytes = total * vector->esize;
    void *copy = vector_snapshot_alias(vector, ptr, total_bytes);
    if (copy)
        ptr = copy;
    vector_shift_right(vector, dst_index, total);
    void *dst_ptr = vector_at(vector, dst_index);
    if (total_bytes)
        memcpy(dst_ptr, ptr, total_bytes);
    free(copy);
}

void vector_push_at(struct vector *vector, int index, void *ptr)
{
    if (index < 0 || index == INT_MAX || !ptr)
        return;
    void *copy = vector_snapshot_alias(vector, ptr, vector->esize);
    if (copy)
        ptr = copy;
    vector_shift_right(vector, index, 1);

    void *data_ptr = vector_at(vector, index);
    memcpy(data_ptr, ptr, vector->esize);
    free(copy);
}

int vector_insert(struct vector *vector_dst, struct vector *vector_src, int dst_index)
{
    if (vector_dst->esize != vector_src->esize)
    {
        return -1;
    }

    vector_push_multiple_at(vector_dst, dst_index, vector_at(vector_src, 0), vector_count(vector_src));

    return 0;
}

void vector_pop(struct vector *vector)
{
    if (!vector || vector->count == 0)
        return;

    // Popping from the vector will just decrement the index, no need to free memory
    // the next push will overwrite it.
    vector->rindex -= 1;
    vector->count -= 1;

    vector_assert_bounds_for_pop(vector, vector->rindex);
}

void *vector_data_ptr(struct vector *vector)
{
    return vector->data;
}

bool vector_empty(struct vector *vector)
{
    return vector_count(vector) == 0;
}

void vector_clear(struct vector *vector)
{
    while (vector_count(vector))
    {
        vector_pop(vector);
    }
}

void * vector_front_or_null(struct vector* vector)
{
    if (!vector_in_bounds_for_at(vector, 0))
    {
        return NULL;
    }

    return vector_at(vector, 0);
}

void* vector_front_ptr_or_null(struct vector* vector)
{
    void** vec_elem_ptr = vector_front_or_null(vector);
    if (!vec_elem_ptr ) return NULL;

    return *vec_elem_ptr;
}

void* vector_front_ptr_pop(struct vector* vector)
{
    if (vector_count(vector) == 0)
        return NULL;
        
    void* ptr_val = vector_front_ptr_or_null(vector);
    vector_pop_at(vector, 0);
    return ptr_val;
}

void *vector_back_or_null(struct vector *vector)
{
    // We can't go back or we will access an invalid element
    // out of bounds...
    if (!vector_in_bounds_for_at(vector, vector->rindex - 1))
    {
        return NULL;
    }

    return vector_at(vector, vector->rindex - 1);
}

void *vector_back_ptr_or_null(struct vector *vector)
{
    void **ptr = vector_back_or_null(vector);
    if (ptr)
    {
        return *ptr;
    }

    return NULL;
}

void *vector_back(struct vector *vector)
{
    vector_assert_bounds_for_pop(vector, vector->rindex - 1);

    return vector_at(vector, vector->rindex - 1);
}

int vector_count(struct vector *vector)
{
    return vector->count;
}

bool vector_exists(struct vector *vector, void *data)
{
    size_t size = vector->esize;
    for (size_t i = 0; i < vector->count; i++)
    {
        void *element_data = vector_at(vector, i);
        if (memcmp(element_data, data, size) == 0)
        {
            return true;
        }
    }

    return false;
}

size_t vector_group_elements_count(struct vector_group* group_vec)
{
    size_t t_elems = 0;
    for (size_t i = 0; i < group_vec->vectors->count; i++)
    {
        struct vector* subvector = vector_at_ptr(group_vec->vectors, i);
        if (subvector)
        {
            t_elems += vector_count(subvector);
        }
    }

    return t_elems;
}

struct vector_group *vector_group_new(size_t e_size)
{
    int res = 0;
    struct vector_group *group = calloc(1, sizeof(struct vector_group));
    if (!group)
    {
        goto out;
    }

    group->pindex = 0;
    group->pvindex = 0;
    group->esize = e_size;
    group->vectors = vector_create(sizeof(struct vector *));
    if (!group->vectors)
    {
        res = -1;
        goto out;
    }

out:
    if (res < 0)
    {

        if (group && group->vectors)
        {
            vector_free(group->vectors);
            group->vectors = NULL;
        }

        if (group)
        {
            free(group);
            group = NULL;
        }
    }
    return group;
}

// TODO: TEST ALL OF THIS GROUP VECTOR FUNCTIONALITY AFTER COMPILE ERRORS SOLVED
int vector_group_vector_add(struct vector_group *vector_group, struct vector *vector)
{
    int res = 0;
    if (vector_group->esize != vector->esize)
    {
        res = -1;
        goto out;
    }

    // Push the vector to the groups.
    vector_push(vector_group->vectors, &vector);
    // The vector has been added to the vector group..
out:
    return res;
}

int vector_group_vector_remove(struct vector_group *vector_group, struct vector *vector)
{
    return vector_pop_ptr_value(vector_group->vectors, vector);
}

void *vector_group_peek(struct vector_group *vector_group)
{
    while (vector_group->pvector)
    {
        void *data = vector_peek_at(vector_group->pvector, vector_group->pindex);
        if (data)
        {
            vector_group->pindex++;
            return data;
        }
        vector_group->pvindex++;
        vector_group->pindex = 0;
        vector_group->pvector = vector_peek_ptr_at(vector_group->vectors, vector_group->pvindex);
    }
    return NULL;
}

void *vector_group_peek_ptr(struct vector_group *vector_group)
{
    void** ptr = vector_group_peek(vector_group);
    if (!ptr)
    {
        return NULL;
    }
    return *ptr;
}

int vector_group_vector_for_index(struct vector_group *vector_group, int index, struct vector **vector_out, int* rel_index_out)
{
    if (index < 0 || !vector_out)
        return -1;
    int res = -1;
    int total_vec_elem_count_current = 0;
    struct vector *vec_chosen = NULL;
    int rel_index = 0;
    // We have to loop through the entire vectors array until we find the vector
    // for the given element index
    vector_set_peek_pointer(vector_group->vectors, 0);
    struct vector *vector = vector_peek_ptr(vector_group->vectors);
    while (vector)
    {
        if (vector)
        {
            int vec_t_elem = vector_count(vector);
            // Local index within the vector
            int lindex = index - total_vec_elem_count_current;
            if (lindex < vec_t_elem)
            {
                // The index is within bounds this is the correct vector
                vec_chosen = vector;
                rel_index = lindex;
                vector_group->pvindex = vector_group->vectors->pindex - 1;
                res = 0;
                break;
            }
            total_vec_elem_count_current += vec_t_elem;
        }
        vector = vector_peek_ptr(vector_group->vectors);
    }

    *vector_out = vec_chosen;
    if (rel_index_out)
    {
        *rel_index_out = rel_index;
    }
    return res;
}
/**
 * Sets the peek pointer
 * \param index The index if we assumed all vectors are a continuous group
 */
int vector_group_set_peek_pointer(struct vector_group *vector_group, int index)
{
    int res = 0;
    if (vector_count(vector_group->vectors) == 0)
    {
        return -1;
    }

    res = vector_group_vector_for_index(vector_group, index, &vector_group->pvector, &vector_group->pindex);
    if (res < 0)
    {
        return res;
    }

    return 0;
}
