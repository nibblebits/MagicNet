#include <time.h>
#include <semaphore.h>
#include <signal.h>
#include <errno.h>
#include <memory.h>
#include <string.h>
#include <limits.h>
#include <stdatomic.h>

#include "magicnet.h"
#include "signaling.h"
#include "log.h"

struct magicnet_signal signals[MAGICNET_MAX_SIGNALING_SIGNALS] = {0};
pthread_rwlock_t signal_lock;
static atomic_bool signals_closing;

static void magicnet_signal_posted_data_free(struct magicnet_posted_data *data)
{
    if (data->flags & MAGICNET_SIGNAL_FLAG_CLONE_DATA_ON_POST)
        free(data->data);
    else if (data->cleanup)
        data->cleanup(data->data);
    free(data);
}

int magicnet_signals_init()
{
    atomic_store(&signals_closing, false);
    int res = 0;
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS; i++)
    {
        memset(&signals[i], 0, sizeof(signals[i]));
        signals[i].data_vec = vector_create(sizeof(struct magicnet_posted_data*));
        if (pthread_rwlock_init(&signals[i].signal_lock, NULL) != 0)
        {
            magicnet_error("%s failed to initialize signal lock\n", __FUNCTION__);
            res = -1;
            goto out;
        }
        if (sem_init(&signals[i].sem, 0, 0) != 0)
        {
            magicnet_error("%s failed to initialize wait for response client semaphore\n", __FUNCTION__);
            res = -1;
            goto out;
        }
        // Each slot owns a distinct residue, so generations cannot collide
        // with another active slot, even after repeated recycling.
        signals[i].id = (rand() % (INT_MAX / MAGICNET_MAX_SIGNALING_SIGNALS)) * MAGICNET_MAX_SIGNALING_SIGNALS + i;
        signals[i].index = i;
        signals[i].free = true;
    }

out:
    return res;
}

// TODO optimize this function we are reusing a lot of the same code here...
// sub functions can be made. Similar code is written throughout this file in regards to freeing.
void magicnet_signal_free(struct magicnet_signal *signal)
{
    sem_destroy(&signal->sem);
    pthread_rwlock_destroy(&signal->signal_lock);
    vector_set_peek_pointer(signal->data_vec, 0);

    struct magicnet_posted_data *data_ptr = vector_peek_ptr(signal->data_vec);
    while (data_ptr)
    {
        magicnet_signal_posted_data_free(data_ptr);
        data_ptr = vector_peek_ptr(signal->data_vec);
    }
    vector_free(signal->data_vec);
}

void magicnet_signals_release_all()
{
    atomic_store(&signals_closing, true);
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS; i++)
    {
        pthread_rwlock_wrlock(&signals[i].signal_lock);
        // Cancel outstanding operations without freeing payloads that a caller
        // may still be using. Their owning operation releases each slot.
        signals[i].cancelled = true;
        for (unsigned int j = 0; j < signals[i].waiters; j++)
            sem_post(&signals[i].sem);
        pthread_rwlock_unlock(&signals[i].signal_lock);
    }
}

void magicnet_signals_free()
{
    atomic_store(&signals_closing, true);
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS; i++)
    {
        magicnet_signal_free(&signals[i]);
    }
}

struct magicnet_signal *magicnet_signal_find_free(const char *signal_type)
{
    if (atomic_load(&signals_closing) || !signal_type || !*signal_type || strnlen(signal_type, MAGICNET_MAX_SIGNAL_TYPE_NAME) >= MAGICNET_MAX_SIGNAL_TYPE_NAME)
        return NULL;
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS; i++)
    {
        pthread_rwlock_wrlock(&signals[i].signal_lock);
        if (atomic_load(&signals_closing))
        {
            pthread_rwlock_unlock(&signals[i].signal_lock);
            return NULL;
        }
        if (signals[i].free && signals[i].waiters == 0)
        {
            // Drain notifications belonging to the previous use of this slot.
            while (sem_trywait(&signals[i].sem) == 0 || errno == EINTR)
                ;
            strncpy(signals[i].signal_type, signal_type, sizeof(signals[i].signal_type) - 1);
            signals[i].signal_type[sizeof(signals[i].signal_type) - 1] = '\0';
            signals[i].free = false;
            signals[i].cancelled = false;
            pthread_rwlock_unlock(&signals[i].signal_lock);
            return &signals[i];
        }
        pthread_rwlock_unlock(&signals[i].signal_lock);
    }

    return NULL;
}

int magicnet_signal_wait_timed(struct magicnet_signal *signal, int seconds, void **data_out)
{
    int res = -1;
    char signal_type[MAGICNET_MAX_SIGNAL_TYPE_NAME];
    int signal_id = -1;

    // There is a possibility the signal would be recycled even though we are waiting, for this reason
    // we will store the current signal type and ID. If they differ when returning from the semaphore we know
    // that theirs been a problem
    if (data_out)
        *data_out = NULL;
    if (!signal || seconds < 0)
        return -1;

    pthread_rwlock_wrlock(&signal->signal_lock);
    if (atomic_load(&signals_closing) || signal->free || signal->cancelled)
    {
        pthread_rwlock_unlock(&signal->signal_lock);
        return -1;
    }
    memcpy(signal_type, signal->signal_type, sizeof(signal_type));
    signal_id = signal->id;
    signal->waiters++;
    pthread_rwlock_unlock(&signal->signal_lock);

    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == -1)
    {
        /* handle error */
        goto done_waiting;
    }

    ts.tv_sec += seconds;
    int s = 0;
    while ((s = sem_timedwait(&signal->sem, &ts)) != 0 && (s == EINTR || (s == -1 && errno == EINTR)))
        continue;

    pthread_rwlock_wrlock(&signal->signal_lock);
    signal->waiters--;
    if (s != 0 || signal->free || signal->cancelled || signal_id != signal->id || strncmp(signal_type, signal->signal_type, sizeof(signal_type)) != 0)
    {
        res = -1;
        magicnet_log("%s signal id or type does not match something must have changed while we was waiting on the semaphore\n", __FUNCTION__);
        pthread_rwlock_unlock(&signal->signal_lock);
        goto out;
    }
    if (data_out)
    {
        *data_out = NULL;
        struct magicnet_posted_data* data = vector_back_ptr_or_null(signal->data_vec);
        if (data)
        {
            *data_out = data->data;
            // A non-cloned owned payload now belongs to the waiting caller.
            if (data->cleanup)
            {
                data->cleanup = NULL;
                data->data = NULL;
            }
        }
    }
    pthread_rwlock_unlock(&signal->signal_lock);

    if (s == 0)
    {
        res = 0;
        goto out;
    }

out:
    return res;

done_waiting:
    pthread_rwlock_wrlock(&signal->signal_lock);
    signal->waiters--;
    pthread_rwlock_unlock(&signal->signal_lock);
    return -1;
}

struct magicnet_signal *magicnet_signal_get_by_id_and_type(const char *signal_type, int id)
{
    struct magicnet_signal *signal = NULL;
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS; i++)
    {
        pthread_rwlock_rdlock(&signals[i].signal_lock);
        if (!signals[i].free && !signals[i].cancelled && signals[i].id == id &&
            strncmp(signals[i].signal_type, signal_type, sizeof(signals[i].signal_type)) == 0)
        {
            // Match found.
            signal = &signals[i];
        }
        pthread_rwlock_unlock(&signals[i].signal_lock);
    }

    return signal;
}

int magicnet_signal_post(struct magicnet_signal *signal, void *data, size_t size, int flags)
{
    int res = 0;
    void *data_clone = NULL;
    void *data_to_post = data;
    struct magicnet_posted_data *posted_data = NULL;
    if (!signal)
        return -1;
    if (data && flags & MAGICNET_SIGNAL_FLAG_CLONE_DATA_ON_POST)
    {
        data_clone = malloc(size);
        if (!data_clone)
            return -1;
        memcpy(data_clone, data, size);
        data_to_post = data_clone;
    }

    pthread_rwlock_wrlock(&signal->signal_lock);
    if (signal->free || signal->cancelled || vector_count(signal->data_vec) >= MAGICNET_MAX_AWAITING_PACKETS)
    {
        res = MAGICNET_ERROR_DATA_NO_LONGER_AVAILABLE;
        goto out;
    }
    if (data)
    {
        // Push the posted data.
        posted_data = calloc(1, sizeof(struct magicnet_posted_data));
        if (!posted_data)
        {
            res = -1;
            goto out;
        }
        // Setup the posted data object.
        posted_data->flags = flags;
        posted_data->size = size;
        posted_data->data = data_to_post;
        vector_push(signal->data_vec, &posted_data);
    }

    if (sem_post(&signal->sem) != 0)
    {
        magicnet_error("%s post problem\n", __FUNCTION__);
        if (posted_data)
            vector_pop(signal->data_vec);
        res = -1;
        goto out;
    }

out:
    pthread_rwlock_unlock(&signal->signal_lock);

    if (res < 0)
    {
        if (data_clone)
        {
            free(data_clone);
        }
        if (posted_data)
        {
            free(posted_data);
        }
    }
    return res;
}

static int magicnet_signal_post_for_signal_with_cleanup(int signal_id, const char *signal_type, void *data, size_t size, int flags, void (*cleanup)(void *))
{
    int res = 0;
    void *data_clone = NULL;
    void *data_to_push = data;
    struct magicnet_posted_data *posted_data = NULL;
    struct magicnet_signal *signal = magicnet_signal_get_by_id_and_type(signal_type, signal_id);
    if (!signal)
    {
        res = MAGICNET_ERROR_NOT_FOUND;
        goto out;
    }

    if (data && flags & MAGICNET_SIGNAL_FLAG_CLONE_DATA_ON_POST)
    {
        data_clone = malloc(size);
        if (!data_clone)
            return -1;
        memcpy(data_clone, data, size);
        data_to_push = data_clone;
    }

    pthread_rwlock_wrlock(&signal->signal_lock);
    // It is possible with the miliseconds that have passed the signal was reused...
    // Due to this being the case we will ensure it is the same signal type.. If it is then it is expecting the same data
    // therefore it is still valid
    if (signal->free || signal->cancelled || signal->id != signal_id || strncmp(signal->signal_type, signal_type, sizeof(signal->signal_type)) != 0 || vector_count(signal->data_vec) >= MAGICNET_MAX_AWAITING_PACKETS)
    {
        res = MAGICNET_ERROR_DATA_NO_LONGER_AVAILABLE;
        pthread_rwlock_unlock(&signal->signal_lock);
        goto out;
    }

    if (data_to_push)
    {
        // Push the posted data.
        posted_data = calloc(1, sizeof(struct magicnet_posted_data));
        if (!posted_data)
        {
            res = -1;
            pthread_rwlock_unlock(&signal->signal_lock);
            goto out;
        }
        // Setup the posted data object.
        posted_data->flags = flags;
        posted_data->size = size;
        posted_data->data = data_to_push;
        posted_data->cleanup = cleanup;
        vector_push(signal->data_vec, &posted_data);
    }

    if (sem_post(&signal->sem) != 0)
    {
        magicnet_error("%s post problem\n", __FUNCTION__);
        if (posted_data)
            vector_pop(signal->data_vec);
        pthread_rwlock_unlock(&signal->signal_lock);
        res = -1;
        goto out;
    }

    pthread_rwlock_unlock(&signal->signal_lock);

out:
    if (res < 0)
    {
        if (data_clone)
        {
            free(data_clone);
        }

        if (posted_data)
        {
            free(posted_data);
        }
    }
    return res;

}

int magicnet_signal_post_for_signal(int signal_id, const char *signal_type, void *data, size_t size, int flags)
{
    return magicnet_signal_post_for_signal_with_cleanup(signal_id, signal_type, data, size, flags, NULL);
}

bool magicnet_signal_desc_valid(struct magicnet_signal_desc* signal_desc)
{
    return signal_desc->signal_type[0] != 0x00;
}

int magicnet_signal_post_for_signal_desc(struct magicnet_signal_desc* signal_desc, void* data, size_t size, int flags)
{
    return magicnet_signal_post_for_signal(signal_desc->id, signal_desc->signal_type, data, size, flags);
}

int magicnet_signal_post_for_signal_desc_owned(struct magicnet_signal_desc *signal_desc, void *data, size_t size, void (*cleanup)(void *))
{
    if (!signal_desc || !cleanup)
        return -1;
    return magicnet_signal_post_for_signal_with_cleanup(signal_desc->id, signal_desc->signal_type, data, size, 0, cleanup);
}

void magicnet_signal_release(struct magicnet_signal *signal)
{
    if (!signal)
        return;
    pthread_rwlock_wrlock(&signal->signal_lock);
    if (signal->free)
    {
        pthread_rwlock_unlock(&signal->signal_lock);
        return;
    }
    signal->free = true;
    vector_set_peek_pointer(signal->data_vec, 0);
    struct magicnet_posted_data *posted_data = vector_peek_ptr(signal->data_vec);
    while (posted_data)
    {
        // Free the data pointer if it was cloned.
        magicnet_signal_posted_data_free(posted_data);
        posted_data = vector_peek_ptr(signal->data_vec);
    }

    vector_clear(signal->data_vec);
    memset(signal->signal_type, 0, sizeof(signal->signal_type));
    // Advance the generation instead of risking immediate random ID reuse.
    if (signal->id > INT_MAX - MAGICNET_MAX_SIGNALING_SIGNALS)
        signal->id = signal->index;
    else
        signal->id += MAGICNET_MAX_SIGNALING_SIGNALS;
    // Wake cancelled waiters; find_free drains these tokens before recycling.
    for (unsigned int i = 0; i < signal->waiters; i++)
    {
        sem_post(&signal->sem);
    }
    pthread_rwlock_unlock(&signal->signal_lock);
}
