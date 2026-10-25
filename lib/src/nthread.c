#include "nthread.h"
#include "vector.h"
#include "magicnet/nthread.h"
#include "magicnet/log.h"
#include <stdio.h>
#include <stdlib.h>
struct magicnet_nthread *nthread = NULL;
static pthread_mutex_t nthread_lifecycle_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t nthread_shutdown_complete = PTHREAD_COND_INITIALIZER;

// fwd declared..
void magicnet_threads_action_free(struct magicnet_nthread_action *action);

int magicnet_threads_nthread_init()
{
    int res = 0;
    nthread = calloc(1, sizeof(struct magicnet_nthread));
    if (!nthread)
    {
        res = -1;
        goto out;
    }

    nthread->threads = vector_create(sizeof(struct magicnet_nthread_thread *));
    if (!nthread->threads)
    {
        res = -1;
        goto out;
    }

    // initialize the mutex
    if (pthread_mutex_init(&nthread->mutex, NULL) != 0)
        res = -1;

out:
    if (res < 0)
    {
        if (nthread && nthread->threads)
        {
            vector_free(nthread->threads);
            nthread->threads = NULL;
        }

        if (nthread)
        {
            free(nthread);
            nthread = NULL;
        }
    }
    return res;
}

int magicnet_thread_new(struct magicnet_nthread_thread **thread_out)
{
    int res = 0;
    struct magicnet_nthread_thread *thread =
        calloc(1, sizeof(struct magicnet_nthread_thread));
    if (!thread)
    {
        res = -1;
        goto out;
    }

    thread->actions = vector_create(sizeof(struct magicnet_nthread_action *));
    if (!thread->actions)
    {
        res = -1;
        goto out;
    }
    // Initialize the mutex
    if (pthread_mutex_init(&thread->thread.mutex, NULL) != 0)
    {
        res = -1;
        goto out;
    }

    // Push to the threads vector.
    pthread_mutex_lock(&nthread->mutex);
    vector_push(nthread->threads, &thread);
    pthread_mutex_unlock(&nthread->mutex);

    if (thread_out)
    {
        *thread_out = thread;
    }
out:
    if (res < 0)
    {
        if (thread && thread->actions)
        {
            vector_free(thread->actions);
            thread->actions = NULL;
        }

        if (thread)
        {
            free(thread);
            thread = NULL;
        }
    }
    return res;
}

int magicnet_threads_begin(int t_threads)
{
    int res = 0;
    for (int i = 0; i < t_threads; i++)
    {
        struct magicnet_nthread_thread *thread = NULL;
        res = magicnet_thread_new(&thread);
        if (res < 0)
        {
            break;
        }

        // let's start the thread
        res = magicnet_nthread_thread_start(thread);
        if (res < 0)
        {
            break;
        }
    }
    return res;
}
int magicnet_threads_init(int t_threads)
{
    int res = 0;
    if (t_threads <= 0)
        return -1;
    pthread_mutex_lock(&nthread_lifecycle_mutex);
    if (nthread)
    {
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return -1;
    }

    // initialize the root structure
    res = magicnet_threads_nthread_init();
    if (res < 0)
    {
        magicnet_log("%s issue initilising the threads\n", __FUNCTION__);
        goto out;
    }

    // We have a thread vector , lets start the threads
    res = magicnet_threads_begin(t_threads);
    if (res < 0)
    {
        magicnet_log("%s problem starting the threads\n", __FUNCTION__);
        goto out;
    }
out:
    pthread_mutex_unlock(&nthread_lifecycle_mutex);
    if (res < 0)
        magicnet_threads_shutdown();
    return res;
}

void magicnet_threads_shutdown(void)
{
    pthread_mutex_lock(&nthread_lifecycle_mutex);
    if (nthread)
    {
        bool called_from_worker = false;
        for (int i = 0; i < vector_count(nthread->threads); i++)
        {
            struct magicnet_nthread_thread *thread = vector_peek_ptr_at(nthread->threads, i);
            if ((thread->flags & MAGICNET_NTHREAD_FLAG_RUNNING) && pthread_equal(thread->thread.id, pthread_self()))
                called_from_worker = true;
        }
        if (called_from_worker || (nthread->shutting_down && pthread_equal(nthread->shutdown_thread, pthread_self())))
        {
            // A worker cannot join itself, and cleanup callbacks may reenter.
            pthread_mutex_unlock(&nthread_lifecycle_mutex);
            return;
        }
    }
    while (nthread && nthread->shutting_down)
        pthread_cond_wait(&nthread_shutdown_complete, &nthread_lifecycle_mutex);
    if (!nthread)
    {
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return;
    }
    struct magicnet_nthread *pool = nthread;
    pool->shutting_down = true;
    pool->shutdown_thread = pthread_self();
    for (int i = 0; i < vector_count(pool->threads); i++)
    {
        struct magicnet_nthread_thread *thread = vector_peek_ptr_at(pool->threads, i);
        pthread_mutex_lock(&thread->thread.mutex);
        thread->flags |= MAGICNET_NTHREAD_FLAG_STOP_REQUESTED;
        pthread_mutex_unlock(&thread->thread.mutex);
    }
    pthread_mutex_unlock(&nthread_lifecycle_mutex);

    for (int i = 0; i < vector_count(pool->threads); i++)
    {
        struct magicnet_nthread_thread *thread = vector_peek_ptr_at(pool->threads, i);
        if (thread->flags & MAGICNET_NTHREAD_FLAG_RUNNING)
            pthread_join(thread->thread.id, NULL);
    }
    for (int i = 0; i < vector_count(pool->threads); i++)
    {
        struct magicnet_nthread_thread *thread = vector_peek_ptr_at(pool->threads, i);
        while (!vector_empty(thread->actions))
            magicnet_threads_action_free(vector_front_ptr_pop(thread->actions));
    }
    pthread_mutex_lock(&nthread_lifecycle_mutex);
    for (int i = 0; i < vector_count(pool->threads); i++)
    {
        struct magicnet_nthread_thread *thread = vector_peek_ptr_at(pool->threads, i);
        vector_free(thread->actions);
        pthread_mutex_destroy(&thread->thread.mutex);
        free(thread);
    }
    nthread = NULL;
    vector_free(pool->threads);
    pthread_mutex_destroy(&pool->mutex);
    free(pool);
    pthread_cond_broadcast(&nthread_shutdown_complete);
    pthread_mutex_unlock(&nthread_lifecycle_mutex);
}

void *magicnet_nthread_thread_pthread_function(void *nthread_ptr)
{
    struct magicnet_nthread_thread *thread = (struct magicnet_nthread_thread *)nthread_ptr;

    while (1)
    {
        pthread_mutex_lock(&thread->thread.mutex);
        bool stopping = thread->flags & MAGICNET_NTHREAD_FLAG_STOP_REQUESTED;
        pthread_mutex_unlock(&thread->thread.mutex);
        if (stopping)
            break;

        int index = 0;
        while (1)
        {
            struct magicnet_nthread_action *action = NULL;

            pthread_mutex_lock(&thread->thread.mutex);
            if (thread->flags & MAGICNET_NTHREAD_FLAG_STOP_REQUESTED)
            {
                pthread_mutex_unlock(&thread->thread.mutex);
                break;
            }
            int count = vector_count(thread->actions);
            if (index >= count)
            {
                pthread_mutex_unlock(&thread->thread.mutex);
                break;
            }

            struct magicnet_nthread_action **action_ptr = vector_at(thread->actions, index);
            if (action_ptr)
            {
                action = *action_ptr;
            }
            pthread_mutex_unlock(&thread->thread.mutex);

            if (!action)
            {
                index++;
                continue;
            }

            // now let's call the poll function of the action
            int res = action->poll(action);
            if (res < 0 || res == MAGICNET_ACTION_POLL_END)
            {
                // This action has completed whatever it wanted to do
                // or an error occured, we are done with it
                pthread_mutex_lock(&thread->thread.mutex);
                if (index < vector_count(thread->actions))
                {
                    vector_pop_at(thread->actions, index);
                }
                pthread_mutex_unlock(&thread->thread.mutex);
                // Free the action
                magicnet_threads_action_free(action);
                continue;
            }

            index++;
        }
        usleep(100);
    }
    return NULL;
}
int magicnet_nthread_thread_start(struct magicnet_nthread_thread *thread)
{
    int res = 0;
    pthread_mutex_lock(&thread->thread.mutex);
    // Are we already running?
    if (thread->flags & MAGICNET_NTHREAD_FLAG_RUNNING)
    {
        // then no need to start again
        res = -1;
        goto out;
    }

    res = pthread_create(&thread->thread.id, NULL,
                         magicnet_nthread_thread_pthread_function, thread);

    if (res != 0)
    {
        res = -1;
        goto out;
    }
    thread->flags |= MAGICNET_NTHREAD_FLAG_RUNNING;
out:
    pthread_mutex_unlock(&thread->thread.mutex);
    return res;
}
struct magicnet_nthread_action *magicnet_threads_action_new(MAGICNET_NTHREAD_POLL_FUNCTION poll_function, void *private_data, MAGICNET_NTHREAD_FREE_PRIVATE_FUNCTION free_private)
{
    struct magicnet_nthread_action *action = calloc(1, sizeof(struct magicnet_nthread_action));
    if (!action)
    {
        return NULL;
    }

    action->poll = poll_function;
    action->private = private_data;
    action->free_private = free_private;

    return action;
}

void magicnet_threads_action_free(struct magicnet_nthread_action *action)
{
    // Let's free the action data
    if (action->free_private)
    {
        action->free_private(action, action->private);
    }

    // now ourselves
    free(action);
}

int _magicnet_threads_push_action_to_thread(struct magicnet_nthread_thread *thread, struct magicnet_nthread_action *action)
{
    int res = 0;
    vector_push(thread->actions, &action);
    return res;
}

int magicnet_threads_push_action_to_thread(struct magicnet_nthread_thread *thread, struct magicnet_nthread_action *action)
{
    int res = 0;
    if (!thread || !action || !action->poll)
        return -1;
    pthread_mutex_lock(&nthread_lifecycle_mutex);
    if (!nthread || nthread->shutting_down)
    {
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return -1;
    }
    bool registered = false;
    for (int i = 0; i < vector_count(nthread->threads); i++)
    {
        if (vector_peek_ptr_at(nthread->threads, i) == thread)
            registered = true;
    }
    if (!registered)
    {
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return -1;
    }
    pthread_mutex_lock(&thread->thread.mutex);
    res = _magicnet_threads_push_action_to_thread(thread, action);
    pthread_mutex_unlock(&thread->thread.mutex);
    pthread_mutex_unlock(&nthread_lifecycle_mutex);
    return res;
}

struct magicnet_nthread_thread *_magicnet_threads_next_thread_for_push()
{
    struct magicnet_nthread_thread *thread = NULL;

    if (!nthread)
        return NULL;
    size_t count = vector_count(nthread->threads);
    if (count == 0)
    {
        return NULL;
    }

    size_t index = nthread->next_thread_index_push;
    if (index >= count)
        index = 0;
    nthread->next_thread_index_push = (index + 1) % count;

    thread = (struct magicnet_nthread_thread *)vector_peek_ptr_at(nthread->threads, index);
    if (!thread)
    {
        // Not found? alright lets just get index zero
        thread = vector_peek_ptr_at(nthread->threads, 0);
        // reset the next pointer too, to index 1 since we just took zero.
        nthread->next_thread_index_push = 1;
    }

    return thread;
}
struct magicnet_nthread_thread *magicnet_threads_next_thread_for_push()
{
    struct magicnet_nthread_thread *thread = NULL;
    pthread_mutex_lock(&nthread_lifecycle_mutex);
    if (!nthread || nthread->shutting_down)
    {
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return NULL;
    }
    pthread_mutex_lock(&nthread->mutex);
    thread = _magicnet_threads_next_thread_for_push();
    pthread_mutex_unlock(&nthread->mutex);
    pthread_mutex_unlock(&nthread_lifecycle_mutex);
    return thread;
}

int magicnet_threads_push_action(struct magicnet_nthread_action *action)
{
    int res = 0;
    if (!action || !action->poll)
        return -1;
    pthread_mutex_lock(&nthread_lifecycle_mutex);
    if (!nthread || nthread->shutting_down)
    {
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return -1;
    }
    pthread_mutex_lock(&nthread->mutex);
    struct magicnet_nthread_thread *thread = _magicnet_threads_next_thread_for_push();
    if (!thread)
    {
        pthread_mutex_unlock(&nthread->mutex);
        pthread_mutex_unlock(&nthread_lifecycle_mutex);
        return -1;
    }

    // The root mutex protects the thread list, while the selected worker's
    // mutex protects its action vector against polling and other producers.
    pthread_mutex_lock(&thread->thread.mutex);
    res = _magicnet_threads_push_action_to_thread(thread, action);
    pthread_mutex_unlock(&thread->thread.mutex);
    pthread_mutex_unlock(&nthread->mutex);
    pthread_mutex_unlock(&nthread_lifecycle_mutex);

    return res;
}
