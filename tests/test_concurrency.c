#include <assert.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "concurrency_compat.h"
#include "signaling.h"
#include "sharedmutexobj.h"
#include "nthread.h"
#include "locks.h"

int magicnet_reqres_poll(struct magicnet_nthread_action *action);

int magicnet_log(const char *format, ...) { return 0; }
int magicnet_error(const char *format, ...) { return 0; }
int magicnet_important(const char *format, ...) { return 0; }
int magicnet_bug(const char *format, ...) { return 0; }

struct magicnet_packet *magicnet_packet_new(void) { return calloc(1, sizeof(struct magicnet_packet)); }
void magicnet_packet_free(struct magicnet_packet *packet)
{
    if (packet) magicnet_reqres_input_data_free(packet->signed_data.payload.request.input_data);
    free(packet);
}
struct signed_data *magicnet_signed_data(struct magicnet_packet *packet) { return &packet->signed_data; }
int magicnet_client_write_packet(struct magicnet_client *client, struct magicnet_packet *packet, int flags) { return -1; }

struct wait_result { struct magicnet_signal *signal; int result; };
static atomic_int owned_frees;
static void free_owned(void *data) { atomic_fetch_add(&owned_frees, 1); free(data); }
static void *wait_for_cancel(void *private)
{
    struct wait_result *result = private;
    result->result = magicnet_signal_wait_timed(result->signal, 5, NULL);
    return NULL;
}

static void test_signals(void)
{
    assert(magicnet_signals_init() == 0);
    struct magicnet_signal *signal = magicnet_signal_find_free("test");
    assert(signal);
    int previous_id = signal->id;
    int value = 42;
    assert(magicnet_signal_post(signal, &value, sizeof(value), MAGICNET_SIGNAL_FLAG_CLONE_DATA_ON_POST) == 0);
    magicnet_signal_release(signal);
    signal = magicnet_signal_find_free("test");
    assert(signal && signal->id != previous_id);
    void *data = (void *)1;
    assert(magicnet_signal_wait_timed(signal, 0, &data) < 0 && !data);
    assert(magicnet_signal_post_for_signal(previous_id, "test", &value, sizeof(value), 0) < 0);
    assert(magicnet_signal_post_for_signal(signal->id, "test", &value, sizeof(value), MAGICNET_SIGNAL_FLAG_CLONE_DATA_ON_POST) == 0);
    assert(magicnet_signal_wait_timed(signal, 0, &data) == 0 && *(int *)data == value);
    magicnet_signal_release(signal);

    signal = magicnet_signal_find_free("cancel");
    struct wait_result result = {.signal = signal, .result = 0};
    pthread_t waiter;
    assert(pthread_create(&waiter, NULL, wait_for_cancel, &result) == 0);
    for (;;)
    {
        pthread_rwlock_rdlock(&signal->signal_lock);
        unsigned int waiters = signal->waiters;
        pthread_rwlock_unlock(&signal->signal_lock);
        if (waiters) break;
        usleep(100);
    }
    magicnet_signal_release(signal);
    assert(pthread_join(waiter, NULL) == 0);
    assert(result.result < 0);
    signal = magicnet_signal_find_free("cancel");
    assert(magicnet_signal_wait_timed(signal, 0, NULL) < 0);
    magicnet_signal_release(signal);

    signal = magicnet_signal_find_free("owned");
    struct magicnet_signal_desc desc = {.id = signal->id};
    strcpy(desc.signal_type, "owned");
    int *owned = malloc(sizeof(*owned));
    *owned = 42;
    // A late response queued after a timeout is freed when its signal closes.
    assert(magicnet_signal_wait_timed(signal, 0, NULL) < 0);
    assert(magicnet_signal_post_for_signal_desc_owned(&desc, owned, sizeof(*owned), free_owned) == 0);
    magicnet_signal_release(signal);
    assert(atomic_load(&owned_frees) == 1);
    signal = magicnet_signal_find_free("owned");
    desc.id = signal->id;
    owned = malloc(sizeof(*owned));
    *owned = 43;
    assert(magicnet_signal_post_for_signal_desc_owned(&desc, owned, sizeof(*owned), free_owned) == 0);
    assert(magicnet_signal_wait_timed(signal, 0, &data) == 0 && data == owned);
    free_owned(data);
    magicnet_signal_release(signal);
    assert(atomic_load(&owned_frees) == 2);

    // Failed requests must return their slots rather than exhausting all 1024.
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS + 10; i++)
    {
        struct magicnet_request_response_output_data *output = NULL;
        assert(magicnet_reqres_request_obj(NULL, 0, NULL, &output) < 0);
        assert(!output);
    }
    struct magicnet_signal *allocated[MAGICNET_MAX_SIGNALING_SIGNALS];
    for (int i = 0; i < MAGICNET_MAX_SIGNALING_SIGNALS; i++)
    {
        allocated[i] = magicnet_signal_find_free("capacity");
        assert(allocated[i]);
        for (int j = 0; j < i; j++) assert(allocated[i]->id != allocated[j]->id);
    }
    assert(!magicnet_signal_find_free("capacity"));
    magicnet_signals_release_all();
    magicnet_signals_free();
}

static atomic_int payload_frees;
static void free_payload(void *payload) { atomic_fetch_add(&payload_frees, 1); free(payload); }
static void *hold_many(void *obj)
{
    for (int i = 0; i < 10000; i++)
    {
        int *value = magicnet_shared_mutex_obj_owner_hold(obj);
        assert(value && *value == 42);
        magicnet_shared_mutex_obj_owner_release(obj);
    }
    return NULL;
}
static void test_shared_ownership(void)
{
    int *payload = malloc(sizeof(*payload));
    *payload = 42;
    struct magicnet_shared_mutex_obj *obj = magicnet_shared_mutex_obj_create_hold_as_owner(payload, free_payload, NULL);
    assert(obj);
    magicnet_shared_mutex_obj_viewer_hold(obj);
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, hold_many, obj) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
    assert(obj->owner_refcount == 1);
    magicnet_shared_mutex_obj_owner_release(obj);
    assert(atomic_load(&payload_frees) == 1);
    assert(magicnet_shared_mutex_obj_is_stale(obj));
    assert(!magicnet_shared_mutex_obj_owner_hold(obj));
    assert(obj->owner_refcount == 0);
    magicnet_shared_mutex_obj_owner_release(obj); // Must not underflow.
    assert(obj->owner_refcount == 0);
    payload = malloc(sizeof(*payload));
    *payload = 42;
    assert(magicnet_shared_mutex_obj_fill_hold(obj, payload, free_payload) == 0);
    assert(magicnet_shared_mutex_obj_owner_hold(obj) == payload);
    magicnet_shared_mutex_obj_owner_release(obj);
    magicnet_shared_mutex_obj_owner_release(obj);
    magicnet_shared_mutex_obj_viewer_release(obj);
    assert(atomic_load(&payload_frees) == 2);
}

static atomic_int polled;
static atomic_int retired;
static int count_poll(struct magicnet_nthread_action *action)
{
    atomic_fetch_add(&polled, 1);
    return MAGICNET_ACTION_POLL_END;
}

static int locked_value;
static void *increment_locked(void *private)
{
    for (int i = 0; i < 10000; i++)
    {
        assert(magicnet_lock(&locked_value));
        locked_value++;
        assert(magicnet_unlock(&locked_value));
    }
    return NULL;
}
static void test_locks(void)
{
    assert(magicnet_lock_system_init() == 0);
    magicnet_lock_new(&locked_value);
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, increment_locked, NULL) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
    assert(locked_value == 40000);
    magicnet_lock_remove(&locked_value);
    assert(!magicnet_lock(&locked_value));
}
static void count_retired(struct magicnet_nthread_action *action, void *private)
{
    atomic_fetch_add(&retired, 1);
}
static void *push_many(void *private)
{
    for (int i = 0; i < 2000; i++)
    {
        struct magicnet_nthread_action *action = magicnet_threads_action_new(count_poll, NULL, count_retired);
        assert(action && magicnet_threads_push_action(action) == 0);
    }
    return NULL;
}
static void test_thread_pool(void)
{
    struct magicnet_nthread_action invalid = {.poll = count_poll};
    assert(magicnet_threads_push_action(&invalid) < 0);
    assert(magicnet_threads_init(2) == 0);
    pthread_t producers[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&producers[i], NULL, push_many, NULL) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(producers[i], NULL) == 0);
    for (int i = 0; i < 50000 && atomic_load(&retired) != 8000; i++) usleep(100);
    assert(atomic_load(&polled) == 8000 && atomic_load(&retired) == 8000);
}

static int test_handler(struct magicnet_request_input_data *input, struct magicnet_request_response_output_data **output)
{
    *output = magicnet_reqres_output_data_create("ok", 2);
    return *output ? 0 : -1;
}
static atomic_int registrations;
static struct magicnet_reqres *live_reqres;
static void *register_handler(void *private)
{
    if (reqres_register_handler(test_handler, 199) == 0) atomic_fetch_add(&registrations, 1);
    return NULL;
}
static void test_reqres(void)
{
    assert(reqres_register_handler(test_handler, -1) < 0);
    assert(reqres_register_handler(test_handler, MAGICNET_REQRES_MAX_HANDLERS) < 0);
    assert(!magicnet_reqres_get_handler(MAGICNET_REQRES_MAX_HANDLERS));
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, register_handler, NULL) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
    assert(atomic_load(&registrations) == 1);
    assert(magicnet_reqres_get_handler(199) == test_handler);

    struct magicnet_reqres *queue = magicnet_reqres_new(NULL);
    struct magicnet_reqres_request *request = magicnet_reqres_request_new(1, 199, 1, NULL);
    assert(queue && request);
    magicnet_reqres_lock(queue);
    assert(magicnet_reqres_request_push(queue, request) == 0);
    magicnet_reqres_unlock(queue);
    magicnet_reqres_request_free(request);
    struct magicnet_nthread_action action = {.private = queue};
    assert(magicnet_reqres_poll(&action) == 0);
    magicnet_reqres_lock(queue);
    struct magicnet_reqres_response *response = NULL;
    assert(magicnet_reqres_response_pop(queue, &response) == 0);
    magicnet_reqres_unlock(queue);
    assert(response && response->output_data && response->output_data->size == 2);
    assert(memcmp(response->output_data->output, "ok", 2) == 0);
    magicnet_reqres_response_free(response);
    magicnet_reqres_free(queue);

    for (int i = 0; i < 1000; i++)
    {
        struct magicnet_reqres *reqres = magicnet_reqres_new(NULL);
        assert(reqres && magicnet_reqres_begin_polling(reqres) == 0);
        assert(magicnet_reqres_begin_polling(reqres) < 0);
        magicnet_reqres_free(reqres);
    }
    usleep(100000);
    live_reqres = magicnet_reqres_new(NULL);
    assert(live_reqres && magicnet_reqres_begin_polling(live_reqres) == 0);
}

static void *shutdown_pool(void *private) { magicnet_threads_shutdown(); return NULL; }

int main(void)
{
    test_signals();
    test_shared_ownership();
    test_locks();
    test_thread_pool();
    test_reqres();
    pthread_t shutdown[2];
    for (int i = 0; i < 2; i++) assert(pthread_create(&shutdown[i], NULL, shutdown_pool, NULL) == 0);
    for (int i = 0; i < 2; i++) assert(pthread_join(shutdown[i], NULL) == 0);
    assert(!live_reqres->polling);
    magicnet_reqres_free(live_reqres);
    magicnet_threads_shutdown();
    puts("Concurrency regression tests passed");
    return 0;
}
