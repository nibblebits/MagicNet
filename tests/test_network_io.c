#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "magicnet/magicnet.h"
#include "test_socket_helpers.h"

/* Logging is deliberately silent in these isolated transport tests. */
int magicnet_log(const char *format, ...) { return 0; }
int magicnet_important(const char *format, ...) { return 0; }
int magicnet_error(const char *format, ...) { return 0; }
int magicnet_bug(const char *format, ...) { return 0; }
void magicnet_log_initialize(void) {}

int magicnet_read_bytes(struct magicnet_client *, void *, size_t, struct buffer *);
int magicnet_client_flush(struct magicnet_client *);
int magicnet_client_read_new_packet(struct magicnet_client *, struct magicnet_packet *);
int magicnet_client_read_user_defined_packet(struct magicnet_client *, struct magicnet_packet *);
int magicnet_client_read_unknown_bytes(struct magicnet_client *, char **, size_t *, size_t, struct buffer *);

static void init_client(struct magicnet_client *client, magicnet_socket_t sock,
                        struct magicnet_shared_mutex_obj *shared, pthread_mutex_t *mutex)
{
    memset(client, 0, sizeof(*client));
    memset(shared, 0, sizeof(*shared));
    shared->mutex = mutex;
    shared->data = client;
    client->our_shared_ptr = shared;
    client->sock = sock;
    client->connection_began = time(NULL);
    client->max_bytes_recv_per_second = INT_MAX;
    client->unflushed_data = buffer_create();
    assert(client->unflushed_data);
}

struct read_job
{
    struct magicnet_client *client;
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    bool finished;
    int result;
};

static void *read_one_byte(void *argument)
{
    struct read_job *job = argument;
    char byte;
    int result = magicnet_read_bytes(job->client, &byte, 1, NULL);
    pthread_mutex_lock(&job->mutex);
    job->result = result;
    job->finished = true;
    pthread_cond_signal(&job->condition);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

static void test_clients_do_not_block_each_other(void)
{
    magicnet_socket_t sockets[2][2];
    struct magicnet_client *clients[2];
    struct magicnet_shared_mutex_obj shared[2];
    pthread_mutex_t mutexes[2];
    pthread_t threads[2];
    struct read_job jobs[2] = {0};
    pthread_mutexattr_t attr;
    assert(pthread_mutexattr_init(&attr) == 0);
    assert(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) == 0);
    for (int i = 0; i < 2; i++)
    {
        assert(magicnet_test_socket_pair(sockets[i]) == 0);
        assert(pthread_mutex_init(&mutexes[i], &attr) == 0);
        clients[i] = calloc(1, sizeof(*clients[i]));
        assert(clients[i]);
        init_client(clients[i], sockets[i][0], &shared[i], &mutexes[i]);
        jobs[i].client = clients[i];
        assert(pthread_mutex_init(&jobs[i].mutex, NULL) == 0);
        assert(pthread_cond_init(&jobs[i].condition, NULL) == 0);
    }
    pthread_mutexattr_destroy(&attr);
    assert(pthread_create(&threads[0], NULL, read_one_byte, &jobs[0]) == 0);
    usleep(100000); /* Let the first reader block on its empty socket. */
    assert(magicnet_test_send(sockets[1][1], "x", 1, 0) == 1);
    assert(pthread_create(&threads[1], NULL, read_one_byte, &jobs[1]) == 0);
    struct timespec deadline;
    assert(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
    deadline.tv_sec += 3;
    pthread_mutex_lock(&jobs[1].mutex);
    while (!jobs[1].finished)
        assert(pthread_cond_timedwait(&jobs[1].condition, &jobs[1].mutex, &deadline) == 0);
    assert(jobs[1].result >= 0);
    pthread_mutex_unlock(&jobs[1].mutex);
    assert(magicnet_test_send(sockets[0][1], "x", 1, 0) == 1);
    for (int i = 0; i < 2; i++)
    {
        pthread_join(threads[i], NULL);
        pthread_cond_destroy(&jobs[i].condition);
        pthread_mutex_destroy(&jobs[i].mutex);
        magicnet_socket_close(sockets[i][0]);
        magicnet_socket_close(sockets[i][1]);
        buffer_free(clients[i]->unflushed_data);
        free(clients[i]);
        pthread_mutex_destroy(&mutexes[i]);
    }
}

int main(void)
{
    magicnet_socket_t sockets[2];
    assert(magicnet_test_socket_pair(sockets) == 0);
    pthread_mutexattr_t attr;
    pthread_mutex_t mutex;
    assert(pthread_mutexattr_init(&attr) == 0);
    assert(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) == 0);
    assert(pthread_mutex_init(&mutex, &attr) == 0);
    pthread_mutexattr_destroy(&attr);
    struct magicnet_client *client = calloc(1, sizeof(*client));
    struct magicnet_shared_mutex_obj shared;
    init_client(client, sockets[0], &shared, &mutex);

    /* A decoder cannot consume the next frame, even when bytes are available. */
    struct magicnet_packet packet = {0};
    packet.signed_data.expected_size = 3;
    client->packet_in_loading = &packet;
    assert(magicnet_test_send(sockets[1], "abcdef", 6, 0) == 6);
    char data[6] = {0};
    assert(magicnet_read_bytes(client, data, 4, NULL) < 0);
    assert(packet.not_sent.total_read_bytes == 0);
    assert(magicnet_read_bytes(client, data, 3, NULL) >= 0);
    assert(memcmp(data, "abc", 3) == 0);
    assert(packet.not_sent.total_read_bytes == 3);
    assert(magicnet_read_bytes(client, data, 1, NULL) < 0);
    client->packet_in_loading = NULL;
    assert(magicnet_read_bytes(client, data, 3, NULL) >= 0);
    assert(memcmp(data, "def", 3) == 0);

    /* Invalid framing is rejected before allocating a packet buffer. */
    int short_frame = 0;
    assert(magicnet_test_send(sockets[1], &short_frame, sizeof(short_frame), 0) == sizeof(short_frame));
    assert(magicnet_client_read_new_packet(client, &packet) < 0);
    assert(!client->packet_in_loading && !packet.not_sent.tmp_buf);

    /* Negative/oversized user payloads fail before allocation or recv. */
    long payload_header[2] = {1, -1};
    memset(&packet, 0, sizeof(packet));
    packet.signed_data.expected_size = sizeof(payload_header);
    packet.not_sent.tmp_buf = buffer_create();
    client->packet_in_loading = &packet;
    assert(magicnet_test_send(sockets[1], payload_header, sizeof(payload_header), 0) == sizeof(payload_header));
    assert(magicnet_client_read_user_defined_packet(client, &packet) < 0);
    assert(!packet.signed_data.payload.user_defined.data);
    buffer_free(packet.not_sent.tmp_buf);

    /* A declared size cannot allocate beyond the enclosing frame. */
    memset(&packet, 0, sizeof(packet));
    packet.signed_data.expected_size = sizeof(int);
    client->packet_in_loading = &packet;
    int excessive_payload = INT_MAX;
    assert(magicnet_test_send(sockets[1], &excessive_payload, sizeof(excessive_payload), 0) == sizeof(excessive_payload));
    char *payload = (char *)1;
    size_t payload_size = 1;
    assert(magicnet_client_read_unknown_bytes(client, &payload, &payload_size, INT_MAX, NULL) < 0);
    assert(payload == NULL && payload_size == 0);

    /* Peer disconnect produces an ordinary error, never SIGPIPE termination. */
    client->packet_in_loading = NULL;
    assert(shutdown(sockets[0], SHUT_WR) == 0);
    magicnet_socket_close(sockets[1]);
    assert(buffer_write_bytes(client->unflushed_data, "x", 1) >= 0);
    assert(magicnet_client_flush(client) < 0);
    magicnet_socket_close(sockets[0]);
    buffer_free(client->unflushed_data);
    free(client);
    pthread_mutex_destroy(&mutex);
    test_clients_do_not_block_each_other();
    puts("network I/O security tests passed");
    return 0;
}
