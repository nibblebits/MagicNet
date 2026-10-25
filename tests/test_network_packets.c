#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "magicnet/magicnet.h"
#include "test_socket_helpers.h"

struct magicnet_packet *magicnet_recv_next_packet(struct magicnet_client *, int *);
int magicnet_client_process_request(struct magicnet_client *, struct magicnet_packet *);
int magicnet_relay_packet_to_client(struct magicnet_client *, struct magicnet_packet *);
bool magicnet_client_allowed_no_signature(struct magicnet_client *, struct magicnet_packet *);

/* Link the real library sources except log.c; no global initialization needed. */
int magicnet_log(const char *format, ...) { return 0; }
int magicnet_important(const char *format, ...) { return 0; }
int magicnet_error(const char *format, ...) { return 0; }
int magicnet_bug(const char *format, ...) { return 0; }
void magicnet_log_initialize(void) {}

struct fixture
{
    magicnet_socket_t sockets[2];
    pthread_mutex_t mutex;
    struct magicnet_shared_mutex_obj shared;
    struct magicnet_client *client;
};

static void setup(struct fixture *fixture)
{
    memset(fixture, 0, sizeof(*fixture));
    assert(magicnet_test_socket_pair(fixture->sockets) == 0);
    pthread_mutexattr_t attr;
    assert(pthread_mutexattr_init(&attr) == 0);
    assert(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) == 0);
    assert(pthread_mutex_init(&fixture->mutex, &attr) == 0);
    pthread_mutexattr_destroy(&attr);
    fixture->client = calloc(1, sizeof(*fixture->client));
    assert(fixture->client);
    fixture->shared.mutex = &fixture->mutex;
    fixture->client->our_shared_ptr = &fixture->shared;
    fixture->client->sock = fixture->sockets[0];
    fixture->client->connection_began = time(NULL);
    fixture->client->max_bytes_recv_per_second = INT_MAX;
    fixture->client->unflushed_data = buffer_create();
    assert(fixture->client->unflushed_data);
    assert(pthread_mutex_init(&fixture->client->relay_mutex, NULL) == 0);
    fixture->client->relay_mutex_initialized = true;
    for (int i = 0; i < MAGICNET_MAX_AWAITING_PACKETS; i++)
        fixture->client->packets_for_client.packets[i].signed_data.flags = MAGICNET_PACKET_FLAG_IS_AVAILABLE_FOR_USE;
}

static void teardown(struct fixture *fixture)
{
    magicnet_socket_close(fixture->sockets[0]);
    magicnet_socket_close(fixture->sockets[1]);
    buffer_free(fixture->client->unflushed_data);
    for (int i = 0; i < MAGICNET_MAX_AWAITING_PACKETS; i++)
        magicnet_free_packet_pointers(&fixture->client->packets_for_client.packets[i]);
    pthread_mutex_destroy(&fixture->client->relay_mutex);
    free(fixture->client);
    pthread_mutex_destroy(&fixture->mutex);
}

static void send_frame(struct fixture *fixture, struct buffer *body)
{
    int length = buffer_len(body);
    assert(magicnet_test_send(fixture->sockets[1], &length, sizeof(length), 0) == sizeof(length));
    assert(magicnet_test_send(fixture->sockets[1], buffer_ptr(body), length, 0) == length);
}

static struct buffer *ping_body(int type, int flags, int signature, bool trailing)
{
    struct buffer *body = buffer_create();
    char hash[SHA256_STRING_LENGTH] = {0};
    assert(body);
    assert(buffer_write_int(body, 1) >= 0);
    assert(buffer_write_int(body, type) >= 0);
    assert(buffer_write_int(body, flags) >= 0);
    assert(buffer_write_int(body, signature) >= 0);
    assert(buffer_write_bytes(body, hash, sizeof(hash)) >= 0);
    if (trailing)
        assert(buffer_write_bytes(body, "x", 1) >= 0);
    return body;
}

static void check_decode(int type, int flags, int signature, bool trailing, bool succeeds)
{
    struct fixture fixture;
    setup(&fixture);
    struct buffer *body = ping_body(type, flags, signature, trailing);
    send_frame(&fixture, body);
    struct magicnet_packet packet = {0};
    int result = magicnet_client_read_packet(fixture.client, &packet);
    assert((result >= 0) == succeeds);
    assert(fixture.client->packet_in_loading == NULL);
    if (succeeds)
        assert(packet.not_sent.total_read_bytes == buffer_len(body));
    magicnet_free_packet_pointers(&packet);
    buffer_free(body);
    teardown(&fixture);
}

static void test_writer_frame_size(void)
{
    struct fixture fixture;
    setup(&fixture);
    struct magicnet_packet packet = {0};
    packet.signed_data.id = 123;
    packet.signed_data.type = MAGICNET_PACKET_TYPE_PING;
    assert(magicnet_client_write_packet(fixture.client, &packet, 0) >= 0);
    int length = 0;
    assert(magicnet_test_recv(fixture.sockets[1], &length, sizeof(length), MSG_WAITALL) == sizeof(length));
    assert(length == 4 * sizeof(int) + SHA256_STRING_LENGTH);
    char body[4 * sizeof(int) + SHA256_STRING_LENGTH];
    assert(magicnet_test_recv(fixture.sockets[1], body, sizeof(body), MSG_WAITALL) == sizeof(body));
    assert(memcmp(body, &packet.signed_data.id, sizeof(int)) == 0);
    magicnet_free_packet_pointers(&packet);
    teardown(&fixture);
}

static void test_partial_frame_lifetime(void)
{
    struct fixture fixture;
    setup(&fixture);
    struct buffer *body = ping_body(MAGICNET_PACKET_TYPE_PING, 0, 0, false);
    int length = buffer_len(body);
    assert(magicnet_test_send(fixture.sockets[1], &length, sizeof(length), 0) == sizeof(length));
    int result = 0;
    assert(magicnet_recv_next_packet(fixture.client, &result) == NULL);
    assert(result == MAGICNET_ERROR_TRY_AGAIN);
    assert(fixture.client->packet_in_loading);
    assert(magicnet_test_send(fixture.sockets[1], buffer_ptr(body), length, 0) == length);
    struct magicnet_packet *packet = magicnet_recv_next_packet(fixture.client, &result);
    assert(packet && result >= 0);
    assert(fixture.client->packet_in_loading == NULL);
    magicnet_packet_free(packet);
    buffer_free(body);
    teardown(&fixture);
}

static void *relay_producer(void *argument)
{
    struct magicnet_client *client = argument;
    struct magicnet_packet packet = {0};
    packet.signed_data.type = MAGICNET_PACKET_TYPE_USER_DEFINED;
    packet.signed_data.payload.user_defined.data_len = 8;
    packet.signed_data.payload.user_defined.data = "payload";
    for (int i = 0; i < MAGICNET_MAX_AWAITING_PACKETS; i++)
        assert(magicnet_relay_packet_to_client(client, &packet) >= 0);
    return NULL;
}

static void test_concurrent_relay_overflow(void)
{
    struct fixture fixture;
    setup(&fixture);
    pthread_t threads[3];
    for (int i = 0; i < 3; i++)
        assert(pthread_create(&threads[i], NULL, relay_producer, fixture.client) == 0);
    for (int i = 0; i < 3; i++)
        pthread_join(threads[i], NULL);
    assert(fixture.client->packets_for_client.total == MAGICNET_MAX_AWAITING_PACKETS);
    for (int i = 0; i < MAGICNET_MAX_AWAITING_PACKETS; i++)
    {
        struct magicnet_packet *packet = &fixture.client->packets_for_client.packets[i];
        assert(packet->signed_data.type == MAGICNET_PACKET_TYPE_USER_DEFINED);
        assert(memcmp(packet->signed_data.payload.user_defined.data, "payload", 8) == 0);
    }
    teardown(&fixture);
}

int main(void)
{
    check_decode(MAGICNET_PACKET_TYPE_PING, 0, 0, false, true);
    check_decode(MAGICNET_PACKET_TYPE_PING, MAGICNET_PACKET_FLAG_MUST_BE_SIGNED, 0, false, false);
    check_decode(MAGICNET_PACKET_TYPE_PING, 0, -1, false, false);
    check_decode(MAGICNET_PACKET_TYPE_PING, 0, 0, true, false);
    check_decode(INT_MAX, 0, 0, false, false);
    test_writer_frame_size();
    test_partial_frame_lifetime();
    test_concurrent_relay_overflow();
    struct magicnet_client *remote = calloc(1, sizeof(*remote));
    assert(remote);
    struct magicnet_packet packet = {0};
    const int handshake_types[] = {
        MAGICNET_PACKET_TYPE_LOGIN_PROTOCOL_IDENTIFICATION_PACKET,
        MAGICNET_PACKET_TYPE_PING,
        MAGICNET_PACKET_TYPE_OPEN_DOOR,
        MAGICNET_PACKET_TYPE_OPEN_DOOR_ACK
    };
    for (size_t i = 0; i < sizeof(handshake_types) / sizeof(handshake_types[0]); i++)
    {
        packet.signed_data.type = handshake_types[i];
        assert(magicnet_client_allowed_no_signature(remote, &packet));
        assert(magicnet_packet_allowed_to_be_processed(remote, &packet) >= 0);
    }
    packet.signed_data.type = MAGICNET_PACKET_TYPE_USER_DEFINED;
    assert(!magicnet_client_allowed_no_signature(remote, &packet));
    assert(magicnet_packet_allowed_to_be_processed(remote, &packet) == MAGICNET_ERROR_SECURITY_RISK);
    assert(magicnet_client_process_request(remote, &packet) == MAGICNET_ERROR_SECURITY_RISK);
    assert(magicnet_client_process_request_response(remote, &packet) == MAGICNET_ERROR_SECURITY_RISK);
    free(remote);
    puts("network packet security tests passed");
    return 0;
}
