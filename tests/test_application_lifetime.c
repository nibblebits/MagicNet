#include "magicnet/magicnet.h"
#include "magicnet/nthread.h"
#include "magicnet/signaling.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

struct magicnet_program *magicnet_program_new(void);
void magicnet_program_free(struct magicnet_program *);
int magicnet_get_structure(int, struct magicnet_registered_structure *);

static void *initialize_and_register(void *argument)
{
    int index = *(int *)argument;
    int flags = MAGICNET_INIT_FLAG_NO_STDOUT_GENERAL_LOGGING |
        MAGICNET_INIT_FLAG_NO_STDOUT_WARNING_LOGGING | MAGICNET_INIT_FLAG_NO_STDOUT_ERROR_LOGGING;
    assert(magicnet_init(flags, 1) == 0);
    assert(magicnet_register_structure(100 + index, sizeof(int)) == 0);
    assert(magicnet_register_structure(100 + index, sizeof(int)) == -1);
    struct magicnet_registered_structure structure;
    assert(magicnet_get_structure(100 + index, &structure) == 0);
    assert(structure.size == sizeof(int));
    return NULL;
}

static void queue_packet(struct magicnet_client *client, int type, const void *data, size_t size)
{
    struct magicnet_packet *packet = magicnet_packet_new();
    assert(packet);
    packet->signed_data.type = MAGICNET_PACKET_TYPE_USER_DEFINED;
    packet->signed_data.payload.user_defined.type = type;
    packet->signed_data.payload.user_defined.data_len = size;
    packet->signed_data.payload.user_defined.data = malloc(size);
    assert(packet->signed_data.payload.user_defined.data);
    memcpy(packet->signed_data.payload.user_defined.data, data, size);
    vector_push(client->packet_monitoring.packets, &packet);
}

int main(void)
{
    pthread_t threads[8];
    int indices[8];
    for (int i = 0; i < 8; i++)
    {
        indices[i] = i;
        assert(pthread_create(&threads[i], NULL, initialize_and_register, &indices[i]) == 0);
    }
    for (int i = 0; i < 8; i++)
        assert(pthread_join(threads[i], NULL) == 0);
    assert(magicnet_register_structure(-1, sizeof(int)) == -1);
    assert(magicnet_init(0, -1) == -1);
    struct magicnet_program *program = magicnet_program_new();
    assert(program);
    program->client = magicnet_client_new();
    assert(program->client);
    struct magicnet_client *client = magicnet_program_client_hold(program);
    assert(client);
    void *payload = (void *)1;
    assert(magicnet_next_packet(program, &payload) == -1 && payload == NULL);
    int value = 123;
    queue_packet(client, 100, &value, 1);
    assert(magicnet_next_packet(program, &payload) == -1 && payload == NULL);
    queue_packet(client, 999, &value, sizeof(value));
    assert(magicnet_next_packet(program, &payload) == -1 && payload == NULL);
    queue_packet(client, 100, &value, sizeof(value));
    assert(magicnet_next_packet(program, &payload) == 100);
    assert(payload && *(int *)payload == value);
    free(payload);
    magicnet_program_client_release(program);
    magicnet_program_free(program);
    magicnet_threads_shutdown();
    magicnet_signals_free();
    puts("application lifetime regressions passed");
    return 0;
}
