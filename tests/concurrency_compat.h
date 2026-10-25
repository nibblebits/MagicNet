#ifndef MAGICNET_CONCURRENCY_TEST_COMPAT_H
#define MAGICNET_CONCURRENCY_TEST_COMPAT_H

/* The concurrency tests need no sockets, OpenSSL, or database dependencies.
 * Supply just the packet API exercised by reqres.c when building standalone. */
#define MAGICNET_H
#include "vector.h"
#include "reqres.h"

enum {
    MAGICNET_ERROR_NOT_FOUND = -2,
    MAGICNET_ERROR_DATA_NO_LONGER_AVAILABLE = -3,
    MAGICNET_ERROR_TRY_AGAIN = -4,
    MAGICNET_ERROR_CRITICAL_ERROR = -5,
    MAGICNET_ERROR_OUT_OF_BOUNDS = -6,
    MAGICNET_ERROR_ALREADY_EXISTANT = -7,
    MAGICNET_PACKET_TYPE_REQUEST = 1
};

struct magicnet_client { int unused; };
struct signed_data {
    int type;
    struct {
        struct {
            int type;
            int signal_id;
            struct magicnet_request_input_data *input_data;
        } request;
    } payload;
};
struct magicnet_packet { struct signed_data signed_data; };

struct magicnet_packet *magicnet_packet_new(void);
void magicnet_packet_free(struct magicnet_packet *packet);
struct signed_data *magicnet_signed_data(struct magicnet_packet *packet);
int magicnet_client_write_packet(struct magicnet_client *client, struct magicnet_packet *packet, int flags);

#endif
