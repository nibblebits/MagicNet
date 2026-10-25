#ifndef MAGICNET_TEST_SOCKET_HELPERS_H
#define MAGICNET_TEST_SOCKET_HELPERS_H
#include "magicnet/platform.h"
#include <string.h>

static int magicnet_test_send(magicnet_socket_t socket_fd, const void *data, size_t size, int flags)
{
    return send(socket_fd, (const char *)data, (int)size, flags);
}

static int magicnet_test_recv(magicnet_socket_t socket_fd, void *data, size_t size, int flags)
{
    return recv(socket_fd, (char *)data, (int)size, flags);
}

#ifdef _WIN32
#ifndef SHUT_WR
#define SHUT_WR SD_SEND
#endif

/* Winsock has no AF_UNIX socketpair; use a private loopback TCP connection. */
static int magicnet_test_socket_pair(magicnet_socket_t sockets[2])
{
    magicnet_socket_t listener = magicnet_socket_create(AF_INET, SOCK_STREAM, 0);
    sockets[0] = sockets[1] = MAGICNET_INVALID_SOCKET;
    if (listener == MAGICNET_INVALID_SOCKET)
        return -1;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 1) != 0)
        goto fail;
    int address_length = sizeof(address);
    if (getsockname(listener, (struct sockaddr *)&address, &address_length) != 0)
        goto fail;
    sockets[1] = magicnet_socket_create(AF_INET, SOCK_STREAM, 0);
    if (sockets[1] == MAGICNET_INVALID_SOCKET ||
        connect(sockets[1], (struct sockaddr *)&address, sizeof(address)) != 0)
        goto fail;
    sockets[0] = accept(listener, NULL, NULL);
    if (sockets[0] == MAGICNET_INVALID_SOCKET)
        goto fail;
    magicnet_socket_close(listener);
    return 0;
fail:
    magicnet_socket_close(listener);
    if (sockets[0] != MAGICNET_INVALID_SOCKET)
        magicnet_socket_close(sockets[0]);
    if (sockets[1] != MAGICNET_INVALID_SOCKET)
        magicnet_socket_close(sockets[1]);
    return -1;
}
#else
static int magicnet_test_socket_pair(magicnet_socket_t sockets[2])
{
    return socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
}
#endif
#endif
