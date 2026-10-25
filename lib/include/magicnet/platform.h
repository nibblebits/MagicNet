#ifndef MAGICNET_PLATFORM_H
#define MAGICNET_PLATFORM_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET magicnet_socket_t;
#define MAGICNET_INVALID_SOCKET INVALID_SOCKET
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/select.h>
typedef int magicnet_socket_t;
#define MAGICNET_INVALID_SOCKET (-1)
#endif

magicnet_socket_t magicnet_socket_create(int family, int type, int protocol);
int magicnet_socket_close(magicnet_socket_t socket_fd);
int magicnet_socket_set_nonblocking(magicnet_socket_t socket_fd);
int magicnet_socket_set_timeout(magicnet_socket_t socket_fd, int seconds);
int magicnet_socket_available(magicnet_socket_t socket_fd);
int magicnet_socket_last_error(void);

#endif
