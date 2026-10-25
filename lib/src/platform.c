#include "magicnet/platform.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>

#ifdef _WIN32
static pthread_once_t winsock_once = PTHREAD_ONCE_INIT;
static int winsock_result = WSASYSNOTREADY;

static void magicnet_winsock_start(void)
{
    WSADATA data;
    winsock_result = WSAStartup(MAKEWORD(2, 2), &data);
}
#else
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

magicnet_socket_t magicnet_socket_create(int family, int type, int protocol)
{
#ifdef _WIN32
    pthread_once(&winsock_once, magicnet_winsock_start);
    if (winsock_result != 0)
        return MAGICNET_INVALID_SOCKET;
#endif
    return socket(family, type, protocol);
}

int magicnet_socket_close(magicnet_socket_t socket_fd)
{
#ifdef _WIN32
    return closesocket(socket_fd);
#else
    return close(socket_fd);
#endif
}

int magicnet_socket_set_nonblocking(magicnet_socket_t socket_fd)
{
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket_fd, FIONBIO, &enabled);
#else
    int flags = fcntl(socket_fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

int magicnet_socket_set_timeout(magicnet_socket_t socket_fd, int seconds)
{
#ifdef _WIN32
    DWORD timeout = (DWORD)seconds * 1000;
#else
    struct timeval timeout = {.tv_sec = seconds, .tv_usec = 0};
#endif
    return setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO,
                      (const char *)&timeout, sizeof(timeout));
}

int magicnet_socket_available(magicnet_socket_t socket_fd)
{
#ifdef _WIN32
    u_long available = 0;
    if (ioctlsocket(socket_fd, FIONREAD, &available) != 0 || available > INT_MAX)
        return -1;
#else
    int available = 0;
    if (ioctl(socket_fd, FIONREAD, &available) != 0)
        return -1;
#endif
    return (int)available;
}

int magicnet_socket_last_error(void)
{
#ifdef _WIN32
    int error = WSAGetLastError();
    if (error == WSAEINTR)
        return EINTR;
    if (error == WSAEINPROGRESS || error == WSAEWOULDBLOCK)
        return EINPROGRESS;
    return error;
#else
    return errno;
#endif
}
