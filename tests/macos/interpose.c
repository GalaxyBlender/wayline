// Stands in for the system in tests of the network extension, which only runs
// with a signature from Apple. Loaded into an application, it hands every new
// connection to `Host.swift`, which decides with the code of the extension.
//
// The host gets one end of a socket pair, with a header that says what the
// application opened. The other end takes the place of its socket.

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define INTERPOSE(replacement, original)                                      \
    __attribute__((used, section("__DATA,__interpose"))) static const struct { \
        const void *new, *old;                                                \
    } interpose_##original = {replacement, original};

enum { FILES = 1024 };

// As in `Address.swift`.
typedef struct {
    unsigned char family, port[2], bytes[16];
} Address;

// As in `Datagram.swift`.
typedef struct {
    Address address;
    unsigned char size[2];
} DatagramHeader;

typedef struct {
    unsigned char datagrams;
    unsigned int user, process;
    Address target;
} __attribute__((packed)) Header;

static struct {
    enum { SYSTEM, CAPTURED } owner;
    int datagrams;
    int connected;
    struct sockaddr_storage peer;
    socklen_t length;
} files[FILES];

static int encode(const struct sockaddr *from, Address *to)
{
    memset(to, 0, sizeof(*to));
    if (from->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const void *)from;
        to->family = 4;
        memcpy(to->port, &v4->sin_port, 2);
        memcpy(to->bytes, &v4->sin_addr, 4);
        return 1;
    }
    if (from->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const void *)from;
        to->family = 6;
        memcpy(to->port, &v6->sin6_port, 2);
        memcpy(to->bytes, &v6->sin6_addr, 16);
        return 1;
    }
    return 0;
}

static void decode(const Address *from, struct sockaddr *to, socklen_t *length)
{
    struct sockaddr_in v4 = {.sin_len = sizeof(v4), .sin_family = AF_INET};
    struct sockaddr_in6 v6 = {.sin6_len = sizeof(v6), .sin6_family = AF_INET6};
    memcpy(&v4.sin_port, from->port, 2);
    memcpy(&v4.sin_addr, from->bytes, 4);
    memcpy(&v6.sin6_port, from->port, 2);
    memcpy(&v6.sin6_addr, from->bytes, 16);
    socklen_t size = from->family == 4 ? sizeof(v4) : sizeof(v6);
    memcpy(to, from->family == 4 ? (void *)&v4 : (void *)&v6, *length < size ? *length : size);
    *length = size;
}

// Returns 1 if the extension took the socket, 0 if it lets it pass, or -1.
static int offer(int file, int datagrams, const struct sockaddr *target)
{
    Header header = {.datagrams = datagrams, .user = geteuid(), .process = getpid()};
    const char *path = getenv("WAYLINE_TEST_HOST");
    if (path == NULL || file >= FILES || !encode(target, &header.target)) {
        return 0;
    }
    const char *user = getenv("WAYLINE_TEST_USER");
    if (user != NULL) {
        header.user = atoi(user);
    }
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strlcpy(address.sun_path, path, sizeof(address.sun_path));
    int control = socket(AF_UNIX, SOCK_STREAM, 0);
    int ends[2];
    if (connect(control, (void *)&address, sizeof(address)) != 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, ends) != 0) {
        abort();
    }
    union {
        struct cmsghdr header;
        char space[CMSG_SPACE(sizeof(int))];
    } ancillary;
    struct iovec data = {&header, sizeof(header)};
    struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1,
                             .msg_control = ancillary.space,
                             .msg_controllen = sizeof(ancillary.space)};
    ancillary.header = (struct cmsghdr){CMSG_LEN(sizeof(int)), SOL_SOCKET, SCM_RIGHTS};
    memcpy(CMSG_DATA(&ancillary.header), &ends[1], sizeof(int));
    char decision = 0;
    if (sendmsg(control, &message, 0) != sizeof(header) || read(control, &decision, 1) != 1) {
        abort();
    }
    close(control);
    close(ends[1]);
    if (decision == 'r') {
        int flags = fcntl(file, F_GETFL);
        dup2(ends[0], file);
        fcntl(file, F_SETFL, flags);
        files[file].owner = CAPTURED;
        files[file].datagrams = datagrams;
    }
    close(ends[0]);
    if (decision == 'x') {
        errno = ECONNREFUSED;
        return -1;
    }
    return decision == 'r';
}

static int kind(int file)
{
    int type = 0;
    socklen_t length = sizeof(type);
    getsockopt(file, SOL_SOCKET, SO_TYPE, &type, &length);
    return type;
}

static int my_connect(int file, const struct sockaddr *target, socklen_t length)
{
    if (file < FILES && (target->sa_family == AF_INET || target->sa_family == AF_INET6)) {
        int captured = files[file].owner == CAPTURED;
        if (!captured) {
            captured = offer(file, kind(file) == SOCK_DGRAM, target);
        }
        if (captured < 0) {
            return -1;
        }
        if (captured) {
            memcpy(&files[file].peer, target, length);
            files[file].length = length;
            files[file].connected = 1;
            return 0;
        }
    }
    return connect(file, target, length);
}

// Moves all of the bytes, also when the socket doesn't block. The host sends
// whole datagrams, so the rest of one follows soon.
static int transfer(int file, void *data, size_t size, int sending)
{
    for (size_t done = 0; done < size;) {
        char *next = (char *)data + done;
        ssize_t count = sending ? sendto(file, next, size - done, 0, NULL, 0)
                                : recvfrom(file, next, size - done, 0, NULL, NULL);
        if (count > 0) {
            done += count;
        } else if (count < 0 && errno == EAGAIN) {
            struct pollfd wait = {.fd = file, .events = sending ? POLLOUT : POLLIN};
            poll(&wait, 1, -1);
        } else {
            errno = count == 0 ? ECONNRESET : errno;
            return -1;
        }
    }
    return 0;
}

static ssize_t my_sendto(int file, const void *data, size_t size, int flags,
                         const struct sockaddr *target, socklen_t length)
{
    if (file < FILES && target != NULL && files[file].owner == SYSTEM &&
        kind(file) == SOCK_DGRAM && offer(file, 1, target) < 0) {
        return -1;
    }
    if (file >= FILES || files[file].owner == SYSTEM || !files[file].datagrams) {
        return sendto(file, data, size, flags, target, length);
    }
    DatagramHeader header = {.size = {size >> 8, size & 0xff}};
    encode(target != NULL ? target : (void *)&files[file].peer, &header.address);
    if (transfer(file, &header, sizeof(header), 1) != 0 ||
        transfer(file, (void *)data, size, 1) != 0) {
        return -1;
    }
    return size;
}

static ssize_t my_send(int file, const void *data, size_t size, int flags)
{
    if (file < FILES && files[file].owner == CAPTURED && files[file].datagrams) {
        return my_sendto(file, data, size, flags, NULL, 0);
    }
    return send(file, data, size, flags);
}

static ssize_t my_recvfrom(int file, void *data, size_t size, int flags,
                           struct sockaddr *source, socklen_t *length)
{
    if (file >= FILES || files[file].owner == SYSTEM || !files[file].datagrams) {
        return recvfrom(file, data, size, flags, source, length);
    }
    DatagramHeader header;
    ssize_t first = recvfrom(file, &header, 1, flags, NULL, NULL);
    if (first < 1) {
        errno = first < 0 ? errno : ECONNRESET;
        return -1;
    }
    unsigned char payload[UINT16_MAX];
    if (transfer(file, (char *)&header + 1, sizeof(header) - 1, 0) != 0) {
        return -1;
    }
    size_t received = header.size[0] << 8 | header.size[1];
    if (transfer(file, payload, received, 0) != 0) {
        return -1;
    }
    if (source != NULL) {
        decode(&header.address, source, length);
    }
    memcpy(data, payload, received < size ? received : size);
    return received;
}

static ssize_t my_recv(int file, void *data, size_t size, int flags)
{
    if (file < FILES && files[file].owner == CAPTURED && files[file].datagrams) {
        return my_recvfrom(file, data, size, flags, NULL, NULL);
    }
    return recv(file, data, size, flags);
}

static int my_getpeername(int file, struct sockaddr *address, socklen_t *length)
{
    if (file < FILES && files[file].connected) {
        memcpy(address, &files[file].peer, *length < files[file].length ? *length : files[file].length);
        *length = files[file].length;
        return 0;
    }
    return getpeername(file, address, length);
}

// The socket pair has no options of TCP.
static int my_setsockopt(int file, int level, int name, const void *value, socklen_t length)
{
    if (file < FILES && files[file].owner == CAPTURED && level != SOL_SOCKET) {
        return 0;
    }
    return setsockopt(file, level, name, value, length);
}

static int my_close(int file)
{
    if (file >= 0 && file < FILES) {
        memset(&files[file], 0, sizeof(files[file]));
    }
    return close(file);
}

INTERPOSE(my_connect, connect)
INTERPOSE(my_sendto, sendto)
INTERPOSE(my_send, send)
INTERPOSE(my_recvfrom, recvfrom)
INTERPOSE(my_recv, recv)
INTERPOSE(my_getpeername, getpeername)
INTERPOSE(my_setsockopt, setsockopt)
INTERPOSE(my_close, close)
