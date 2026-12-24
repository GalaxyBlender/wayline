// The interface between the driver and waylined. The service mirrors these
// definitions in apps/service/src/capture/windows/device.rs. Any change here
// needs a new WAYLINE_VERSION.

#pragma once

#define WAYLINE_VERSION 1

// Opened by waylined as \\.\WayLine. A handle captures connections of the user
// who opened it, and stops when it closes.
#define WAYLINE_DEVICE L"\\Device\\WayLine"
#define WAYLINE_LINK L"\\DosDevices\\WayLine"

// Input: WAYLINE_ATTACH.
#define IOCTL_WAYLINE_ATTACH \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x800, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
// Input: WAYLINE_SETTINGS.
#define IOCTL_WAYLINE_CONFIGURE \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
// Output: WAYLINE_DATAGRAM and its payload. Waits for the next datagram.
#define IOCTL_WAYLINE_RECEIVE \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x802, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
// Input: the UINT64 flow and the payload of a reply.
#define IOCTL_WAYLINE_REPLY \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x803, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

typedef struct {
    UINT32 version;
    // Loopback ports where the process that attaches accepts TCP connections.
    UINT16 tcp4;
    UINT16 tcp6;
} WAYLINE_ATTACH;

typedef struct {
    UINT32 enabled;
    UINT32 bypassLoopback;
} WAYLINE_SETTINGS;

// What an application opened. A redirected TCP socket reports it through
// SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT.
typedef struct {
    // When the process started, as a FILETIME. 0 if it could not be read.
    UINT64 started;
    UINT32 pid;
    // AF_INET or AF_INET6.
    UINT16 family;
    // In host byte order.
    UINT16 port;
    // IPv4 addresses use the first four bytes.
    UINT8 address[16];
} WAYLINE_ORIGIN;

typedef struct {
    // Identifies the application's socket and its peer. Never reused.
    UINT64 flow;
    WAYLINE_ORIGIN origin;
} WAYLINE_DATAGRAM;

C_ASSERT(sizeof(WAYLINE_ATTACH) == 8);
C_ASSERT(sizeof(WAYLINE_SETTINGS) == 8);
C_ASSERT(sizeof(WAYLINE_ORIGIN) == 32);
C_ASSERT(sizeof(WAYLINE_DATAGRAM) == 40);
