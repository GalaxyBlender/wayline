#pragma once

#include <ntifs.h>
#include <ntstrsafe.h>
#include <wdf.h>

#pragma warning(push)
#pragma warning(disable : 4201) // Nameless unions in the network headers.
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <netiodef.h>
#include <ws2ipdef.h>
#pragma warning(pop)

#include "wayline.h"

#define WAYLINE_TAG 'niLW'

#define DNS_PORT 53
#define UDP_HEADER_SIZE 8
#define MAX_UDP_PAYLOAD (MAXUINT16 - UDP_HEADER_SIZE)

// One open handle, kept in the context of its file object.
typedef struct {
    LIST_ENTRY entry;
    WDFFILEOBJECT file;
    BOOLEAN attached;
    // Requests may still run after the last handle has closed.
    BOOLEAN closed;
    UINT32 pid;
    UINT8 sid[SECURITY_MAX_SID_SIZE];
    UINT16 tcp4;
    UINT16 tcp6;
    BOOLEAN enabled;
    BOOLEAN bypassLoopback;
    LIST_ENTRY datagrams;
    SIZE_T datagramBytes;
} CLIENT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(CLIENT, ClientOf)

// A UDP socket of an application and one of its peers.
typedef struct {
    LIST_ENTRY entry;
    UINT64 id;
    CLIENT *client;
    WAYLINE_ORIGIN origin;
    UINT8 localAddress[16];
    UINT16 localPort;
    COMPARTMENT_ID compartment;
    IF_INDEX interfaceIndex;
    IF_INDEX subInterfaceIndex;
    // What the flow context was associated with.
    UINT64 flowHandle;
    UINT16 layerId;
    UINT32 calloutId;
} FLOW;

typedef struct {
    LIST_ENTRY entry;
    // Bytes of payload after the header.
    SIZE_T size;
    WAYLINE_DATAGRAM header;
} DATAGRAM;

// The parts of a client that decide what happens to a connection.
typedef struct {
    UINT32 pid;
    UINT16 tcp4;
    UINT16 tcp6;
    BOOLEAN bypassLoopback;
} CAPTURE;

// The bytes of an IPv4 address, also when an IPv6 socket connects to it.
static inline const UINT8 *V4Address(const WAYLINE_ORIGIN *origin)
{
    if (origin->family == AF_INET) {
        return origin->address;
    }
    return IN6_IS_ADDR_V4MAPPED((const IN6_ADDR *)origin->address) ? &origin->address[12] : NULL;
}

static inline BOOLEAN IsLoopback(const WAYLINE_ORIGIN *origin)
{
    const UINT8 *v4 = V4Address(origin);

    return v4 != NULL ? v4[0] == 127
                      : IN6_IS_ADDR_LOOPBACK((const IN6_ADDR *)origin->address);
}

// client.c
NTSTATUS ClientsCreate(WDFDEVICE device);
EVT_WDF_DEVICE_FILE_CREATE ClientOpen;
EVT_WDF_FILE_CLEANUP ClientCleanup;
NTSTATUS ClientAttach(CLIENT *client, const WAYLINE_ATTACH *attach);
void ClientConfigure(CLIENT *client, const WAYLINE_SETTINGS *settings);
NTSTATUS ClientReceive(CLIENT *client, WDFREQUEST request);
BOOLEAN ClientFind(PSID user, CAPTURE *capture);

// flow.c
void FlowsCreate(void);
NTSTATUS FlowOpen(PSID user, const FLOW *template, UINT64 *id);
void FlowClose(UINT64 id);
void FlowsCloseAll(CLIENT *client);
BOOLEAN FlowSend(const FLOW *seen, UINT64 id, NET_BUFFER *buffer);
NTSTATUS FlowReply(CLIENT *client, UINT64 id, const UINT8 *payload, SIZE_T size);

// filter.c
NTSTATUS FiltersRegister(WDFDEVICE device);
void FiltersUnregister(void);
NTSTATUS FiltersAcquire(void);
void FiltersRelease(void);

// inject.c
NTSTATUS InjectCreate(void);
void InjectDestroy(void);
NTSTATUS InjectReply(const FLOW *flow, const UINT8 *payload, SIZE_T size);

// Guards the clients, the flows and their queues.
extern KSPIN_LOCK Lock;
extern LIST_ENTRY Clients;
void ClientDeliver(CLIENT *client, DATAGRAM *datagram);
