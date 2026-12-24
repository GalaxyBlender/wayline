// Delivers replies to applications as if their peer had sent them.

#include "driver.h"

typedef struct {
    UINT16 sourcePort;
    UINT16 destinationPort;
    UINT16 length;
    UINT16 checksum;
} UDP_HEADER;
C_ASSERT(sizeof(UDP_HEADER) == UDP_HEADER_SIZE);

typedef struct {
    MDL *mdl;
    UINT8 bytes[ANYSIZE_ARRAY];
} PACKET;

#define TYPES (FWPS_INJECTION_TYPE_TRANSPORT | FWPS_INJECTION_TYPE_NETWORK)

static NDIS_GENERIC_OBJECT *NdisObject;
static NDIS_HANDLE Pool;
static HANDLE Injection4;
static HANDLE Injection6;

NTSTATUS InjectCreate(void)
{
    NET_BUFFER_LIST_POOL_PARAMETERS parameters = {0};
    NTSTATUS status;

    NdisObject = NdisAllocateGenericObject(NULL, WAYLINE_TAG, 0);
    if (NdisObject == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    parameters.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    parameters.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    parameters.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    parameters.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    parameters.fAllocateNetBuffer = TRUE;
    parameters.PoolTag = WAYLINE_TAG;
    Pool = NdisAllocateNetBufferListPool(NdisObject, &parameters);
    if (Pool == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = FwpsInjectionHandleCreate0(AF_INET, TYPES, &Injection4);
    if (NT_SUCCESS(status)) {
        status = FwpsInjectionHandleCreate0(AF_INET6, TYPES, &Injection6);
    }
    return status;
}

void InjectDestroy(void)
{
    // Waits for the packets in flight.
    if (Injection4 != NULL) {
        FwpsInjectionHandleDestroy0(Injection4);
        Injection4 = NULL;
    }
    if (Injection6 != NULL) {
        FwpsInjectionHandleDestroy0(Injection6);
        Injection6 = NULL;
    }
    if (Pool != NULL) {
        NdisFreeNetBufferListPool(Pool);
        Pool = NULL;
    }
    if (NdisObject != NULL) {
        NdisFreeGenericObject(NdisObject);
        NdisObject = NULL;
    }
}

static UINT32 Sum(UINT32 sum, const UINT8 *bytes, SIZE_T size)
{
    for (; size > 1; bytes += 2, size -= 2) {
        sum += (UINT32)bytes[0] << 8 | bytes[1];
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if (size != 0) {
        sum += (UINT32)bytes[0] << 8;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return sum;
}

static UINT16 Checksum(UINT32 sum)
{
    return RtlUshortByteSwap((UINT16)~((sum & 0xffff) + (sum >> 16)));
}

static void Finish(void *context, NET_BUFFER_LIST *list, BOOLEAN dispatch)
{
    PACKET *packet = context;

    UNREFERENCED_PARAMETER(dispatch);
    FwpsFreeNetBufferList0(list);
    IoFreeMdl(packet->mdl);
    ExFreePoolWithTag(packet, WAYLINE_TAG);
}

static NTSTATUS Inject(const FLOW *flow, NET_BUFFER_LIST *list, PACKET *packet)
{
    HANDLE injection = flow->origin.family == AF_INET ? Injection4 : Injection6;

    if (IsLoopback(&flow->origin)) {
        // The loopback interface receives only what this machine sends.
        return FwpsInjectNetworkSendAsync0(
            injection, NULL, 0, flow->compartment, list, Finish, packet);
    }
    return FwpsInjectTransportReceiveAsync0(injection,
                                            NULL,
                                            NULL,
                                            0,
                                            flow->origin.family,
                                            flow->compartment,
                                            flow->interfaceIndex,
                                            flow->subInterfaceIndex,
                                            list,
                                            Finish,
                                            packet);
}

NTSTATUS InjectReply(const FLOW *flow, const UINT8 *payload, SIZE_T size)
{
    BOOLEAN v4 = flow->origin.family == AF_INET;
    SIZE_T addressSize = v4 ? sizeof(IN_ADDR) : sizeof(IN6_ADDR);
    SIZE_T headerSize = v4 ? sizeof(IPV4_HEADER) : sizeof(IPV6_HEADER);
    UINT16 udpSize = (UINT16)(UDP_HEADER_SIZE + size);
    SIZE_T total = headerSize + udpSize;
    UINT8 *source;
    UINT8 *destination;
    UDP_HEADER *udp;
    PACKET *packet;
    NET_BUFFER_LIST *list = NULL;
    NTSTATUS status;
    UINT16 checksum;
    UINT32 sum;

    if (v4 && total > MAXUINT16) {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    packet = ExAllocatePool2(
        POOL_FLAG_NON_PAGED, FIELD_OFFSET(PACKET, bytes) + total, WAYLINE_TAG);
    if (packet == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (v4) {
        IPV4_HEADER *ip = (IPV4_HEADER *)packet->bytes;

        ip->Version = 4;
        ip->HeaderLength = sizeof(IPV4_HEADER) / 4;
        ip->TotalLength = RtlUshortByteSwap((UINT16)total);
        ip->TimeToLive = 64;
        ip->Protocol = IPPROTO_UDP;
        source = (UINT8 *)&ip->SourceAddress;
        destination = (UINT8 *)&ip->DestinationAddress;
    } else {
        IPV6_HEADER *ip = (IPV6_HEADER *)packet->bytes;

        ip->Version = 6;
        ip->PayloadLength = RtlUshortByteSwap(udpSize);
        ip->NextHeader = IPPROTO_UDP;
        ip->HopLimit = 64;
        source = (UINT8 *)&ip->SourceAddress;
        destination = (UINT8 *)&ip->DestinationAddress;
    }
    RtlCopyMemory(source, flow->origin.address, addressSize);
    RtlCopyMemory(destination, flow->localAddress, addressSize);
    if (v4) {
        ((IPV4_HEADER *)packet->bytes)->HeaderChecksum =
            Checksum(Sum(0, packet->bytes, headerSize));
    }
    udp = (UDP_HEADER *)(packet->bytes + headerSize);
    udp->sourcePort = RtlUshortByteSwap(flow->origin.port);
    udp->destinationPort = RtlUshortByteSwap(flow->localPort);
    udp->length = RtlUshortByteSwap(udpSize);
    RtlCopyMemory(udp + 1, payload, size);
    // The addresses, the protocol and the length are part of the checksum.
    sum = Sum(IPPROTO_UDP + udpSize, source, addressSize);
    sum = Sum(sum, destination, addressSize);
    checksum = Checksum(Sum(sum, (UINT8 *)udp, udpSize));
    udp->checksum = checksum == 0 ? 0xffff : checksum;

    packet->mdl = IoAllocateMdl(packet->bytes, (ULONG)total, FALSE, FALSE, NULL);
    if (packet->mdl == NULL) {
        ExFreePoolWithTag(packet, WAYLINE_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(packet->mdl);
    status = FwpsAllocateNetBufferAndNetBufferList0(Pool, 0, 0, packet->mdl, 0, total, &list);
    if (NT_SUCCESS(status)) {
        status = Inject(flow, list, packet);
        if (NT_SUCCESS(status)) {
            return STATUS_SUCCESS;
        }
        FwpsFreeNetBufferList0(list);
    }
    IoFreeMdl(packet->mdl);
    ExFreePoolWithTag(packet, WAYLINE_TAG);
    return status;
}
