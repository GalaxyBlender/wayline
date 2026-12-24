// UDP sockets whose datagrams belong to a client.
//
// The network stack keeps only the ID of a flow, so a flow can close at any
// time. Datagrams of an unknown flow pass unchanged.

#include "driver.h"

#define BUCKETS 256

static LIST_ENTRY Flows[BUCKETS];
static UINT64 NextId;

void FlowsCreate(void)
{
    for (ULONG index = 0; index < BUCKETS; index++) {
        InitializeListHead(&Flows[index]);
    }
}

static FLOW *Find(UINT64 id)
{
    LIST_ENTRY *bucket = &Flows[id % BUCKETS];

    for (LIST_ENTRY *entry = bucket->Flink; entry != bucket; entry = entry->Flink) {
        FLOW *flow = CONTAINING_RECORD(entry, FLOW, entry);

        if (flow->id == id) {
            return flow;
        }
    }
    return NULL;
}

NTSTATUS FlowOpen(PSID user, const FLOW *template, UINT64 *id)
{
    FLOW *flow = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(FLOW), WAYLINE_TAG);
    NTSTATUS status;
    KIRQL irql;

    if (flow == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *flow = *template;
    KeAcquireSpinLock(&Lock, &irql);
    for (LIST_ENTRY *entry = Clients.Flink; entry != &Clients; entry = entry->Flink) {
        CLIENT *client = CONTAINING_RECORD(entry, CLIENT, entry);

        if (client->enabled && RtlEqualSid(client->sid, user)) {
            flow->client = client;
            flow->id = ++NextId;
            InsertTailList(&Flows[flow->id % BUCKETS], &flow->entry);
            break;
        }
    }
    *id = flow->id;
    KeReleaseSpinLock(&Lock, irql);
    if (*id == 0) {
        // The client left in the meantime.
        ExFreePoolWithTag(flow, WAYLINE_TAG);
        return STATUS_SUCCESS;
    }
    status = FwpsFlowAssociateContext0(
        template->flowHandle, template->layerId, template->calloutId, *id);
    if (status != STATUS_SUCCESS) {
        // STATUS_OBJECT_NAME_EXISTS counts as a success, but the flow keeps
        // the ID that it had.
        FlowClose(*id);
        return status;
    }
    KeAcquireSpinLock(&Lock, &irql);
    flow = Find(*id);
    KeReleaseSpinLock(&Lock, irql);
    if (flow == NULL) {
        // The client left before the context existed and couldn't remove it.
        FwpsFlowRemoveContext0(template->flowHandle, template->layerId, template->calloutId);
    }
    return STATUS_SUCCESS;
}

void FlowClose(UINT64 id)
{
    KIRQL irql;
    FLOW *flow;

    KeAcquireSpinLock(&Lock, &irql);
    flow = Find(id);
    if (flow != NULL) {
        RemoveEntryList(&flow->entry);
    }
    KeReleaseSpinLock(&Lock, irql);
    if (flow != NULL) {
        ExFreePoolWithTag(flow, WAYLINE_TAG);
    }
}

void FlowsCloseAll(CLIENT *client)
{
    LIST_ENTRY closed;
    KIRQL irql;

    InitializeListHead(&closed);
    KeAcquireSpinLock(&Lock, &irql);
    for (ULONG index = 0; index < BUCKETS; index++) {
        LIST_ENTRY *entry = Flows[index].Flink;

        while (entry != &Flows[index]) {
            LIST_ENTRY *next = entry->Flink;

            if (CONTAINING_RECORD(entry, FLOW, entry)->client == client) {
                RemoveEntryList(entry);
                InsertTailList(&closed, entry);
            }
            entry = next;
        }
    }
    KeReleaseSpinLock(&Lock, irql);
    while (!IsListEmpty(&closed)) {
        FLOW *flow = CONTAINING_RECORD(RemoveHeadList(&closed), FLOW, entry);

        FwpsFlowRemoveContext0(flow->flowHandle, flow->layerId, flow->calloutId);
        ExFreePoolWithTag(flow, WAYLINE_TAG);
    }
}

// Whether the datagram belongs to the client. It may still be dropped, as any
// datagram may. The buffer starts at the UDP header.
BOOLEAN FlowSend(const FLOW *seen, UINT64 id, NET_BUFFER *buffer)
{
    SIZE_T size = NET_BUFFER_DATA_LENGTH(buffer);
    DATAGRAM *datagram = NULL;
    CLIENT *client = NULL;
    FLOW *flow;
    KIRQL irql;

    if (size >= UDP_HEADER_SIZE) {
        size -= UDP_HEADER_SIZE;
        datagram = ExAllocatePool2(
            POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED, sizeof(DATAGRAM) + size, WAYLINE_TAG);
    }
    if (datagram != NULL) {
        UINT8 *payload = (UINT8 *)(&datagram->header + 1);
        void *data;

        datagram->size = size;
        NdisAdvanceNetBufferDataStart(buffer, UDP_HEADER_SIZE, FALSE, NULL);
        data = size == 0 ? payload : NdisGetDataBuffer(buffer, (ULONG)size, payload, 1, 0);
        if (data != NULL && data != payload) {
            RtlCopyMemory(payload, data, size);
        }
        // Restores the header that was just skipped, so it can't fail.
        NdisRetreatNetBufferDataStart(buffer, UDP_HEADER_SIZE, 0, NULL);
        if (data == NULL) {
            ExFreePoolWithTag(datagram, WAYLINE_TAG);
            datagram = NULL;
        }
    }
    KeAcquireSpinLock(&Lock, &irql);
    flow = Find(id);
    if (flow != NULL) {
        RtlCopyMemory(flow->localAddress, seen->localAddress, sizeof(flow->localAddress));
        flow->localPort = seen->localPort;
        flow->compartment = seen->compartment;
        flow->interfaceIndex = seen->interfaceIndex;
        flow->subInterfaceIndex = seen->subInterfaceIndex;
        if (datagram != NULL) {
            datagram->header.flow = id;
            datagram->header.origin = flow->origin;
            client = flow->client;
            WdfObjectReference(client->file);
        }
    }
    KeReleaseSpinLock(&Lock, irql);
    if (client != NULL) {
        ClientDeliver(client, datagram);
    } else if (datagram != NULL) {
        ExFreePoolWithTag(datagram, WAYLINE_TAG);
    }
    return flow != NULL;
}

NTSTATUS FlowReply(CLIENT *client, UINT64 id, const UINT8 *payload, SIZE_T size)
{
    FLOW *flow;
    FLOW copy;
    KIRQL irql;

    if (size > MAX_UDP_PAYLOAD) {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    KeAcquireSpinLock(&Lock, &irql);
    flow = Find(id);
    if (flow != NULL && flow->client == client) {
        copy = *flow;
    } else {
        flow = NULL;
    }
    KeReleaseSpinLock(&Lock, irql);
    if (flow == NULL) {
        // The application closed its socket.
        return STATUS_NOT_FOUND;
    }
    return InjectReply(&copy, payload, size);
}
