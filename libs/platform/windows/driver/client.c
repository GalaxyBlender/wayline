// The waylined processes that have the device open.

#include "driver.h"

// How much memory a client that doesn't read may take from the kernel.
#define MAX_QUEUED_BYTES (4 * 1024 * 1024)

KSPIN_LOCK Lock;
LIST_ENTRY Clients;
static WDFQUEUE Receivers;

NTSTATUS ClientsCreate(WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG config;

    KeInitializeSpinLock(&Lock);
    InitializeListHead(&Clients);
    WDF_IO_QUEUE_CONFIG_INIT(&config, WdfIoQueueDispatchManual);
    return WdfIoQueueCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES, &Receivers);
}

static NTSTATUS ReadUser(CLIENT *client)
{
    PACCESS_TOKEN token = PsReferencePrimaryToken(PsGetCurrentProcess());
    TOKEN_USER *user = NULL;
    NTSTATUS status = SeQueryInformationToken(token, TokenUser, (void **)&user);

    if (NT_SUCCESS(status)) {
        status = RtlCopySid(sizeof(client->sid), client->sid, user->User.Sid);
        ExFreePool(user);
    }
    PsDereferencePrimaryToken(token);
    return status;
}

void ClientOpen(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file)
{
    CLIENT *client = ClientOf(file);

    UNREFERENCED_PARAMETER(device);
    client->file = file;
    client->pid = HandleToULong(PsGetCurrentProcessId());
    InitializeListHead(&client->datagrams);
    WdfRequestComplete(request, ReadUser(client));
}

NTSTATUS ClientAttach(CLIENT *client, const WAYLINE_ATTACH *attach)
{
    KIRQL irql;
    LIST_ENTRY *entry;
    NTSTATUS status;

    if (attach->version != WAYLINE_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    if (attach->tcp4 == 0 || attach->tcp6 == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    status = FiltersAcquire();
    if (!NT_SUCCESS(status)) {
        return status;
    }
    KeAcquireSpinLock(&Lock, &irql);
    if (client->attached || client->closed) {
        status = STATUS_INVALID_DEVICE_STATE;
    }
    for (entry = Clients.Flink; NT_SUCCESS(status) && entry != &Clients; entry = entry->Flink) {
        if (RtlEqualSid(CONTAINING_RECORD(entry, CLIENT, entry)->sid, client->sid)) {
            // Another instance already captures for this user.
            status = STATUS_SHARING_VIOLATION;
        }
    }
    if (NT_SUCCESS(status)) {
        client->tcp4 = attach->tcp4;
        client->tcp6 = attach->tcp6;
        client->attached = TRUE;
        InsertTailList(&Clients, &client->entry);
    }
    KeReleaseSpinLock(&Lock, irql);
    if (!NT_SUCCESS(status)) {
        FiltersRelease();
    }
    return status;
}

void ClientConfigure(CLIENT *client, const WAYLINE_SETTINGS *settings)
{
    KIRQL irql;

    KeAcquireSpinLock(&Lock, &irql);
    client->enabled = settings->enabled != 0;
    client->bypassLoopback = settings->bypassLoopback != 0;
    KeReleaseSpinLock(&Lock, irql);
}

BOOLEAN ClientFind(PSID user, CAPTURE *capture)
{
    KIRQL irql;
    LIST_ENTRY *entry;
    BOOLEAN found = FALSE;

    KeAcquireSpinLock(&Lock, &irql);
    for (entry = Clients.Flink; entry != &Clients; entry = entry->Flink) {
        CLIENT *client = CONTAINING_RECORD(entry, CLIENT, entry);

        if (client->enabled && RtlEqualSid(client->sid, user)) {
            capture->pid = client->pid;
            capture->tcp4 = client->tcp4;
            capture->tcp6 = client->tcp6;
            capture->bypassLoopback = client->bypassLoopback;
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&Lock, irql);
    return found;
}

static SIZE_T Memory(const DATAGRAM *datagram)
{
    return sizeof(*datagram) + datagram->size;
}

static void Complete(WDFREQUEST request, DATAGRAM *datagram)
{
    SIZE_T size = sizeof(datagram->header) + datagram->size;
    void *output;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(request, size, &output, NULL);

    if (NT_SUCCESS(status)) {
        RtlCopyMemory(output, &datagram->header, size);
    }
    WdfRequestCompleteWithInformation(request, status, NT_SUCCESS(status) ? size : 0);
    ExFreePoolWithTag(datagram, WAYLINE_TAG);
}

// Pairs waiting requests with waiting datagrams. The caller keeps the file
// object alive.
static void Drain(CLIENT *client)
{
    for (;;) {
        WDFREQUEST request = NULL;
        DATAGRAM *datagram = NULL;
        KIRQL irql;

        KeAcquireSpinLock(&Lock, &irql);
        if (!IsListEmpty(&client->datagrams) &&
            NT_SUCCESS(WdfIoQueueRetrieveRequestByFileObject(Receivers, client->file, &request))) {
            datagram = CONTAINING_RECORD(RemoveHeadList(&client->datagrams), DATAGRAM, entry);
            client->datagramBytes -= Memory(datagram);
        }
        KeReleaseSpinLock(&Lock, irql);
        if (datagram == NULL) {
            return;
        }
        Complete(request, datagram);
    }
}

static void CancelReceivers(WDFFILEOBJECT file)
{
    WDFREQUEST request;

    while (NT_SUCCESS(WdfIoQueueRetrieveRequestByFileObject(Receivers, file, &request))) {
        WdfRequestComplete(request, STATUS_CANCELLED);
    }
}

NTSTATUS ClientReceive(CLIENT *client, WDFREQUEST request)
{
    // The request may complete, and its handle close, as soon as it is queued.
    WDFFILEOBJECT file = client->file;
    NTSTATUS status;

    WdfObjectReference(file);
    status = WdfRequestForwardToIoQueue(request, Receivers);
    if (NT_SUCCESS(status)) {
        Drain(client);
        if (ReadBooleanAcquire(&client->closed)) {
            CancelReceivers(file);
        }
        status = STATUS_PENDING;
    }
    WdfObjectDereference(file);
    return status;
}

// Takes ownership of the datagram. Runs with a reference on the file object,
// which this function releases.
void ClientDeliver(CLIENT *client, DATAGRAM *datagram)
{
    KIRQL irql;
    BOOLEAN queued = FALSE;

    KeAcquireSpinLock(&Lock, &irql);
    if (client->attached && client->datagramBytes + Memory(datagram) <= MAX_QUEUED_BYTES) {
        InsertTailList(&client->datagrams, &datagram->entry);
        client->datagramBytes += Memory(datagram);
        queued = TRUE;
    }
    KeReleaseSpinLock(&Lock, irql);
    if (queued) {
        Drain(client);
    } else {
        ExFreePoolWithTag(datagram, WAYLINE_TAG);
    }
    WdfObjectDereference(client->file);
}

void ClientCleanup(WDFFILEOBJECT file)
{
    CLIENT *client = ClientOf(file);
    LIST_ENTRY datagrams;
    BOOLEAN attached;
    KIRQL irql;

    InitializeListHead(&datagrams);
    KeAcquireSpinLock(&Lock, &irql);
    client->closed = TRUE;
    attached = client->attached;
    if (attached) {
        RemoveEntryList(&client->entry);
        client->attached = FALSE;
        client->enabled = FALSE;
    }
    while (!IsListEmpty(&client->datagrams)) {
        InsertTailList(&datagrams, RemoveHeadList(&client->datagrams));
    }
    client->datagramBytes = 0;
    KeReleaseSpinLock(&Lock, irql);
    while (!IsListEmpty(&datagrams)) {
        ExFreePoolWithTag(CONTAINING_RECORD(RemoveHeadList(&datagrams), DATAGRAM, entry),
                          WAYLINE_TAG);
    }
    CancelReceivers(file);
    if (attached) {
        FlowsCloseAll(client);
        FiltersRelease();
    }
}
