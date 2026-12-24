// The Windows Filtering Platform callouts.
//
// The filters exist only while a client is attached. They belong to a dynamic
// session, so nothing stays behind when the driver stops.

#include <initguid.h>

#include "driver.h"

// clang-format off
static const GUID Provider =
    {0x94f2bb7b, 0x42bd, 0x4b8e, {0xb9, 0xa6, 0x71, 0x6a, 0x96, 0x85, 0xca, 0xe1}};
static const GUID Sublayer =
    {0x7e3e4ce8, 0x4a33, 0x46b6, {0x89, 0xe4, 0x71, 0xb7, 0xdf, 0x1a, 0x19, 0x36}};
static const GUID Connect4 =
    {0xdecc0afb, 0x18e9, 0x4696, {0xa5, 0x35, 0x3b, 0xcc, 0xb7, 0xac, 0x96, 0xab}};
static const GUID Connect6 =
    {0x354652f3, 0xea55, 0x4867, {0x8d, 0xbf, 0x3e, 0x63, 0x74, 0xc2, 0x6e, 0x02}};
static const GUID Flow4 =
    {0x719379bb, 0x2e6f, 0x4136, {0x98, 0x68, 0x50, 0x26, 0xf8, 0xfd, 0xe5, 0xf4}};
static const GUID Flow6 =
    {0xd005a8ef, 0x9e9b, 0x4ff5, {0xa7, 0xf1, 0xf9, 0x8d, 0xe3, 0xd4, 0x7e, 0x28}};
static const GUID Datagram4 =
    {0x97a3b40b, 0xbd63, 0x4b1b, {0xb1, 0x03, 0x15, 0x99, 0x56, 0x7d, 0xd9, 0x5e}};
static const GUID Datagram6 =
    {0x15387eb2, 0xc874, 0x431a, {0xa5, 0x89, 0xd6, 0x22, 0x82, 0xae, 0x66, 0x2a}};
// clang-format on

typedef void NTAPI CLASSIFY(const FWPS_INCOMING_VALUES0 *values,
                            const FWPS_INCOMING_METADATA_VALUES0 *metadata,
                            void *data,
                            const void *classifyContext,
                            const FWPS_FILTER3 *filter,
                            UINT64 flowContext,
                            FWPS_CLASSIFY_OUT0 *out);
static CLASSIFY ClassifyConnect;
static CLASSIFY ClassifyFlow;
static CLASSIFY ClassifyDatagram;

typedef struct {
    const GUID *key;
    const GUID *layer;
    CLASSIFY *classify;
    UINT8 protocol;
    // Whether the layer also sees incoming traffic, which is left alone.
    BOOLEAN bidirectional;
    UINT32 flags;
} CALLOUT;

enum { CONNECT4, CONNECT6, FLOW4, FLOW6, DATAGRAM4, DATAGRAM6, CALLOUTS };

// clang-format off
static const CALLOUT Callouts[CALLOUTS] = {
    [CONNECT4] = {&Connect4, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, ClassifyConnect, IPPROTO_TCP, FALSE, 0},
    [CONNECT6] = {&Connect6, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6, ClassifyConnect, IPPROTO_TCP, FALSE, 0},
    [FLOW4] = {&Flow4, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, ClassifyFlow, IPPROTO_UDP, TRUE, 0},
    [FLOW6] = {&Flow6, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, ClassifyFlow, IPPROTO_UDP, TRUE, 0},
    [DATAGRAM4] = {&Datagram4, &FWPM_LAYER_DATAGRAM_DATA_V4, ClassifyDatagram, IPPROTO_UDP, TRUE,
                   FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW},
    [DATAGRAM6] = {&Datagram6, &FWPM_LAYER_DATAGRAM_DATA_V6, ClassifyDatagram, IPPROTO_UDP, TRUE,
                   FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW},
};
// clang-format on

static UINT32 CalloutIds[CALLOUTS];
static HANDLE Redirect;
static WDFWAITLOCK EngineLock;
static WDFWORKITEM EngineWork;
static NTSTATUS EngineStatus;
static ULONG EngineUsers;
static HANDLE Engine;

static EVT_WDF_WORKITEM SwitchEngine;

// The fields of a layer are the same for both address families.
#define SAME_FIELD(layer, field) \
    C_ASSERT((int)FWPS_FIELD_##layer##_V4_##field == (int)FWPS_FIELD_##layer##_V6_##field)
SAME_FIELD(ALE_CONNECT_REDIRECT, ALE_USER_ID);
SAME_FIELD(ALE_CONNECT_REDIRECT, IP_REMOTE_ADDRESS);
SAME_FIELD(ALE_CONNECT_REDIRECT, IP_REMOTE_PORT);
SAME_FIELD(ALE_FLOW_ESTABLISHED, ALE_USER_ID);
SAME_FIELD(ALE_FLOW_ESTABLISHED, IP_REMOTE_ADDRESS);
SAME_FIELD(ALE_FLOW_ESTABLISHED, IP_REMOTE_PORT);
SAME_FIELD(ALE_FLOW_ESTABLISHED, IP_DESTINATION_ADDRESS_TYPE);
SAME_FIELD(DATAGRAM_DATA, IP_LOCAL_ADDRESS);
SAME_FIELD(DATAGRAM_DATA, IP_LOCAL_PORT);
SAME_FIELD(DATAGRAM_DATA, INTERFACE_INDEX);
SAME_FIELD(DATAGRAM_DATA, SUB_INTERFACE_INDEX);

#define VALUE(values, field) (&(values)->incomingValue[FWPS_FIELD_##field].value)

static void CopyAddress(UINT8 *address, const FWP_VALUE0 *value)
{
    if (value->type == FWP_UINT32) {
        UINT32 v4 = RtlUlongByteSwap(value->uint32);

        RtlCopyMemory(address, &v4, sizeof(v4));
    } else {
        RtlCopyMemory(address, value->byteArray16->byteArray16, 16);
    }
}

static PSID UserOf(const FWP_VALUE0 *value)
{
    TOKEN_ACCESS_INFORMATION *token;

    if (value->type != FWP_TOKEN_ACCESS_INFORMATION_TYPE ||
        value->tokenAccessInformation == NULL) {
        return NULL;
    }
    token = (TOKEN_ACCESS_INFORMATION *)value->tokenAccessInformation->data;
    // The user comes before the groups.
    return token->SidHash != NULL && token->SidHash->SidCount != 0 ? token->SidHash->SidAttr[0].Sid
                                                                   : NULL;
}

static UINT64 StartTime(UINT32 pid)
{
    PEPROCESS process;
    UINT64 started;

    if (KeGetCurrentIrql() > APC_LEVEL ||
        !NT_SUCCESS(PsLookupProcessByProcessId(UlongToHandle(pid), &process))) {
        return 0;
    }
    started = (UINT64)PsGetProcessCreateTimeQuadPart(process);
    ObDereferenceObject(process);
    return started;
}

// Whether the rules decide about a connection that the user opened.
static BOOLEAN IsCaptured(const CAPTURE *capture, const WAYLINE_ORIGIN *origin)
{
    const IN6_ADDR *v6 = (const IN6_ADDR *)origin->address;
    const UINT8 *v4 = V4Address(origin);

    if (origin->pid == capture->pid || origin->port == 0) {
        return FALSE;
    }
    // Discovery and link-local connections require the original interface.
    if (v4 != NULL ? v4[0] >= 224 : IN6_IS_ADDR_MULTICAST(v6) || IN6_IS_ADDR_LINKLOCAL(v6)) {
        return FALSE;
    }
    // Queries to a local resolver need answers from the rules as well.
    return !capture->bypassLoopback || origin->port == DNS_PORT || !IsLoopback(origin);
}

static void Leave(FWPS_CLASSIFY_OUT0 *out)
{
    out->actionType = FWP_ACTION_CONTINUE;
}

static void Block(FWPS_CLASSIFY_OUT0 *out)
{
    out->actionType = FWP_ACTION_BLOCK;
    out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

// Keeps the family and the port.
static void SetLoopback(SOCKADDR_STORAGE *address)
{
    if (address->ss_family == AF_INET) {
        ((SOCKADDR_IN *)address)->sin_addr.s_addr = RtlUlongByteSwap(INADDR_LOOPBACK);
    } else {
        SOCKADDR_IN6 *v6 = (SOCKADDR_IN6 *)address;

        RtlZeroMemory(&v6->sin6_addr, sizeof(v6->sin6_addr));
        v6->sin6_addr.s6_addr[15] = 1;
        v6->sin6_flowinfo = 0;
        v6->sin6_scope_id = 0;
    }
}

static NTSTATUS RedirectConnection(const CAPTURE *capture,
                                   const WAYLINE_ORIGIN *origin,
                                   const void *classifyContext,
                                   UINT64 filterId,
                                   FWPS_CLASSIFY_OUT0 *out)
{
    WAYLINE_ORIGIN *context;
    FWPS_CONNECT_REQUEST0 *request;
    UINT64 handle;
    UINT16 port;
    NTSTATUS status;

    // The network stack frees the context with the connection.
    context = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*context), WAYLINE_TAG);
    if (context == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *context = *origin;
    status = FwpsAcquireClassifyHandle0((void *)classifyContext, 0, &handle);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(context, WAYLINE_TAG);
        return status;
    }
    status = FwpsAcquireWritableLayerDataPointer0(handle, filterId, 0, (void **)&request, out);
    if (NT_SUCCESS(status)) {
        port = origin->family == AF_INET ? capture->tcp4 : capture->tcp6;
        SetLoopback(&request->remoteAddressAndPort);
        SS_PORT(&request->remoteAddressAndPort) = RtlUshortByteSwap(port);
        // A socket that is bound to another address can't reach loopback.
        SetLoopback(&request->localAddressAndPort);
        request->localRedirectTargetPID = capture->pid;
        request->localRedirectHandle = Redirect;
        request->localRedirectContext = context;
        request->localRedirectContextSize = sizeof(*context);
        context = NULL;
        // Applying is required once the pointer is acquired. It reports
        // failures by closing the connection.
        FwpsApplyModifiedLayerData0(handle, request, 0);
    }
    FwpsReleaseClassifyHandle0(handle);
    if (context != NULL) {
        ExFreePoolWithTag(context, WAYLINE_TAG);
    }
    return status;
}

static void ClassifyConnect(const FWPS_INCOMING_VALUES0 *values,
                            const FWPS_INCOMING_METADATA_VALUES0 *metadata,
                            void *data,
                            const void *classifyContext,
                            const FWPS_FILTER3 *filter,
                            UINT64 flowContext,
                            FWPS_CLASSIFY_OUT0 *out)
{
    WAYLINE_ORIGIN origin = {0};
    CAPTURE capture;
    PSID user = UserOf(VALUE(values, ALE_CONNECT_REDIRECT_V4_ALE_USER_ID));

    UNREFERENCED_PARAMETER(data);
    UNREFERENCED_PARAMETER(flowContext);
    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    Leave(out);
    if (user == NULL || !ClientFind(user, &capture)) {
        return;
    }
    origin.pid = (UINT32)metadata->processId;
    origin.family = values->layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V4 ? AF_INET : AF_INET6;
    origin.port = VALUE(values, ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT)->uint16;
    CopyAddress(origin.address, VALUE(values, ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS));
    if (!IsCaptured(&capture, &origin)) {
        return;
    }
    // Connections that were made to the relay itself have no destination.
    if (IsLoopback(&origin) &&
        origin.port == (origin.family == AF_INET ? capture.tcp4 : capture.tcp6)) {
        return;
    }
    // The connection comes back after a change by this or another driver.
    if (FwpsQueryConnectionRedirectState0(metadata->redirectRecords, Redirect, NULL) !=
        FWPS_CONNECTION_NOT_REDIRECTED) {
        return;
    }
    origin.started = StartTime(origin.pid);
    if (classifyContext == NULL ||
        !NT_SUCCESS(RedirectConnection(
            &capture, &origin, classifyContext, filter->filterId, out))) {
        // A connection that the rules decide about never goes out without them.
        Block(out);
        return;
    }
    out->actionType = FWP_ACTION_PERMIT;
}

static void ClassifyFlow(const FWPS_INCOMING_VALUES0 *values,
                         const FWPS_INCOMING_METADATA_VALUES0 *metadata,
                         void *data,
                         const void *classifyContext,
                         const FWPS_FILTER3 *filter,
                         UINT64 flowContext,
                         FWPS_CLASSIFY_OUT0 *out)
{
    PSID user = UserOf(VALUE(values, ALE_FLOW_ESTABLISHED_V4_ALE_USER_ID));
    UINT8 type = VALUE(values, ALE_FLOW_ESTABLISHED_V4_IP_DESTINATION_ADDRESS_TYPE)->uint8;
    BOOLEAN v4 = values->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4;
    FLOW flow = {0};
    CAPTURE capture;
    UINT64 id;

    UNREFERENCED_PARAMETER(data);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    Leave(out);
    if (user == NULL || !ClientFind(user, &capture)) {
        return;
    }
    flow.origin.pid = (UINT32)metadata->processId;
    flow.origin.family = v4 ? AF_INET : AF_INET6;
    flow.origin.port = VALUE(values, ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT)->uint16;
    CopyAddress(flow.origin.address, VALUE(values, ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS));
    if (type == NlatMulticast || type == NlatBroadcast || !IsCaptured(&capture, &flow.origin)) {
        return;
    }
    flow.origin.started = StartTime(flow.origin.pid);
    flow.flowHandle = metadata->flowHandle;
    flow.layerId = v4 ? FWPS_LAYER_DATAGRAM_DATA_V4 : FWPS_LAYER_DATAGRAM_DATA_V6;
    flow.calloutId = CalloutIds[v4 ? DATAGRAM4 : DATAGRAM6];
    if (!NT_SUCCESS(FlowOpen(user, &flow, &id))) {
        Block(out);
    }
}

static void ClassifyDatagram(const FWPS_INCOMING_VALUES0 *values,
                             const FWPS_INCOMING_METADATA_VALUES0 *metadata,
                             void *data,
                             const void *classifyContext,
                             const FWPS_FILTER3 *filter,
                             UINT64 flowContext,
                             FWPS_CLASSIFY_OUT0 *out)
{
    BOOLEAN captured = FALSE;
    FLOW seen = {0};

    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    Leave(out);
    if (data == NULL || flowContext == 0) {
        return;
    }
    // Replies are delivered on the interface that the datagram left from.
    CopyAddress(seen.localAddress, VALUE(values, DATAGRAM_DATA_V4_IP_LOCAL_ADDRESS));
    seen.localPort = VALUE(values, DATAGRAM_DATA_V4_IP_LOCAL_PORT)->uint16;
    seen.interfaceIndex = VALUE(values, DATAGRAM_DATA_V4_INTERFACE_INDEX)->uint32;
    seen.subInterfaceIndex = VALUE(values, DATAGRAM_DATA_V4_SUB_INTERFACE_INDEX)->uint32;
    seen.compartment = FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_COMPARTMENT_ID)
                           ? (COMPARTMENT_ID)metadata->compartmentId
                           : UNSPECIFIED_COMPARTMENT_ID;
    for (NET_BUFFER_LIST *list = data; list != NULL; list = NET_BUFFER_LIST_NEXT_NBL(list)) {
        for (NET_BUFFER *buffer = NET_BUFFER_LIST_FIRST_NB(list); buffer != NULL;
             buffer = NET_BUFFER_NEXT_NB(buffer)) {
            captured |= FlowSend(&seen, flowContext, buffer);
        }
    }
    if (captured) {
        Block(out);
        out->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
    }
}

static NTSTATUS Notify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER3 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static void FlowDeleted(UINT16 layerId, UINT32 calloutId, UINT64 flowContext)
{
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    FlowClose(flowContext);
}

NTSTATUS FiltersRegister(WDFDEVICE device)
{
    WDF_WORKITEM_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;
    NTSTATUS status = WdfWaitLockCreate(WDF_NO_OBJECT_ATTRIBUTES, &EngineLock);

    if (NT_SUCCESS(status)) {
        WDF_WORKITEM_CONFIG_INIT(&config, SwitchEngine);
        WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
        attributes.ParentObject = device;
        status = WdfWorkItemCreate(&config, &attributes, &EngineWork);
    }
    if (NT_SUCCESS(status)) {
        status = FwpsRedirectHandleCreate0(&Provider, 0, &Redirect);
    }
    for (int index = 0; NT_SUCCESS(status) && index < CALLOUTS; index++) {
        const CALLOUT *callout = &Callouts[index];
        FWPS_CALLOUT3 registration = {0};

        registration.calloutKey = *callout->key;
        registration.flags = callout->flags;
        registration.classifyFn = callout->classify;
        registration.notifyFn = Notify;
        registration.flowDeleteFn =
            callout->flags & FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW ? FlowDeleted : NULL;
        status = FwpsCalloutRegister3(
            WdfDeviceWdmGetDeviceObject(device), &registration, &CalloutIds[index]);
    }
    return status;
}

void FiltersUnregister(void)
{
    for (int index = 0; index < CALLOUTS; index++) {
        // Busy while a flow is being told about the end of its context.
        while (CalloutIds[index] != 0 &&
               FwpsCalloutUnregisterById0(CalloutIds[index]) == STATUS_DEVICE_BUSY) {
            LARGE_INTEGER delay = {.QuadPart = -10 * 1000 * 10};

            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
        CalloutIds[index] = 0;
    }
    if (Redirect != NULL) {
        FwpsRedirectHandleDestroy0(Redirect);
        Redirect = NULL;
    }
}

static NTSTATUS AddFilter(const CALLOUT *callout)
{
    FWPM_CALLOUT0 object = {0};
    FWPM_FILTER0 filter = {0};
    FWPM_FILTER_CONDITION0 conditions[2] = {0};
    NTSTATUS status;

    object.calloutKey = *callout->key;
    object.displayData.name = L"WayLine";
    object.providerKey = (GUID *)&Provider;
    object.applicableLayer = *callout->layer;
    status = FwpmCalloutAdd0(Engine, &object, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    conditions[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conditions[0].matchType = FWP_MATCH_EQUAL;
    conditions[0].conditionValue.type = FWP_UINT8;
    conditions[0].conditionValue.uint8 = callout->protocol;
    conditions[1].fieldKey = FWPM_CONDITION_DIRECTION;
    conditions[1].matchType = FWP_MATCH_EQUAL;
    conditions[1].conditionValue.type = FWP_UINT32;
    conditions[1].conditionValue.uint32 = FWP_DIRECTION_OUTBOUND;
    filter.displayData.name = L"WayLine";
    filter.providerKey = (GUID *)&Provider;
    filter.layerKey = *callout->layer;
    filter.subLayerKey = Sublayer;
    filter.weight.type = FWP_EMPTY;
    // Without the driver nothing is captured, so nothing may be blocked.
    filter.flags = FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED;
    filter.numFilterConditions = callout->bidirectional ? 2 : 1;
    filter.filterCondition = conditions;
    filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
    filter.action.calloutKey = *callout->key;
    return FwpmFilterAdd0(Engine, &filter, NULL, NULL);
}

static NTSTATUS OpenEngine(void)
{
    FWPM_SESSION0 session = {0};
    FWPM_PROVIDER0 provider = {0};
    FWPM_SUBLAYER0 sublayer = {0};
    NTSTATUS status;

    session.displayData.name = L"WayLine";
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &Engine);
    if (!NT_SUCCESS(status)) {
        Engine = NULL;
        return status;
    }
    status = FwpmTransactionBegin0(Engine, 0);
    if (NT_SUCCESS(status)) {
        provider.providerKey = Provider;
        provider.displayData.name = L"WayLine";
        status = FwpmProviderAdd0(Engine, &provider, NULL);
        if (NT_SUCCESS(status)) {
            sublayer.subLayerKey = Sublayer;
            sublayer.displayData.name = L"WayLine";
            sublayer.providerKey = (GUID *)&Provider;
            sublayer.weight = 0x8000;
            status = FwpmSubLayerAdd0(Engine, &sublayer, NULL);
        }
        for (int index = 0; NT_SUCCESS(status) && index < CALLOUTS; index++) {
            status = AddFilter(&Callouts[index]);
        }
        if (NT_SUCCESS(status)) {
            status = FwpmTransactionCommit0(Engine);
        }
    }
    if (!NT_SUCCESS(status)) {
        FwpmEngineClose0(Engine);
        Engine = NULL;
    }
    return status;
}

// Runs in the system process. The user who attaches may not add filters, and a
// process that is being terminated can't reach the filter engine to close it.
static void SwitchEngine(WDFWORKITEM item)
{
    UNREFERENCED_PARAMETER(item);
    if (Engine == NULL) {
        EngineStatus = OpenEngine();
    } else {
        EngineStatus = FwpmEngineClose0(Engine);
        Engine = NULL;
    }
}

NTSTATUS FiltersAcquire(void)
{
    NTSTATUS status = STATUS_SUCCESS;

    WdfWaitLockAcquire(EngineLock, NULL);
    if (EngineUsers == 0) {
        WdfWorkItemEnqueue(EngineWork);
        WdfWorkItemFlush(EngineWork);
        status = EngineStatus;
    }
    if (NT_SUCCESS(status)) {
        EngineUsers++;
    }
    WdfWaitLockRelease(EngineLock);
    return status;
}

void FiltersRelease(void)
{
    WdfWaitLockAcquire(EngineLock, NULL);
    if (--EngineUsers == 0) {
        WdfWorkItemEnqueue(EngineWork);
        WdfWorkItemFlush(EngineWork);
    }
    WdfWaitLockRelease(EngineLock);
}
