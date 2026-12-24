// Redirects the connections of a user to that user's waylined.
//
// TCP connections are redirected when they open, and waylined accepts them on
// loopback. UDP datagrams are taken from the network stack and handed to
// waylined, whose replies are delivered from the address the application
// sent to. The driver knows no rules and no proxies.

#include "driver.h"

DRIVER_INITIALIZE DriverEntry;
static EVT_WDF_DRIVER_UNLOAD DriverUnload;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL DeviceControl;

NTSTATUS DriverEntry(PDRIVER_OBJECT object, PUNICODE_STRING registry)
{
    // Users who can sign in may capture their own connections.
    DECLARE_CONST_UNICODE_STRING(access, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
    DECLARE_CONST_UNICODE_STRING(name, WAYLINE_DEVICE);
    DECLARE_CONST_UNICODE_STRING(link, WAYLINE_LINK);
    WDF_DRIVER_CONFIG config;
    WDF_FILEOBJECT_CONFIG files;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_IO_QUEUE_CONFIG queue;
    PWDFDEVICE_INIT init;
    WDFDRIVER driver;
    WDFDEVICE device = NULL;
    NTSTATUS status;

    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags = WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = DriverUnload;
    config.DriverPoolTag = WAYLINE_TAG;
    status = WdfDriverCreate(object, registry, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    init = WdfControlDeviceInitAllocate(driver, &access);
    if (init == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    WdfDeviceInitSetDeviceType(init, FILE_DEVICE_NETWORK);
    WdfDeviceInitSetCharacteristics(init, FILE_DEVICE_SECURE_OPEN, TRUE);
    WDF_FILEOBJECT_CONFIG_INIT(&files, ClientOpen, WDF_NO_EVENT_CALLBACK, ClientCleanup);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, CLIENT);
    WdfDeviceInitSetFileObjectConfig(init, &files, &attributes);
    status = WdfDeviceInitAssignName(init, &name);
    if (NT_SUCCESS(status)) {
        status = WdfDeviceCreate(&init, WDF_NO_OBJECT_ATTRIBUTES, &device);
    }
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(init);
        return status;
    }
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchParallel);
    queue.EvtIoDeviceControl = DeviceControl;
    status = WdfIoQueueCreate(device, &queue, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    FlowsCreate();
    status = ClientsCreate(device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = InjectCreate();
    if (NT_SUCCESS(status)) {
        status = FiltersRegister(device);
    }
    if (NT_SUCCESS(status)) {
        status = WdfDeviceCreateSymbolicLink(device, &link);
    }
    if (!NT_SUCCESS(status)) {
        // The framework calls no unload routine for a driver that didn't load.
        FiltersUnregister();
        InjectDestroy();
        return status;
    }
    WdfControlFinishInitializing(device);
    return STATUS_SUCCESS;
}

static void DriverUnload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    // Every handle is closed by now, so no filter refers to the callouts.
    FiltersUnregister();
    InjectDestroy();
}

static void DeviceControl(
    WDFQUEUE queue, WDFREQUEST request, size_t outputSize, size_t inputSize, ULONG code)
{
    CLIENT *client = ClientOf(WdfRequestGetFileObject(request));
    NTSTATUS status;
    void *input;

    UNREFERENCED_PARAMETER(queue);
    UNREFERENCED_PARAMETER(outputSize);
    switch (code) {
    case IOCTL_WAYLINE_ATTACH:
        status = WdfRequestRetrieveInputBuffer(request, sizeof(WAYLINE_ATTACH), &input, NULL);
        if (NT_SUCCESS(status)) {
            status = ClientAttach(client, input);
        }
        break;
    case IOCTL_WAYLINE_CONFIGURE:
        status = WdfRequestRetrieveInputBuffer(request, sizeof(WAYLINE_SETTINGS), &input, NULL);
        if (NT_SUCCESS(status)) {
            ClientConfigure(client, input);
        }
        break;
    case IOCTL_WAYLINE_RECEIVE:
        status = ClientReceive(client, request);
        if (status == STATUS_PENDING) {
            return;
        }
        break;
    case IOCTL_WAYLINE_REPLY:
        status = WdfRequestRetrieveInputBuffer(request, sizeof(UINT64), &input, NULL);
        if (NT_SUCCESS(status)) {
            status = FlowReply(client,
                               *(UINT64 UNALIGNED *)input,
                               (UINT8 *)input + sizeof(UINT64),
                               inputSize - sizeof(UINT64));
        }
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    WdfRequestComplete(request, status);
}
