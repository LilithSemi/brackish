/* Drives the ULX3S FTDI chip (0403:6015) through IOUSBLib: a vendor control request in each direction, then
 * synchronous and asynchronous bulk reads and an abort. The chip returns two modem status bytes every latency
 * period. A timeout check holds the transmitter with RTS/CTS flow control, then purges the transmit buffer so no byte
 * leaves the chip. The test never changes the bit mode. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define SIO_SET_LATENCY_TIMER 0x09
#define SIO_RESET 0x00
#define SIO_SET_FLOW_CTRL 0x02
#define SIO_GET_LATENCY_TIMER 0x0a

static int failures;
static volatile int completions;
static volatile IOReturn last_result;
static volatile unsigned long last_size;

#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void done(void *refcon, IOReturn result, void *arg0)
{
	(void)refcon;
	last_result = result;
	last_size = (unsigned long)arg0;
	completions++;
}

static void wait_for_completion(mach_port_t port, int expected)
{
	for (int attempts = 0; attempts < 50 && completions < expected; attempts++) {
		struct { mach_msg_header_t header; char body[512]; } message;
		kern_return_t kr = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof message, port, 100, MACH_PORT_NULL);
		if (kr == MACH_MSG_SUCCESS) IODispatchCalloutFromMessage(NULL, &message.header, NULL);
	}
}

static io_service_t first_match(const char *class_name, long vendor, long product)
{
	CFMutableDictionaryRef matching = IOServiceMatching(class_name);
	SInt32 value = vendor;
	CFNumberRef number = CFNumberCreate(NULL, kCFNumberSInt32Type, &value);
	CFDictionarySetValue(matching, CFSTR("idVendor"), number);
	CFRelease(number);
	value = product;
	number = CFNumberCreate(NULL, kCFNumberSInt32Type, &value);
	CFDictionarySetValue(matching, CFSTR("idProduct"), number);
	CFRelease(number);
	return IOServiceGetMatchingService(kIOMasterPortDefault, matching);
}

int main(void)
{
	io_service_t service = first_match("IOUSBDevice", 0x0403, 0x6015);
	CHECK(service != 0);
	if (!service) return 1;

	IOCFPlugInInterface **plugin = NULL;
	SInt32 score = 0;
	kern_return_t kr = IOCreatePlugInInterfaceForService(service, kIOUSBDeviceUserClientTypeID, kIOCFPlugInInterfaceID, &plugin, &score);
	CHECK(kr == KERN_SUCCESS && plugin);
	IOObjectRelease(service);
	if (!plugin) return 1;
	IOUSBDeviceInterface **device = NULL;
	CHECK((*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID), (LPVOID *)&device) == 0 && device);
	IODestroyPlugInInterface(plugin);
	if (!device) return 1;

	CHECK((*device)->USBDeviceOpen(device) == kIOReturnSuccess);

	IOUSBDevRequest request;
	UInt8 latency = 0;
	memset(&request, 0, sizeof request);
	request.bmRequestType = USBmakebmRequestType(kUSBOut, kUSBVendor, kUSBDevice);
	request.bRequest = SIO_SET_LATENCY_TIMER;
	request.wValue = 16;
	request.wIndex = 1;
	IOReturn rc = (*device)->DeviceRequest(device, &request);
	printf("set latency timer: 0x%x\n", rc);
	CHECK(rc == kIOReturnSuccess);

	memset(&request, 0, sizeof request);
	request.bmRequestType = USBmakebmRequestType(kUSBIn, kUSBVendor, kUSBDevice);
	request.bRequest = SIO_GET_LATENCY_TIMER;
	request.wIndex = 1;
	request.wLength = 1;
	request.pData = &latency;
	rc = (*device)->DeviceRequest(device, &request);
	printf("get latency timer: 0x%x value %u\n", rc, latency);
	CHECK(rc == kIOReturnSuccess && request.wLenDone == 1 && latency == 16);

	mach_port_t device_port = MACH_PORT_NULL;
	CHECK((*device)->CreateDeviceAsyncPort(device, &device_port) == kIOReturnSuccess && device_port != MACH_PORT_NULL);
	memset(&request, 0, sizeof request);
	request.bmRequestType = USBmakebmRequestType(kUSBIn, kUSBVendor, kUSBDevice);
	request.bRequest = SIO_GET_LATENCY_TIMER;
	request.wIndex = 1;
	request.wLength = 1;
	request.pData = &latency;
	latency = 0;
	rc = (*device)->DeviceRequestAsync(device, &request, done, NULL);
	CHECK(rc == kIOReturnSuccess);
	wait_for_completion(device_port, 1);
	printf("async get latency timer: result 0x%x, %lu bytes, value %u\n", last_result, last_size, latency);
	CHECK(completions == 1 && last_result == kIOReturnSuccess && last_size == 1 && latency == 16);

	IOUSBFindInterfaceRequest find = { kIOUSBFindInterfaceDontCare, kIOUSBFindInterfaceDontCare, kIOUSBFindInterfaceDontCare, kIOUSBFindInterfaceDontCare };
	io_iterator_t iterator = 0;
	CHECK((*device)->CreateInterfaceIterator(device, &find, &iterator) == kIOReturnSuccess && iterator);
	io_service_t interface_service = IOIteratorNext(iterator);
	CHECK(interface_service != 0);
	IOObjectRelease(iterator);
	if (!interface_service) return 1;

	kr = IOCreatePlugInInterfaceForService(interface_service, kIOUSBInterfaceUserClientTypeID, kIOCFPlugInInterfaceID, &plugin, &score);
	CHECK(kr == KERN_SUCCESS && plugin);
	IOObjectRelease(interface_service);
	if (!plugin) return 1;
	IOUSBInterfaceInterface245 **interface = NULL;
	CHECK((*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID245), (LPVOID *)&interface) == 0 && interface);
	IODestroyPlugInInterface(plugin);
	if (!interface) return 1;

	UInt8 number = 255, endpoints = 0;
	CHECK((*interface)->GetInterfaceNumber(interface, &number) == kIOReturnSuccess && number == 0);
	CHECK((*interface)->GetNumEndpoints(interface, &endpoints) == kIOReturnSuccess && endpoints == 2);

	rc = (*interface)->USBInterfaceOpen(interface);
	printf("interface open: 0x%x\n", rc);
	CHECK(rc == kIOReturnSuccess);

	UInt8 in_pipe = 0, out_pipe = 0;
	for (UInt8 pipe = 1; pipe <= endpoints; pipe++) {
		UInt8 direction, pipe_number, transfer, interval;
		UInt16 packet;
		CHECK((*interface)->GetPipeProperties(interface, pipe, &direction, &pipe_number, &transfer, &packet, &interval) == kIOReturnSuccess);
		printf("pipe %u: dir %u ep %u type %u packet %u\n", pipe, direction, pipe_number, transfer, packet);
		if (direction == kUSBIn && transfer == kUSBBulk) in_pipe = pipe;
		if (direction == kUSBOut && transfer == kUSBBulk) out_pipe = pipe;
	}
	CHECK(in_pipe != 0 && out_pipe != 0);

	UInt8 buffer[512];
	UInt32 size = 64;
	rc = (*interface)->ReadPipeTO(interface, in_pipe, buffer, &size, 500, 1000);
	printf("sync read: 0x%x, %u bytes: %02x %02x\n", rc, size, buffer[0], buffer[1]);
	CHECK(rc == kIOReturnSuccess && size >= 2);

	mach_port_t port = MACH_PORT_NULL;
	CHECK((*interface)->CreateInterfaceAsyncPort(interface, &port) == kIOReturnSuccess && port != MACH_PORT_NULL);

	memset(buffer, 0, sizeof buffer);
	rc = (*interface)->ReadPipeAsync(interface, in_pipe, buffer, 64, done, NULL);
	CHECK(rc == kIOReturnSuccess);
	wait_for_completion(port, 2);
	printf("async read: result 0x%x, %lu bytes: %02x %02x\n", last_result, last_size, buffer[0], buffer[1]);
	CHECK(completions == 2 && last_result == kIOReturnSuccess && last_size >= 2);

	rc = (*interface)->ReadPipeAsync(interface, in_pipe, buffer, 64, done, NULL);
	CHECK(rc == kIOReturnSuccess);
	rc = (*interface)->AbortPipe(interface, in_pipe);
	CHECK(rc == kIOReturnSuccess);
	wait_for_completion(port, 3);
	printf("aborted read: result 0x%x\n", last_result);
	CHECK(completions == 3 && (last_result == kIOReturnAborted || last_result == kIOReturnSuccess));

	size = 64;
	rc = (*interface)->ReadPipe(interface, in_pipe, buffer, &size);
	printf("plain sync read: 0x%x, %u bytes\n", rc, size);
	CHECK(rc == kIOReturnSuccess && size >= 2);

	/* Nothing on an FT232 IN pipe blocks for seconds, since the chip sends a status packet every latency period.
	 * With CTS low and RTS/CTS flow control on, the chip stops draining its transmit buffer and a large bulk write
	 * stalls. The timeout must then fire at the time the guest asked for. */
	memset(&request, 0, sizeof request);
	request.bmRequestType = USBmakebmRequestType(kUSBOut, kUSBVendor, kUSBDevice);
	request.bRequest = SIO_SET_FLOW_CTRL;
	request.wIndex = 0x0100 | 1;
	CHECK((*device)->DeviceRequest(device, &request) == kIOReturnSuccess);
	size = 64;
	rc = (*interface)->ReadPipeTO(interface, in_pipe, buffer, &size, 500, 1000);
	if (rc == kIOReturnSuccess && size >= 2 && (buffer[0] & 0x10)) {
		printf("SKIP timeout check: CTS is asserted, a write would reach the UART\n");
	} else {
		static UInt8 data[2048];
		struct timeval start, end;
		UInt32 length = sizeof data;
		gettimeofday(&start, NULL);
		rc = (*interface)->WritePipeTO(interface, out_pipe, data, length, 3000, 3000);
		gettimeofday(&end, NULL);
		long elapsed = (end.tv_sec - start.tv_sec) * 1000 + (end.tv_usec - start.tv_usec) / 1000;
		printf("stalled write with a 3000 ms timeout: 0x%x after %ld ms\n", rc, elapsed);
		CHECK(rc == kIOUSBTransactionTimeout);
		CHECK(elapsed >= 2800 && elapsed < 4500);
	}
	memset(&request, 0, sizeof request);
	request.bmRequestType = USBmakebmRequestType(kUSBOut, kUSBVendor, kUSBDevice);
	request.bRequest = SIO_RESET;
	request.wValue = 2;
	request.wIndex = 1;
	CHECK((*device)->DeviceRequest(device, &request) == kIOReturnSuccess);
	memset(&request, 0, sizeof request);
	request.bmRequestType = USBmakebmRequestType(kUSBOut, kUSBVendor, kUSBDevice);
	request.bRequest = SIO_SET_FLOW_CTRL;
	request.wIndex = 1;
	CHECK((*device)->DeviceRequest(device, &request) == kIOReturnSuccess);
	size = 64;
	rc = (*interface)->ReadPipe(interface, in_pipe, buffer, &size);
	printf("sync read after the timeout: 0x%x, %u bytes\n", rc, size);
	CHECK(rc == kIOReturnSuccess && size >= 2);

	CHECK((*interface)->USBInterfaceClose(interface) == kIOReturnSuccess);
	(*interface)->Release(interface);
	CHECK((*device)->USBDeviceClose(device) == kIOReturnSuccess);
	(*device)->Release(device);

	printf(failures ? "usbftdi FAILED\n" : "usbftdi ok\n");
	return failures ? 1 : 0;
}
