/* Registers first-match and terminated notifications for IOUSBDevice and waits for one of each.
 * run.sh starts it with the device off the allowlist, attaches the device, then detaches it. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <stdio.h>

static int matched, terminated;

static void drain(io_iterator_t iterator, int *counter, const char *label)
{
	io_service_t service;
	while ((service = IOIteratorNext(iterator)) != 0) {
		CFTypeRef vendor = IORegistryEntryCreateCFProperty(service, CFSTR("idVendor"), NULL, 0);
		long long value = 0;
		if (vendor && CFGetTypeID(vendor) == CFNumberGetTypeID()) CFNumberGetValue(vendor, kCFNumberLongLongType, &value);
		if (vendor) CFRelease(vendor);
		printf("%s vendor 0x%llx\n", label, value);
		(*counter)++;
		IOObjectRelease(service);
	}
}

static void on_match(void *refcon, io_iterator_t iterator)
{
	(void)refcon;
	drain(iterator, &matched, "matched");
}

static void on_terminate(void *refcon, io_iterator_t iterator)
{
	(void)refcon;
	drain(iterator, &terminated, "terminated");
}

int main(void)
{
	IONotificationPortRef port = IONotificationPortCreate(kIOMasterPortDefault);
	mach_port_t wake = IONotificationPortGetMachPort(port);
	io_iterator_t match_iterator = 0, terminate_iterator = 0;
	kern_return_t kr = IOServiceAddMatchingNotification(port, kIOFirstMatchNotification, IOServiceMatching("IOUSBDevice"), on_match, NULL, &match_iterator);
	if (kr != KERN_SUCCESS) { printf("first match registration failed 0x%x\n", kr); return 1; }
	kr = IOServiceAddMatchingNotification(port, kIOTerminatedNotification, IOServiceMatching("IOUSBDevice"), on_terminate, NULL, &terminate_iterator);
	if (kr != KERN_SUCCESS) { printf("terminate registration failed 0x%x\n", kr); return 1; }
	on_match(NULL, match_iterator);
	on_terminate(NULL, terminate_iterator);
	printf("armed\n");
	fflush(stdout);
	for (int attempts = 0; attempts < 300 && !(matched && terminated); attempts++) {
		struct { mach_msg_header_t header; char body[512]; } message;
		kr = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof message, wake, 100, MACH_PORT_NULL);
		if (kr == MACH_MSG_SUCCESS) IODispatchCalloutFromMessage(NULL, &message.header, NULL);
	}
	printf(matched == 1 && terminated == 1 ? "usbwatch ok\n" : "usbwatch FAILED matched %d terminated %d\n", matched, terminated);
	return matched == 1 && terminated == 1 ? 0 : 1;
}
