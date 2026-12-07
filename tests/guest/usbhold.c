/* Opens the first interface of the FTDI chip and holds it until the process dies.
 * run.sh kills it and then checks that the host driver is bound again. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	CFMutableDictionaryRef matching = IOServiceMatching("IOUSBInterface");
	io_service_t service = IOServiceGetMatchingService(kIOMasterPortDefault, matching);
	if (!service) { printf("no interface\n"); return 1; }
	IOCFPlugInInterface **plugin = NULL;
	SInt32 score = 0;
	if (IOCreatePlugInInterfaceForService(service, kIOUSBInterfaceUserClientTypeID, kIOCFPlugInInterfaceID, &plugin, &score) != KERN_SUCCESS) return 1;
	IOUSBInterfaceInterface **interface = NULL;
	if ((*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID), (LPVOID *)&interface) != 0) return 1;
	IOReturn rc = (*interface)->USBInterfaceOpen(interface);
	printf("holding: 0x%x\n", rc);
	fflush(stdout);
	if (rc != kIOReturnSuccess) return 1;
	for (;;) sleep(1);
}
