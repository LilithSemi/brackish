/* Lists the IOUSBDevice and IOUSBInterface services that the allowlist admits, and reads their properties.
 * It opens no user client, so it never takes a device from its host driver. Usage: usbmatch [vendor product] */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static int number(io_service_t service, const char *key, long long *out)
{
	CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFTypeRef value = IORegistryEntryCreateCFProperty(service, name, NULL, 0);
	CFRelease(name);
	if (!value) return 0;
	int ok = CFGetTypeID(value) == CFNumberGetTypeID() && CFNumberGetValue(value, kCFNumberLongLongType, out);
	CFRelease(value);
	return ok;
}

static int text(io_service_t service, const char *key, char *out, size_t size)
{
	CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFTypeRef value = IORegistryEntryCreateCFProperty(service, name, NULL, 0);
	CFRelease(name);
	if (!value) return 0;
	int ok = CFGetTypeID(value) == CFStringGetTypeID() && CFStringGetCString(value, out, size, kCFStringEncodingUTF8);
	CFRelease(value);
	return ok;
}

int main(int argc, char **argv)
{
	long long want_vendor = argc > 2 ? strtol(argv[1], NULL, 16) : 0x0403;
	long long want_product = argc > 2 ? strtol(argv[2], NULL, 16) : 0x6015;
	int found = 0;

	CFMutableDictionaryRef matching = IOServiceMatching("IOUSBDevice");
	CHECK(matching != NULL);
	io_iterator_t iterator = 0;
	kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matching, &iterator);
	CHECK(kr == KERN_SUCCESS);
	io_service_t device;
	while ((device = IOIteratorNext(iterator)) != 0) {
		long long vendor = 0, product = 0, location = 0, speed = 0;
		char serial[64] = "";
		CHECK(IOObjectConformsTo(device, "IOUSBDevice"));
		CHECK(number(device, "idVendor", &vendor));
		CHECK(number(device, "idProduct", &product));
		CHECK(number(device, "locationID", &location));
		CHECK(number(device, "Device Speed", &speed));
		text(device, "USB Serial Number", serial, sizeof serial);
		printf("device %04llx:%04llx location 0x%08llx serial '%s'\n", vendor, product, location, serial);
		/* the allowlist holds one device, so a Digilent 0403:6010 must not show */
		CHECK(!(vendor == 0x0403 && product == 0x6010));
		if (vendor == want_vendor && product == want_product) {
			found++;
			CFTypeRef types = IORegistryEntryCreateCFProperty(device, CFSTR("IOCFPlugInTypes"), NULL, 0);
			CHECK(types && CFGetTypeID(types) == CFDictionaryGetTypeID());
			if (types) CFRelease(types);

			IOCFPlugInInterface **plugin = NULL;
			SInt32 score = 0;
			kr = IOCreatePlugInInterfaceForService(device, kIOUSBDeviceUserClientTypeID, kIOCFPlugInInterfaceID, &plugin, &score);
			CHECK(kr == KERN_SUCCESS && plugin);
			if (plugin) {
				IOUSBDeviceInterface **usb = NULL;
				HRESULT hr = (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID), (LPVOID *)&usb);
				CHECK(hr == 0 && usb);
				if (usb) {
					UInt16 v = 0, p = 0;
					UInt32 loc = 0;
					CHECK((*usb)->GetDeviceVendor(usb, &v) == kIOReturnSuccess && v == want_vendor);
					CHECK((*usb)->GetDeviceProduct(usb, &p) == kIOReturnSuccess && p == want_product);
					CHECK((*usb)->GetLocationID(usb, &loc) == kIOReturnSuccess && loc == location);
					UInt8 count = 0;
					CHECK((*usb)->GetNumberOfConfigurations(usb, &count) == kIOReturnSuccess && count >= 1);
					printf("plugin vendor %04x product %04x configs %u\n", v, p, count);
					(*usb)->Release(usb);
				}
				IODestroyPlugInInterface(plugin);
			}
		}
		IOObjectRelease(device);
	}
	IOObjectRelease(iterator);
	CHECK(found == 1);

	matching = IOServiceMatching("IOUSBInterface");
	kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matching, &iterator);
	CHECK(kr == KERN_SUCCESS);
	int interfaces = 0;
	io_service_t interface;
	while ((interface = IOIteratorNext(iterator)) != 0) {
		long long number_value = -1, class_value = -1;
		CHECK(IOObjectConformsTo(interface, "IOUSBInterface"));
		CHECK(number(interface, "bInterfaceNumber", &number_value));
		CHECK(number(interface, "bInterfaceClass", &class_value));
		printf("interface %lld class 0x%02llx\n", number_value, class_value);
		interfaces++;
		IOObjectRelease(interface);
	}
	IOObjectRelease(iterator);
	CHECK(interfaces >= 1);

	printf(failures ? "usbmatch FAILED\n" : "usbmatch ok\n");
	return failures ? 1 : 0;
}
