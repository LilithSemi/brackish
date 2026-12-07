# USB passthrough

Brackish can give a guest access to chosen USB devices of the host. The guest uses the normal IOKit API. `IOServiceMatching("IOUSBDevice")` finds the device, `IOCreatePlugInInterfaceForService` loads the IOUSBLib plug-in from `/System/Library/Extensions/IOUSBFamily.kext/Contents/PlugIns/IOUSBLib.bundle`, and the plug-in talks to Brackish through the IOUSBDevice and IOUSBInterface user clients. Brackish implements those user clients on Linux usbfs.

Only the devices on the allowlist of an instance exist for the guest. An instance with an empty allowlist has no IOUSBDevice or IOUSBInterface services.

## Host permissions

Brackish never changes the permissions of a device node. The user that runs the daemon must be able to open `/dev/bus/usb/<bus>/<device>` for reading and writing. Add a udev rule for each device that you want to pass through. A rule that matches one device by vendor, product and serial number:

```
# /etc/udev/rules.d/70-brackish-usb.rules
SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="0403", ATTR{idProduct}=="6015", ATTR{serial}=="D01641", MODE="0660", GROUP="plugdev"
```

`MODE="0660"` with a group works when the user is a member of that group. On a desktop session, `TAG+="uaccess"` gives the permission to the logged in user instead:

```
SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="0403", ATTR{idProduct}=="6015", ATTR{serial}=="D01641", TAG+="uaccess"
```

Reload with `udevadm control --reload` and `udevadm trigger --subsystem-match=usb`. If the node is not writable, a guest that opens the device gets `kIOReturnNotPermitted`.

## Commands

A device spec has one of three forms:

| Form | Example | Matches |
| --- | --- | --- |
| `vendor:product` | `0403:6015` | every device with that vendor and product ID, in hexadecimal |
| bus and port path | `1-1.1` | the device at that place in the host USB tree |
| `serial=<text>` | `serial=D01641` | the device with that serial number |

Prefer the port path or the serial number. A vendor and product pair also matches other devices of the same model.

```
brackish start --usb 1-1.1 work          start an instance with one device allowed
brackish usb attach work serial=D01641   allow another device in a running instance
brackish usb detach work 1-1.1           remove a rule
brackish usb list work                   list the rules and the matching host devices
```

`usb list` prints one `allow` line for each rule and one `device` line for each host device that matches a rule. The device line shows the port path, the IDs, the serial number and `open` or `free`.

The allowlist belongs to the running instance and starts empty. `start --usb` repeats for more than one device. After `detach`, a device that the guest already opened stays open until the guest closes it.

## What the guest can do

Control, bulk and interrupt transfers work, with the synchronous and the asynchronous forms. `ReadPipeAsync`, `WritePipeAsync`, `DeviceRequestAsync` and `ControlRequestAsync` use `IOConnectCallAsyncMethod`. Each asynchronous transfer is a usbfs URB. One reaper thread collects the finished URBs of every open device, and the completion message goes to the wake port of the guest. `AbortPipe` discards the URBs of the pipe with `USBDEVFS_DISCARDURB`, and the guest gets `kIOReturnAborted` for each of them.

Isochronous transfers, streams and low latency buffers return `kIOReturnUnsupported`.

A synchronous transfer is also a URB. The calling guest thread waits in its Mach call, like a thread that waits for a message, and the other guest threads and the tracer keep running. When the URB finishes, the tracer queues the reply to the reply port of the call. The timeout is the completion timeout of the `TO` forms, or the no-data timeout when the completion timeout is zero. The plain forms have no timeout. When the timeout ends, Brackish discards the URB with `USBDEVFS_DISCARDURB` and the guest gets `kIOUSBTransactionTimeout`. The tracer checks timeouts about every 20 ms.

Opening an interface detaches the host driver of that interface. A second opener gets `kIOReturnExclusiveAccess`. Closing the interface, closing the connection, the exit of the guest process and `brackish stop` give the interface back to the host driver. If the Brackish process is killed without a clean stop, the interface stays unbound until the device is unplugged or `echo <bus-port>:1.0 > /sys/bus/usb/drivers_probe` runs as root.

Usbfs errors map to IOReturn codes:

| Linux | IOReturn |
| --- | --- |
| `EPIPE` | `kIOUSBPipeStalled` |
| `ETIMEDOUT` | `kIOUSBTransactionTimeout` |
| `ENODEV` | `kIOReturnNoDevice` |
| `EBUSY` | `kIOReturnExclusiveAccess` |
| `EOVERFLOW` | `kIOReturnOverrun` |
| other | `kIOReturnError` |

## Hotplug

A guest that registers `kIOFirstMatchNotification`, `kIOMatchedNotification` or `kIOTerminatedNotification` for `IOUSBDevice` gets the callbacks when an allowed device appears or disappears. Brackish listens for kernel uevents of the `usb` subsystem. A device that goes away while the guest holds it makes the next call return `kIOReturnNoDevice`.

## Tests

`tests/guest/usbmatch.c` lists the services and reads their properties without opening a user client. `tests/guest/usbftdi.c` drives an FTDI FT232 type chip: a vendor control request in each direction, synchronous and asynchronous bulk reads, a 3 s write timeout on a stalled pipe, an abort, and the release of the interface. Both run in `tests/guest/run.sh` when `BRACKISH_TEST_USB` names the bus and port of the device, for example `BRACKISH_TEST_USB=1-1.1`. The script also checks that the host driver is bound again after the guest stops.
