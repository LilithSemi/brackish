// hello_keychain_lookup.c - the security service can be looked up, which sends no request to it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <stdio.h>

extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);

int main(void)
{
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_look_up(bootstrap_port, "com.apple.securityd.xpc", &port);
	printf("look up of the security service %x\n", kr);
	int ok = kr == KERN_SUCCESS && port != MACH_PORT_NULL;
	printf("%s\n", ok ? "keychain lookup ok" : "keychain lookup FAILED");
	return ok ? 0 : 1;
}
