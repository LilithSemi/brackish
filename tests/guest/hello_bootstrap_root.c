// hello_bootstrap_root.c - bootstrap_get_root returns a port that reaches the same bootstrap server
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <dlfcn.h>
#include <mach/mach.h>
#include <stdio.h>

extern kern_return_t bootstrap_check_in(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);

#define SERVICE "org.puredarwin.test.bootstrap-root"

int main(void)
{
	kern_return_t (*get_root)(mach_port_t, mach_port_t *) = dlsym(RTLD_DEFAULT, "bootstrap_get_root");
	mach_port_t root = MACH_PORT_NULL, service = MACH_PORT_NULL, found = MACH_PORT_NULL;
	int ok = 1;

	if (get_root == NULL) {
		printf("bootstrap_get_root is missing\n");
		return 1;
	}
	kern_return_t kr = get_root(bootstrap_port, &root);
	printf("bootstrap_get_root %x\n", kr);
	ok &= kr == KERN_SUCCESS && root != MACH_PORT_NULL;

	kr = bootstrap_check_in(bootstrap_port, SERVICE, &service);
	ok &= kr == KERN_SUCCESS;
	kr = bootstrap_look_up(root, SERVICE, &found);
	printf("look up through the root %x\n", kr);
	ok &= kr == KERN_SUCCESS && found != MACH_PORT_NULL;

	printf("%s\n", ok ? "bootstrap root ok" : "bootstrap root FAILED");
	return ok ? 0 : 1;
}
