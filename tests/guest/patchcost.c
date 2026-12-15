// patchcost.c - cost of patching one trapping site in a process with few and with many mappings
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// usage: patchcost [expect-patch] [maps]
// Two blocks of distinct SHA3 sites run once each. The second block runs after the process has maps mappings.
// The test prints the time per site and fails when a site gives a wrong value or stays unpatched.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#define SITES 1500

// Each site is eor3 v0, v1, v2, v3 and the block ends with a return.
#define SETUP "movi v1.2d, #0x00ff00ff00ff00ff\nmovi v2.2d, #0xffff0000ffff0000\nmovi v3.2d, #0x00000000ffffffff\n"
#define BODY ".rept 1500\n.inst 0xce020c20\n.endr\numov x0, v0.d[0]\nret\n"

__asm__(".text\n.p2align 4\n.globl _block_a\n_block_a:\n" SETUP BODY
	".p2align 4\n.globl _block_b\n_block_b:\n" SETUP BODY);

extern uint64_t block_a(void);
extern uint64_t block_b(void);

#define V1 0x00ff00ff00ff00ffull
#define V2 0xffff0000ffff0000ull
#define V3 0x00000000ffffffffull

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int patched(uint64_t (*block)(void))
{
	const volatile uint32_t *word = (const uint32_t *)(void *)block + 3;
	int count = 0;
	for (int i = 0; i < SITES; i++)
		count += (word[i] & 0xfc000000) == 0x14000000;
	return count;
}

// Returns microseconds per site. A wrong value in v0 sets *bad.
static double run(uint64_t (*block)(void), int *bad)
{
	double begin = now();
	uint64_t value = block();
	double end = now();
	if (value != (V1 ^ V2 ^ V3))
		*bad = 1;
	return (end - begin) / SITES * 1e6;
}

int main(int argc, char **argv)
{
	int maps = 3000;
	int expect = 0;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "expect-patch") == 0)
			expect = 1;
		else
			maps = atoi(argv[i]);
	}
	const size_t block = 65536;
	int bad = 0;

	double few = run(block_a, &bad);
	char *base = mmap(NULL, (size_t)maps * 2 * block, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if (base == MAP_FAILED)
		return 1;
	for (int i = 0; i < maps; i++)
		munmap(base + ((size_t)i * 2 + 1) * block, block);
	double many = run(block_b, &bad);
	int a = patched(block_a), b = patched(block_b);

	printf("patchcost: %d sites, few maps %.1f us per site, %d maps %.1f us per site, patched %d and %d, %s\n", SITES,
	       few, maps, many, a, b, bad ? "wrong values" : "values ok");
	if (bad)
		return 2;
	if (expect && (a != SITES || b != SITES))
		return 3;
	return 0;
}
