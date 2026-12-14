// hello_sha3_patch.c - SHA3 and SHA512 instructions give the right values, and after the first run a site is a branch.
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
//
// With the argument "expect-patch" the host has no SHA3 and no SHA512, so every site must be patched.
// The test prints the cost of one instruction in nanoseconds.

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct {
	uint64_t v[4][2];
} regs_t;

#define SITE(name, word)                                                                                        \
	__attribute__((noinline)) static void name(regs_t *r)                                                       \
	{                                                                                                           \
		__asm__ volatile("ldp q0, q1, [%0]\n ldp q2, q3, [%0, #32]\n"                                           \
				 ".globl _site_" #name "\n_site_" #name ": .inst " #word "\n"                                   \
				 "str q0, [%0]\n"                                                                              \
				 :                                                                                              \
				 : "r"(r)                                                                                       \
				 : "memory", "v0", "v1", "v2", "v3");                                                           \
	}

// Registers: d is v0, n is v1, m is v2, a is v3.
SITE(eor3, 0xce020c20)
SITE(bcax, 0xce220c20)
SITE(rax1, 0xce628c20)
SITE(xar, 0xce823420) // amount 13
SITE(sha512h, 0xce628020)
SITE(sha512h2, 0xce628420)
SITE(sha512su1, 0xce628820)
SITE(sha512su0, 0xcec08020)

extern const uint32_t site_eor3[], site_bcax[], site_rax1[], site_xar[], site_sha512h[], site_sha512h2[],
	site_sha512su1[], site_sha512su0[];

static uint64_t rotr(uint64_t x, int n)
{
	return (x >> n) | (x << (64 - n));
}

static uint64_t big0(uint64_t x) { return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39); }
static uint64_t big1(uint64_t x) { return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41); }
static uint64_t small0(uint64_t x) { return rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7); }
static uint64_t small1(uint64_t x) { return rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6); }
static uint64_t choose(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (~x & z); }
static uint64_t majority(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (x & z) ^ (y & z); }

static void reference(void (*site)(regs_t *), const regs_t *in, uint64_t out[2])
{
	const uint64_t *d = in->v[0], *n = in->v[1], *m = in->v[2], *a = in->v[3];
	out[0] = d[0];
	out[1] = d[1];
	if (site == eor3) {
		for (int i = 0; i < 2; i++)
			out[i] = n[i] ^ m[i] ^ a[i];
	} else if (site == bcax) {
		for (int i = 0; i < 2; i++)
			out[i] = n[i] ^ (m[i] & ~a[i]);
	} else if (site == rax1) {
		for (int i = 0; i < 2; i++)
			out[i] = n[i] ^ rotr(m[i], 63);
	} else if (site == xar) {
		for (int i = 0; i < 2; i++)
			out[i] = rotr(n[i] ^ m[i], 13);
	} else if (site == sha512h) {
		out[1] += big1(m[1]) + choose(m[1], n[0], n[1]);
		uint64_t e = m[0] + out[1];
		out[0] += big1(e) + choose(e, m[1], n[0]);
	} else if (site == sha512h2) {
		out[1] += big0(m[0]) + majority(n[0], m[1], m[0]);
		out[0] += big0(out[1]) + majority(out[1], m[0], m[1]);
	} else if (site == sha512su1) {
		out[0] += small1(n[0]) + m[0];
		out[1] += small1(n[1]) + m[1];
	} else {
		out[0] += small0(out[1]);
		out[1] += small0(n[0]);
	}
}

static int is_branch(const uint32_t *site)
{
	return (*(const volatile uint32_t *)site & 0xfc000000) == 0x14000000;
}

static uint64_t next(uint64_t *state)
{
	*state ^= *state << 13;
	*state ^= *state >> 7;
	*state ^= *state << 17;
	return *state;
}

typedef void (*site_fn)(regs_t *);

static const site_fn sites[8] = { eor3, bcax, rax1, xar, sha512h, sha512h2, sha512su1, sha512su0 };
static const char *names[8] = { "eor3", "bcax", "rax1", "xar", "sha512h", "sha512h2", "sha512su1", "sha512su0" };
static const uint32_t *const words[8] = { site_eor3, site_bcax, site_rax1, site_xar, site_sha512h, site_sha512h2,
	site_sha512su1, site_sha512su0 };

static void *worker(void *arg)
{
	uint64_t seed = 0x9e3779b97f4a7c15ull * ((uintptr_t)arg + 1);
	for (int i = 0; i < 1000; i++) {
		for (int s = 0; s < 8; s++) {
			regs_t r;
			for (int j = 0; j < 4; j++) {
				r.v[j][0] = next(&seed);
				r.v[j][1] = next(&seed);
			}
			uint64_t want[2];
			reference(sites[s], &r, want);
			sites[s](&r);
			if (r.v[0][0] != want[0] || r.v[0][1] != want[1]) {
				printf("hello_sha3_patch: %s wrong at iteration %d\n", names[s], i);
				return (void *)1;
			}
		}
	}
	return 0;
}

static double nanoseconds_per_call(site_fn site)
{
	regs_t r;
	memset(&r, 0x5a, sizeof(r));
	const int count = 2000;
	struct timespec start, end;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (int i = 0; i < count; i++)
		site(&r);
	clock_gettime(CLOCK_MONOTONIC, &end);
	return ((end.tv_sec - start.tv_sec) * 1e9 + (end.tv_nsec - start.tv_nsec)) / count;
}

int main(int argc, char **argv)
{
	int expect = argc > 1 && strcmp(argv[1], "expect-patch") == 0;
	pthread_t threads[4];
	for (uintptr_t i = 0; i < 4; i++)
		pthread_create(&threads[i], 0, worker, (void *)i);
	int failed = 0;
	for (int i = 0; i < 4; i++) {
		void *result;
		pthread_join(threads[i], &result);
		failed |= result != 0;
	}
	int patched = 0;
	for (int s = 0; s < 8; s++)
		patched += is_branch(words[s]);
	printf("hello_sha3_patch: values %s, %d of 8 sites patched\n", failed ? "wrong" : "ok", patched);
	if (failed)
		return 1;
	if (expect) {
		for (int s = 0; s < 8; s++) {
			if (!is_branch(words[s])) {
				printf("hello_sha3_patch: %s site not patched\n", names[s]);
				return 2;
			}
		}
	}
	printf("hello_sha3_patch: eor3 %.0f ns, sha512h %.0f ns per call\n", nanoseconds_per_call(eor3),
		nanoseconds_per_call(sha512h));
	return 0;
}
