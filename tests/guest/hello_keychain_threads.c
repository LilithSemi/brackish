// hello_keychain_threads.c - threads look up a generic password at the same time, and each one gets a reply
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef void *xpc_object_t;
typedef void *xpc_connection_t;
typedef const struct _xpc_type_s *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t);
extern const struct _xpc_type_s _xpc_type_dictionary;
xpc_connection_t xpc_connection_create_mach_service(const char *, void *, unsigned long long);
void xpc_connection_set_event_handler(xpc_connection_t, xpc_handler_t);
void xpc_connection_resume(xpc_connection_t);
xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_connection_t, xpc_object_t);
xpc_object_t xpc_dictionary_create(const char *const *, const xpc_object_t *, unsigned long);
void xpc_dictionary_set_uint64(xpc_object_t, const char *, unsigned long long);
void xpc_dictionary_set_data(xpc_object_t, const char *, const void *, unsigned long);
xpc_type_t xpc_get_type(xpc_object_t);
char *xpc_copy_description(xpc_object_t);
void xpc_release(xpc_object_t);

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

#define THREADS 4
#define ROUNDS 10

// SecItemCopyMatching for class genp, account "a", service "s", return data, as the security service gets it.
static const unsigned char query[] = "\x31\x32"
				     "\x30\x0d\x0c\x05" "class" "\x0c\x04" "genp"
				     "\x30\x09\x0c\x04" "acct" "\x0c\x01" "a"
				     "\x30\x09\x0c\x04" "svce" "\x0c\x01" "s"
				     "\x30\x0b\x0c\x06" "r_Data" "\x01\x01\xff";

static atomic_int arrived;
static atomic_int replies;

static void *lookup(void *arg)
{
	int round = (int)(long)arg;
	xpc_connection_t c = xpc_connection_create_mach_service("com.apple.securityd.xpc", 0, 0);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_resume(c);
	xpc_object_t msg = xpc_dictionary_create(0, 0, 0);
	xpc_dictionary_set_uint64(msg, "operation", 1);
	xpc_dictionary_set_data(msg, "query", query, sizeof(query) - 1);
	// All threads send at the same time.
	atomic_fetch_add(&arrived, 1);
	while (atomic_load(&arrived) < THREADS * (round + 1))
		;
	xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, msg);
	if (xpc_get_type(reply) == &_xpc_type_dictionary)
		atomic_fetch_add(&replies, 1);
	else
		printf("round %d: no reply: %s\n", round, xpc_copy_description(reply));
	xpc_release(reply);
	xpc_release(msg);
	// The connection stays open. In the guest, libdispatch can crash when many connections are cancelled.
	return 0;
}

int main(void)
{
	// A request that gets no reply waits forever.
	alarm(50);
	for (int round = 0; round < ROUNDS; round++) {
		pthread_t threads[THREADS];
		for (int i = 0; i < THREADS; i++)
			pthread_create(&threads[i], 0, lookup, (void *)(long)round);
		for (int i = 0; i < THREADS; i++)
			pthread_join(threads[i], 0);
	}
	int ok = atomic_load(&replies) == THREADS * ROUNDS;
	printf("%d of %d lookups got a reply\n%s\n", atomic_load(&replies), THREADS * ROUNDS,
	       ok ? "keychain threads ok" : "keychain threads FAILED");
	return ok ? 0 : 1;
}
