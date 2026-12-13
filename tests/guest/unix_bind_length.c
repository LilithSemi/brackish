// unix_bind_length.c - bind and connect accept a Unix address length larger than sockaddr_un, as libuv passes it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(void)
{
	static const char path[] = "/tmp/unix_bind_length.sock";
	char storage[255] = {0};
	struct sockaddr_un *address = (struct sockaddr_un *)storage;
	address->sun_family = AF_UNIX;
	memcpy(address->sun_path, path, sizeof(path));
	unlink(path);

	int server = socket(AF_UNIX, SOCK_STREAM, 0);
	int bound = bind(server, (struct sockaddr *)storage, sizeof(storage));
	printf("bind with length %zu: result %d\n", sizeof(storage), bound);
	int listening = bound == 0 ? listen(server, 1) : -1;
	int client = socket(AF_UNIX, SOCK_STREAM, 0);
	int connected = listening == 0 ? connect(client, (struct sockaddr *)storage, sizeof(storage)) : -1;
	printf("connect with length %zu: result %d\n", sizeof(storage), connected);
	unlink(path);
	return bound == 0 && listening == 0 && connected == 0 ? 0 : 1;
}
