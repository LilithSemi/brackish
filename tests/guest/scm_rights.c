// Send four descriptors over a unix socket and receive with room for one: one descriptor must arrive, MSG_CTRUNC
// must be set and the kernel must not install the other three in the descriptor table
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	int pair[2], files[4], bad = 0;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0)
		return perror("socketpair"), 1;
	for (int i = 0; i < 4; i++)
		if ((files[i] = open("/dev/null", O_RDONLY)) < 0)
			return perror("open"), 1;

	char byte = 'x';
	struct iovec vector = { &byte, 1 };
	union {
		struct cmsghdr align;
		char buffer[CMSG_SPACE(4 * sizeof(int))];
	} out;
	memset(&out, 0, sizeof(out));
	struct msghdr send_message = { .msg_iov = &vector, .msg_iovlen = 1, .msg_control = out.buffer, .msg_controllen = sizeof(out.buffer) };
	struct cmsghdr *header = CMSG_FIRSTHDR(&send_message);
	header->cmsg_level = SOL_SOCKET;
	header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(files));
	memcpy(CMSG_DATA(header), files, sizeof(files));
	if (sendmsg(pair[0], &send_message, 0) != 1)
		return perror("sendmsg"), 1;

	int next = dup(0);
	close(next);
	union {
		struct cmsghdr align;
		char buffer[CMSG_SPACE(sizeof(int))];
	} in;
	memset(&in, 0, sizeof(in));
	struct msghdr message = { .msg_iov = &vector, .msg_iovlen = 1, .msg_control = in.buffer, .msg_controllen = sizeof(in.buffer) };
	if (recvmsg(pair[1], &message, 0) != 1)
		return perror("recvmsg"), 1;
	header = CMSG_FIRSTHDR(&message);
	if (header == NULL || header->cmsg_type != SCM_RIGHTS || header->cmsg_len != CMSG_LEN(sizeof(int))) {
		printf("scm_rights: no single descriptor message\n");
		bad = 1;
	}
	if (!(message.msg_flags & MSG_CTRUNC)) {
		printf("scm_rights: MSG_CTRUNC missing, flags 0x%x\n", message.msg_flags);
		bad = 1;
	}
	// The received descriptor takes the lowest free number. Nothing else may be open above it.
	int after = dup(0);
	close(after);
	if (after != next + 1) {
		printf("scm_rights: lowest free descriptor %d, want %d\n", after, next + 1);
		bad = 1;
	}
	printf("scm_rights: %s\n", bad ? "failed" : "ok");
	return bad;
}
