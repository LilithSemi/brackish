// hello_fastpath.c - the tracer publishes the syscall gate and keeps the plain descriptor map
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

#define COMMPAGE_GATE ((volatile uint64_t *)(0x0000000fffffc000ULL + 0xff0))
#define BITMAP ((volatile uint8_t *)0x0000000ffff10000ULL)

static int plain(int fd) { return (BITMAP[fd / 8] >> (fd % 8)) & 1; }

static long gate_call(long number, long first) {
    register long x0 __asm__("x0") = first;
    register long x8 __asm__("x8") = number;
    register long x16 __asm__("x16") = 20;
    __asm__ volatile("blr %3" : "+r"(x0) : "r"(x8), "r"(x16), "r"(*COMMPAGE_GATE) : "x30", "memory", "cc");
    return x0;
}

int main(void) {
    if (*COMMPAGE_GATE != 0x0000000ffff00000ULL) { printf("FAIL gate %llx\n", (unsigned long long)*COMMPAGE_GATE); return 1; }
    long skipped = gate_call(172, 12345);
    if (skipped != -38) { printf("FAIL gate getpid %ld\n", skipped); return 1; }
    int fd = open("/etc/hosts", O_RDONLY);
    if (fd < 0 || !plain(fd)) { printf("FAIL open mark %d\n", fd); return 1; }
    int copy = dup2(fd, 40);
    if (copy != 40 || plain(40)) { printf("FAIL dup2 target marked\n"); return 1; }
    close(fd);
    if (plain(fd)) { printf("FAIL close kept mark\n"); return 1; }
    int app = open("/tmp/fastpath_append", O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (app < 0 || plain(app)) { printf("FAIL append marked %d\n", app); return 1; }
    close(app);
    int pf = open("/tmp/fastpath_plain", O_WRONLY | O_CREAT, 0600);
    if (pf < 0 || !plain(pf)) { printf("FAIL plain write open not marked %d\n", pf); return 1; }
    fcntl(pf, F_SETFL, O_APPEND);
    if (plain(pf)) { printf("FAIL setfl append kept mark\n"); return 1; }
    close(pf);
    unlink("/tmp/fastpath_append");
    unlink("/tmp/fastpath_plain");
    int pipes[2];
    pipe(pipes);
    if (plain(pipes[0])) { printf("FAIL pipe marked\n"); return 1; }
    char buffer[16];
    int file = open("/etc/hosts", O_RDONLY);
    if (pread(file, buffer, 4, 0) != 4) { printf("FAIL pread\n"); return 1; }
    if (lseek(file, 0, SEEK_END) <= 0) { printf("FAIL lseek\n"); return 1; }
    close(file);
    errno = 0;
    if (read(file, buffer, 1) != -1 || errno != EBADF) { printf("FAIL closed read errno %d\n", errno); return 1; }
    int queue = kqueue();
    errno = 0;
    if (read(queue, buffer, 1) != -1 || errno == 0) { printf("FAIL kqueue read\n"); return 1; }
    extern const unsigned int brackish_shim_version;
    if (brackish_shim_version != 2) { printf("FAIL shim not loaded\n"); return 1; }
    int shared = open("/etc/hosts", O_RDONLY);
    pid_t child = fork();
    if (child == 0) {
        char head[4];
        int good = shared >= 0 && plain(shared) && pread(shared, head, 4, 0) == 4 && lseek(shared, 0, SEEK_END) > 0;
        _exit(good ? 0 : 1);
    }
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) { printf("FAIL fork child fast read\n"); return 1; }
    close(shared);
    int reused = open("/etc/hosts", O_RDONLY);
    close(reused);
    int reuse_pipe[2];
    if (pipe(reuse_pipe) != 0 || reuse_pipe[0] != reused || plain(reused)) { printf("FAIL reuse setup %d\n", reuse_pipe[0]); return 1; }
    if (write(reuse_pipe[1], "x", 1) != 1 || read(reuse_pipe[0], buffer, 1) != 1 || buffer[0] != 'x') { printf("FAIL reused pipe io\n"); return 1; }
    close(reuse_pipe[0]);
    close(reuse_pipe[1]);
    int reuse_queue = kqueue();
    if (reuse_queue != reused || plain(reuse_queue)) { printf("FAIL reuse kqueue %d\n", reuse_queue); return 1; }
    close(reuse_queue);
    printf("PASS\n");
    return 0;
}
