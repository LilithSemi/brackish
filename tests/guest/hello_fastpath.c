// hello_fastpath.c - the tracer publishes the syscall gate and keeps the plain descriptor map
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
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

extern int __ulock_wait(uint32_t, void *, uint64_t, uint32_t);
extern int __ulock_wake(uint32_t, void *, uint64_t);

static uint32_t ulock_word;

static void *waker(void *arg) {
    (void)arg;
    usleep(50000);
    ulock_word = 1;
    __ulock_wake(1, &ulock_word, 0);
    return NULL;
}

static volatile uint32_t restart_word;
static volatile int restart_bad;

static void ignore_signal(int number) { (void)number; }

static void *restart_waiter(void *arg) {
    (void)arg;
    while (restart_word != 1) {
        int result = __ulock_wait(1 | 0x01000000, (void *)&restart_word, 0, 2000000);
        if (result != 0 && result != -4 && result != -60) restart_bad = result ? result : 1000;
        if (restart_bad) break;
    }
    return NULL;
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
    if (brackish_shim_version != 10) { printf("FAIL shim not loaded\n"); return 1; }
    pthread_t thread;
    pthread_create(&thread, NULL, waker, NULL);
    time_t start = time(NULL);
    if (__ulock_wait(1, &ulock_word, 0, 0) != 0 || time(NULL) - start > 1) { printf("FAIL ulock wait\n"); return 1; }
    pthread_join(thread, NULL);
    errno = 0;
    if (__ulock_wake(1, &ulock_word, 0) != -1 || errno != ENOENT) { printf("FAIL ulock wake errno %d\n", errno); return 1; }
    if (__ulock_wake(1 | 0x01000000, &ulock_word, 0) != -ENOENT) { printf("FAIL ulock no errno\n"); return 1; }
    if (__ulock_wait(1, &ulock_word, 1, 1000) != -1 || errno != ETIMEDOUT) { printf("FAIL ulock timeout %d\n", errno); return 1; }
    if (__ulock_wait(1, &ulock_word, 7, 0) != 0) { printf("FAIL ulock value\n"); return 1; }
    struct sigaction action = {0};
    action.sa_handler = ignore_signal;
    sigaction(SIGUSR1, &action, NULL);
    pthread_t waiter;
    pthread_create(&waiter, NULL, restart_waiter, NULL);
    usleep(50000);
    mach_port_t port = pthread_mach_thread_np(waiter);
    for (int i = 0; i < 6; i++) {
        pthread_kill(waiter, SIGUSR1);
        usleep(20000);
        thread_suspend(port);
        usleep(20000);
        thread_resume(port);
        usleep(20000);
    }
    restart_word = 1;
    __ulock_wake(1 | 0x01000000, (void *)&restart_word, 0);
    start = time(NULL);
    pthread_join(waiter, NULL);
    if (restart_bad) { printf("FAIL restart wait %d\n", restart_bad); return 1; }
    if (time(NULL) - start > 1) { printf("FAIL restart slow\n"); return 1; }
    int info = open("/etc/hosts", O_RDONLY);
    int slow = dup(info);
    struct stat fast_stat, slow_stat, path_stat;
    if (info < 0 || !plain(info) || plain(slow)) { printf("FAIL fstat setup\n"); return 1; }
    if (fstat(info, &fast_stat) != 0 || fstat(slow, &slow_stat) != 0 || stat("/etc/hosts", &path_stat) != 0) { printf("FAIL fstat\n"); return 1; }
    if (memcmp(&fast_stat, &slow_stat, sizeof fast_stat) != 0) { printf("FAIL fstat differs from traced\n"); return 1; }
    if (fast_stat.st_size != path_stat.st_size || fast_stat.st_ino != path_stat.st_ino || fast_stat.st_mode != path_stat.st_mode ||
        fast_stat.st_uid != path_stat.st_uid || fast_stat.st_gid != path_stat.st_gid || fast_stat.st_dev != path_stat.st_dev ||
        fast_stat.st_mtimespec.tv_sec != path_stat.st_mtimespec.tv_sec || fast_stat.st_birthtimespec.tv_sec != path_stat.st_birthtimespec.tv_sec) {
        printf("FAIL fstat fields\n");
        return 1;
    }
    errno = 0;
    if (fstat(9999, &fast_stat) != -1 || errno != EBADF) { printf("FAIL fstat badf %d\n", errno); return 1; }
    if (fcntl(info, F_GETFD) != 0 || fcntl(slow, F_GETFD) != 0) { printf("FAIL getfd\n"); return 1; }
    if (fcntl(info, F_SETFD, FD_CLOEXEC) != 0 || fcntl(info, F_GETFD) != FD_CLOEXEC) { printf("FAIL setfd\n"); return 1; }
    if ((fcntl(info, F_GETFL) & O_ACCMODE) != O_RDONLY || fcntl(info, F_GETFL) != fcntl(slow, F_GETFL)) { printf("FAIL getfl\n"); return 1; }
    int duplicate = fcntl(info, F_DUPFD, 50);
    if (duplicate < 50 || plain(duplicate)) { printf("FAIL dupfd %d\n", duplicate); return 1; }
    int writer = open("/tmp/fastpath_flags", O_RDWR | O_CREAT, 0600);
    if (writer < 0 || !plain(writer) || (fcntl(writer, F_GETFL) & O_ACCMODE) != O_RDWR) { printf("FAIL rdwr flags\n"); return 1; }
    fcntl(writer, F_SETFL, O_NONBLOCK);
    if (!(fcntl(writer, F_GETFL) & O_NONBLOCK)) { printf("FAIL nonblock flag\n"); return 1; }
    close(writer);
    unlink("/tmp/fastpath_flags");
    errno = 0;
    if (fcntl(9999, F_GETFD) != -1 || errno != EBADF) { printf("FAIL getfd badf %d\n", errno); return 1; }
    close(duplicate);
    close(slow);
    close(info);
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
