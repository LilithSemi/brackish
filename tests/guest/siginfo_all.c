// SA_SIGINFO handlers for the signals that a Go program installs: each one must see its own signo, and the sender pid
// when the process or one of its threads sent it
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static const int signals[] = { SIGURG, SIGIO, SIGTSTP, SIGCONT, SIGTTIN, SIGTTOU, SIGINFO };
#define COUNT (int)(sizeof(signals) / sizeof(signals[0]))

static volatile int seen_signo[COUNT], seen_pid[COUNT], seen_code[COUNT], seen_count[COUNT];

static void on_signal(int sig, siginfo_t *info, void *context)
{
	for (int i = 0; i < COUNT; i++) {
		if (signals[i] != sig)
			continue;
		seen_signo[i] = info->si_signo;
		seen_pid[i] = info->si_pid;
		seen_code[i] = info->si_code;
		seen_count[i]++;
	}
}

static int check(const char *how, int i, int want_pid)
{
	if (seen_count[i] != 1 || seen_signo[i] != signals[i] || (want_pid > 0 && seen_pid[i] != want_pid) || seen_code[i] != 0x10001) {
		printf("siginfo_all: %s signal %d: count %d signo %d pid %d (want %d) code 0x%x\n", how, signals[i], seen_count[i],
			seen_signo[i], seen_pid[i], want_pid, seen_code[i]);
		return 1;
	}
	return 0;
}

static void reset(int i)
{
	seen_signo[i] = seen_pid[i] = seen_code[i] = seen_count[i] = 0;
}

int main(void)
{
	int bad = 0;
	struct sigaction action = { .sa_sigaction = on_signal, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART };
	sigemptyset(&action.sa_mask);
	for (int i = 0; i < COUNT; i++)
		if (sigaction(signals[i], &action, NULL))
			return perror("sigaction"), 1;
	for (int i = 0; i < COUNT; i++) {
		// the way Go preempts a thread
		if (pthread_kill(pthread_self(), signals[i]))
			return perror("pthread_kill"), 1;
		bad |= check("pthread_kill", i, getpid());
		reset(i);
		if (kill(getpid(), signals[i]))
			return perror("kill"), 1;
		bad |= check("kill", i, getpid());
		reset(i);
	}
	// the sender pid of another process does not reach the guest, so only signo and code are checked
	for (int i = 0; i < COUNT; i++) {
		pid_t parent = getpid();
		pid_t child = fork();
		if (child < 0)
			return perror("fork"), 1;
		if (child == 0)
			_exit(kill(parent, signals[i]) ? 1 : 0);
		int status;
		waitpid(child, &status, 0);
		bad |= check("child", i, -1);
		reset(i);
	}
	printf("siginfo_all: %s\n", bad ? "failed" : "ok");
	return bad;
}
