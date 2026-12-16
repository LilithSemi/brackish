#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define BURSTS 250
#define WIDTH 8

static uint64_t seen[BURSTS * WIDTH];
static volatile int32_t seen_count;

static void record(void *context) {
	(void)context;
	uint64_t id = 0;
	pthread_threadid_np(NULL, &id);
	int32_t index = __atomic_fetch_add(&seen_count, 1, __ATOMIC_RELAXED);
	seen[index] = id;
	usleep(200);
}

int main(void) {
	dispatch_queue_t queue = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	for (int burst = 0; burst < BURSTS; burst++) {
		dispatch_group_t group = dispatch_group_create();
		for (int i = 0; i < WIDTH; i++) dispatch_group_async_f(group, queue, NULL, record);
		dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
		dispatch_release(group);
		usleep(2000);
	}
	int distinct = 0;
	for (int i = 0; i < seen_count; i++) {
		int duplicate = 0;
		for (int j = 0; j < i && !duplicate; j++) duplicate = seen[j] == seen[i];
		distinct += !duplicate;
	}
	sleep(7);
	thread_act_array_t threads;
	mach_msg_type_number_t thread_count = 0;
	if (task_threads(mach_task_self(), &threads, &thread_count) != KERN_SUCCESS) {
		printf("task_threads failed\n");
		return 1;
	}
	printf("items %d distinct %d threads after idle %u\n", seen_count, distinct, thread_count);
	if (seen_count != BURSTS * WIDTH) return 1;
	if (distinct > 4 * WIDTH) return 2;
	if (thread_count > 3) return 3;
	return 0;
}
