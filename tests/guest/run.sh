#!/bin/sh
# Run every guest test under Brackish. Usage: run.sh <brackish> <rootfs> <out dir> [daemon dir]
# The rootfs comes from the puredarwin-test-rootfs package.
set -u
B=$1 ROOTFS=$2 OUT=$3
export BRACKISH_DAEMON_DIR=${4:-$(mktemp -d)}
tests="hello_a64 hello_jit_a64 hello_page_a64 hello_pac_a64 memobj_test memobj_stress kqueue_race notifytest
ipcedge syscalledge taskports attrbulk sandbox_test sigaltnest hello_restart hello_spawn_session rwstress lockstress tsdstress hello_dyld
hello_threads hello_cond hello_dispatch hello_timer hello_ipc hello_pthread_exit hello_ucontext hello_mach_exception condstress"
mkdir -p "$OUT" "$BRACKISH_DAEMON_DIR"
"$B" daemon > "$OUT/daemon.log" 2>&1 &
daemon=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do "$B" list > /dev/null 2>&1 && break; sleep 1; done
"$B" start tests "$ROOTFS" > /dev/null
# launchd empties /tmp while it boots. A test that starts before that loses its files.
sleep 10
fail=0
for t in $tests; do
	timeout 60 "$B" exec tests "/usr/local/bin/$t" > "$OUT/$t.out" 2>&1
	rc=$?
	# hello_dyld exits 3 on purpose.
	want=0
	[ "$t" = hello_dyld ] && want=3
	if [ $rc -eq $want ]; then echo "PASS $t"; else echo "FAIL $t (exit $rc)"; fail=1; fi
done
# root_escape needs a root whose /etc holds links that point at host files: the system tree with an /etc of its own
esc=$OUT/escape-root
rm -rf "$esc"
mkdir -p "$esc/etc"
for e in "$ROOTFS"/*; do
	[ "$(basename "$e")" = etc ] || ln -s "$e" "$esc/$(basename "$e")"
done
echo "pdlinux root passwd" > "$esc/etc/passwd"
ln -s /etc/passwd "$esc/etc/abs-link"
ln -s ../../../../etc/passwd "$esc/etc/up-link"
ln -s / "$esc/etc/dir-link"
ln -s /etc/shadow "$esc/etc/shadow-link"
"$B" start escape "$esc" > /dev/null
sleep 10
timeout 60 "$B" exec escape /usr/local/bin/root_escape > "$OUT/root_escape.out" 2>&1
rc=$?
if [ $rc -eq 0 ]; then echo "PASS root_escape"; else echo "FAIL root_escape (exit $rc)"; fail=1; fi
"$B" stop escape > /dev/null 2>&1
"$B" rm escape > /dev/null 2>&1
"$B" stop tests > /dev/null 2>&1
"$B" rm tests > /dev/null 2>&1
kill $daemon 2> /dev/null
exit $fail
