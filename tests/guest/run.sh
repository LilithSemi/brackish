#!/bin/sh
# Run every guest test under Brackish. Usage: run.sh <brackish> <rootfs> <out dir> [daemon dir]
# The rootfs comes from the puredarwin-test-rootfs package.
# BRACKISH_TEST_USB names one host device by bus-port, such as 1-1.1. It adds the USB tests, which need that device.
set -u
B=$1 ROOTFS=$(readlink -f "$2") OUT=$3
export BRACKISH_DAEMON_DIR=${4:-$(mktemp -d)}
tests="hello_a64 hello_jit_a64 hello_page_a64 hello_pac_a64 memobj_test memobj_stress kqueue_race notifytest
ipcedge syscalledge taskports attrbulk sandbox_test sigaltnest siginfo_all udp_options scm_rights kevent_threads hello_restart hello_spawn_session hello_exec_args rwstress lockstress tsdstress hello_dyld
hello_threads hello_lrcpc_patch hello_sha3_patch hello_fair hello_busy hello_cond hello_dispatch hello_timer hello_ipc hello_ool_service hello_pthread_exit hello_ucontext hello_mach_exception hello_mach_exception_identity hello_exception_handler hello_bootstrap_root hello_volume_space hello_fastpath hello_fastpath2 hello_mach_rpc hello_nullfs hello_fileport condstress condmix sendfile_file unix_bind_length hello_fair_many hello_workq_reuse kevent_timer_threads msgstall regionstall patchcost proc_info_speed"
mkdir -p "$OUT" "$BRACKISH_DAEMON_DIR"
# The guest keychain bridge turns on when a session bus socket exists. A socket that nobody answers keeps the tests away from the host keyring.
bus=
if command -v socat > /dev/null 2>&1; then
	busdir=$(mktemp -d)
	socat UNIX-LISTEN:"$busdir/bus",fork /dev/null > /dev/null 2>&1 &
	bus=$!
	export DBUS_SESSION_BUS_ADDRESS=unix:path="$busdir/bus"
else
	unset DBUS_SESSION_BUS_ADDRESS
fi
unset XDG_RUNTIME_DIR
"$B" daemon > "$OUT/daemon.log" 2>&1 &
daemon=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do "$B" list > /dev/null 2>&1 && break; sleep 1; done
if [ -n "${BRACKISH_TEST_USB:-}" ]; then
	"$B" start --usb "$BRACKISH_TEST_USB" tests "$ROOTFS" > /dev/null
else
	"$B" start tests "$ROOTFS" > /dev/null
fi
# launchd empties /tmp while it boots. A test that starts before that loses its files.
sleep 10
fail=0
for t in $tests; do
	# A host without LRCPC2 emulates the guest instructions, so the test requires patched sites.
	extra=
	[ "$t" = hello_lrcpc_patch ] && ! grep -q ilrcpc /proc/cpuinfo && extra=expect-patch
	[ "$t" = hello_sha3_patch ] && ! grep -qwE "sha3|sha512" /proc/cpuinfo && extra=expect-patch
	[ "$t" = patchcost ] && ! grep -qwE "sha3|sha512" /proc/cpuinfo && extra=expect-patch
	timeout 60 "$B" exec tests "/usr/local/bin/$t" $extra > "$OUT/$t.out" 2>&1
	rc=$?
	# hello_dyld exits 3 on purpose.
	want=0
	[ "$t" = hello_dyld ] && want=3
	if [ $rc -eq $want ]; then echo "PASS $t"; else echo "FAIL $t (exit $rc)"; fail=1; fi
done
if [ -n "$bus" ]; then
	timeout 60 "$B" exec tests /usr/local/bin/hello_keychain_lookup > "$OUT/hello_keychain_lookup.out" 2>&1
	rc=$?
	if [ $rc -eq 0 ]; then echo "PASS hello_keychain_lookup"; else echo "FAIL hello_keychain_lookup (exit $rc)"; fail=1; fi
	timeout 60 "$B" exec tests /usr/local/bin/hello_keychain_threads > "$OUT/hello_keychain_threads.out" 2>&1
	rc=$?
	if [ $rc -eq 0 ]; then echo "PASS hello_keychain_threads"; else echo "FAIL hello_keychain_threads (exit $rc)"; fail=1; fi
else
	echo "SKIP hello_keychain_lookup hello_keychain_threads (no socat)"
fi
if [ -n "${BRACKISH_TEST_USB:-}" ]; then
	for t in usbmatch usbftdi; do
		timeout 60 "$B" exec tests "/usr/local/bin/$t" > "$OUT/$t.out" 2>&1
		rc=$?
		if [ $rc -eq 0 ]; then echo "PASS $t"; else echo "FAIL $t (exit $rc)"; fail=1; fi
	done
	# Hotplug: the guest watches while the device leaves and comes back.
	"$B" usb detach tests "$BRACKISH_TEST_USB" > /dev/null
	timeout 40 "$B" exec tests /usr/local/bin/usbwatch > "$OUT/usbwatch.out" 2>&1 &
	watcher=$!
	sleep 6
	"$B" usb attach tests "$BRACKISH_TEST_USB" > /dev/null
	sleep 3
	"$B" usb detach tests "$BRACKISH_TEST_USB" > /dev/null
	wait $watcher
	rc=$?
	if [ $rc -eq 0 ]; then echo "PASS usbwatch"; else echo "FAIL usbwatch (exit $rc)"; fail=1; fi
	# A guest that still holds the interface when the instance stops must not keep the device from the host.
	"$B" usb attach tests "$BRACKISH_TEST_USB" > /dev/null
	timeout 300 "$B" exec tests /usr/local/bin/usbhold > "$OUT/usbhold.out" 2>&1 &
	claimed=0
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		sleep 2
		if [ "$(basename "$(readlink "/sys/bus/usb/devices/$BRACKISH_TEST_USB:1.0/driver")")" = usbfs ]; then claimed=1; break; fi
	done
	if [ $claimed -eq 1 ]; then echo "PASS usbhold claims the interface"; else echo "FAIL usbhold claims the interface"; fail=1; fi
fi
# Disk images: hdiutil in the guest unpacks the volume and mounts it read-only under /Volumes. The first attach starts diskimagesd on demand.
imgdir=usr/local/share/brackish-test
if [ -e "$ROOTFS/$imgdir/hfs.dmg" ]; then
	for img in hfs.dmg apfs.dmg; do
		timeout 180 "$B" exec tests /usr/local/bin/hello_dmg "/$imgdir/$img" > "$OUT/hello_dmg-$img.out" 2>&1
		rc=$?
		if [ $rc -eq 0 ]; then echo "PASS hello_dmg $img"; else echo "FAIL hello_dmg $img (exit $rc)"; fail=1; fi
	done
	# The same through the host command, which binds the host file into the guest first.
	timeout 180 "$B" dmg attach tests "$ROOTFS/$imgdir/hfs.dmg" > "$OUT/dmg-attach.out" 2>&1
	rc=$?
	mnt=$(sed -n 's|^.*\t\(/Volumes/.*\)$|\1|p' "$OUT/dmg-attach.out" | head -n 1)
	if [ $rc -eq 0 ] && [ -n "$mnt" ] && "$B" exec tests /bin/cat "$mnt/hello.txt" 2>&1 | grep -q "hello from the image"; then
		echo "PASS dmg attach (host)"
	else
		echo "FAIL dmg attach (host, exit $rc)"; fail=1
	fi
	if [ -n "$mnt" ] && timeout 60 "$B" dmg detach tests "$mnt" >> "$OUT/dmg-attach.out" 2>&1 &&
		! "$B" exec tests /bin/cat "$mnt/hello.txt" > /dev/null 2>&1; then
		echo "PASS dmg detach (host)"
	else
		echo "FAIL dmg detach (host)"; fail=1
	fi
else
	echo "SKIP hello_dmg (rootfs has no test images)"
fi
# Limits need a delegated cgroup for the daemon and at least two CPUs.
if [ "$(nproc)" -ge 2 ] && "$B" start limits "$ROOTFS" --cpus 2 --memory 2G > "$OUT/limits-start.log" 2>&1; then
	sleep 10
	"$B" exec limits /usr/local/bin/hello_limits 2 2147483648 > "$OUT/hello_limits.out" 2>&1
	first=$?
	"$B" update limits --cpus 1 >> "$OUT/hello_limits.out" 2>&1
	updated=$?
	"$B" exec limits /usr/local/bin/hello_limits 1 2147483648 >> "$OUT/hello_limits.out" 2>&1
	second=$?
	if [ $first -eq 0 ] && [ $updated -eq 0 ] && [ $second -eq 0 ]; then echo "PASS hello_limits"; else echo "FAIL hello_limits (exit $first $updated $second)"; fail=1; fi
	"$B" stop limits > /dev/null 2>&1
	"$B" rm limits > /dev/null 2>&1
else
	echo "SKIP hello_limits ($(head -n 1 "$OUT/limits-start.log" 2> /dev/null))"
fi
# Volumes: a host directory, a read-only host directory and a named volume. A restart without -v mounts them again.
vols=$(cd "$OUT" && pwd)
rm -rf "$vols/vol-rw" "$vols/vol-ro"
mkdir -p "$vols/vol-rw" "$vols/vol-ro"
echo seed > "$vols/vol-ro/seed"
vrc=0
vrun() {
	"$B" exec volumes /usr/local/bin/hello_volumes /Volumes/rw /Volumes/ro /Volumes/named >> "$OUT/hello_volumes.out" 2>&1
}
: > "$OUT/hello_volumes.out"
if "$B" start volumes "$ROOTFS" -v "$vols/vol-rw:/Volumes/rw" -v "$vols/vol-ro:/Volumes/ro:ro" -v named:/Volumes/named >> "$OUT/hello_volumes.out" 2>&1; then
	sleep 10
	vrun || vrc=1
	[ -f "$vols/vol-rw/guest-file" ] || vrc=1
	[ -e "$vols/vol-ro/denied" ] && vrc=1
	"$B" volume ls 2>&1 | grep -qx named || vrc=1
	"$B" volume rm named >> "$OUT/hello_volumes.out" 2>&1 && vrc=1
	"$B" stop volumes > /dev/null 2>&1
	rm -f "$vols/vol-rw/guest-file"
	if "$B" start volumes "$ROOTFS" >> "$OUT/hello_volumes.out" 2>&1; then
		sleep 10
		vrun || vrc=1
		[ -f "$vols/vol-rw/guest-file" ] || vrc=1
	else
		vrc=1
	fi
	"$B" stop volumes > /dev/null 2>&1
	"$B" rm volumes > /dev/null 2>&1
	"$B" volume rm named >> "$OUT/hello_volumes.out" 2>&1 || vrc=1
else
	vrc=1
fi
if [ $vrc -eq 0 ]; then echo "PASS hello_volumes"; else echo "FAIL hello_volumes"; fail=1; fi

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
if [ -n "${BRACKISH_TEST_USB:-}" ]; then
	# The host driver must be back after the guest let go of the interface.
	sleep 1
	if [ -e "/sys/bus/usb/devices/$BRACKISH_TEST_USB:1.0/driver" ]; then echo "PASS usb host driver reattached"; else echo "FAIL usb host driver reattached"; fail=1; fi
fi
"$B" rm tests > /dev/null 2>&1
kill $daemon 2> /dev/null
[ -n "$bus" ] && kill $bus 2> /dev/null
exit $fail
