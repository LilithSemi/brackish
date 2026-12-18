{
  stdenv,
  lib,
  darwinCrossToolchain,
  nativeLd,
  appleSdk,
  libSystem,
  corefoundation,
  iokit,
  src,
  testDmgs ? null,
  targetTriple ? "x86_64-apple-darwin20.4",
}:

# Guest Mach tests, run under Brackish: memory entries, port notifications and edge cases, and on arm64 the
# loader, signal, page and thread checks as well
let
  arm64 = lib.hasPrefix "arm64" targetTriple;
  # freestanding programs that make their own system calls
  statics = lib.optionals arm64 [
    "hello_a64"
    "hello_jit_a64"
    "hello_page_a64"
  ];
  # the arm64e one has pointer authentication instructions of its own
  staticsE = lib.optionals arm64 [ "hello_pac_a64" ];
  dynamics = [
    "memobj_test"
    "memobj_stress"
    "kqueue_race"
    "notifytest"
    "ipcedge"
    "syscalledge"
    "taskports"
    "root_escape"
    "sandbox_test"
    "sigaltnest"
    "siginfo_all"
    "udp_options"
    "scm_rights"
    "kevent_threads"
    "hello_restart"
    "hello_spawn_session"
    "hello_exec_args"
    "rwstress"
    "lockstress"
    "tsdstress"
    "attrbulk"
    "spawn_many"
    "msgstall"
    "regionstall"
    "patchcost"
    "proc_info_speed"
  ]
  ++ lib.optionals arm64 [
    "hello_dyld"
    "hello_threads"
    "hello_lrcpc_patch"
    "hello_sha3_patch"
    "hello_fair"
    "hello_busy"
    "hello_cond"
    "hello_dispatch"
    "hello_timer"
    "hello_ipc"
    "hello_ool_service"
    "hello_pthread_exit"
    "hello_ucontext"
    "hello_mach_exception"
    "hello_mach_exception_identity"
    "hello_exception_handler"
    "hello_bootstrap_root"
    "hello_keychain_lookup"
    "hello_keychain_threads"
    "hello_volume_space"
    "hello_fastpath"
    "hello_fastpath2"
    "hello_mach_rpc"
    "hello_limits"
    "hello_volumes"
    "hello_nullfs"
    "hello_fileport"
    "hello_dmg"
    "condstress"
    "condmix"
    "sendfile_file"
    "unix_bind_length"
    "hello_fair_many"
    "hello_workq_reuse"
    "kevent_timer_threads"
  ];
  # They need a host device, so run.sh runs them only when BRACKISH_TEST_USB is set.
  usbTests = lib.optionals arm64 [
    "usbmatch"
    "usbftdi"
    "usbwatch"
    "usbhold"
  ];
in
stdenv.mkDerivation {
  pname = "brackish-guest-tests";
  version = "0.1";

  inherit src;
  dontUnpack = true;

  buildPhase = ''
    runHook preBuild
    CC=${darwinCrossToolchain}/bin/${targetTriple}-clang
    SDK=${appleSdk}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
    for t in ${toString dynamics}; do
      $CC -isysroot $SDK -mmacosx-version-min=26.5 -O1 -Wall -I${libSystem}/usr/include \
        -fuse-ld=${nativeLd}/bin/ld -nostdlib \
        -Wl,-dylib_file,/usr/lib/system/libdyld.dylib:${libSystem}/usr/lib/system/libdyld.dylib \
        -Wl,-platform_version,macos,26.5,26.5 -L${libSystem}/usr/lib -Wl,-U,_brackish_shim_version \
        $src/$t.c -lSystem -o $t
    done
    for t in ${toString usbTests}; do
      $CC -isysroot $SDK -mmacosx-version-min=26.5 -O1 -Wall -I${libSystem}/usr/include -I${corefoundation}/include \
        -F${iokit}/System/Library/Frameworks -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
        -fuse-ld=${nativeLd}/bin/ld -nostdlib \
        -Wl,-dylib_file,/usr/lib/system/libdyld.dylib:${libSystem}/usr/lib/system/libdyld.dylib \
        -Wl,-platform_version,macos,26.5,26.5 -L${libSystem}/usr/lib -L${corefoundation}/usr/lib \
        $src/$t.c -framework IOKit -lCoreFoundation -lSystem -o $t
    done
    static() { # name, extra flags
      $CC -isysroot $SDK -O1 -ffreestanding -fno-builtin -fno-stack-protector -fuse-ld=${nativeLd}/bin/ld \
        -nostdlib -static -Wl,-e,_start -Wl,-platform_version,macos,26.5,26.5 $2 $src/$1.c -o $1
    }
    for t in ${toString statics}; do static $t; done
    for t in ${toString staticsE}; do static $t "-arch arm64e"; done
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    for t in ${toString (dynamics ++ statics ++ staticsE ++ usbTests)}; do
      install -Dm755 $t $out/usr/local/bin/$t
    done
    ${lib.optionalString (testDmgs != null) ''
      mkdir -p $out/usr/local/share/brackish-test
      cp ${testDmgs}/*.dmg $out/usr/local/share/brackish-test/
    ''}
    runHook postInstall
  '';

  dontFixup = true;

  meta.platforms = lib.platforms.unix;
}
