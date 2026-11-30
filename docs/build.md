# Build and test

```sh
zig build
zig build test
zig build -Dtarget=x86_64-linux --prefix zig-out/x86_64
```

Run the tests on a Linux host matching the target architecture. The native
startup test checks that Brackish locates a Mach-O executable and its dylinker
inside a temporary root and enters the dylinker with the expected `argc`.
