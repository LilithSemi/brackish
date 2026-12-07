# Runtime behavior and compatibility

Brackish maps the Mach-O images using the host's runtime page size, creates a
Darwin startup stack and commpage, and starts dyld at its `LC_UNIXTHREAD`
entry. On AArch64 Linux with 16 KiB pages and on x86_64 Linux, the
PureDarwin preview's zsh 5.9.1 runs builtins and external utilities such as
`ls`, both interactively and with `-c`. With a running container named
`basic`:

```sh
zig-out/bin/brackish exec basic /bin/zsh -fc 'print -r -- "$ZSH_VERSION"'
zig-out/bin/brackish exec basic /bin/zsh -fi
```

Use `-fi` for a clean interactive prompt while PureDarwin's completion and
history setup still depends on unimplemented operations. A terminal session
supports basic `vi` editing, window resize, `tty`, and guest process listing
with `ps`. Process CPU time is still unavailable.

Process groups, job control, and the full Darwin process and file-descriptor
ABI are still in progress. The runtime translates
ARM64 thread-local reads in the initial images and private executable
library mappings, including slices of universal Mach-O files. It also disables
address authentication in the ARM64 guest child for compatibility with the
current PureDarwin dyld build. Use trusted guest images since the child runs with the host user's
privileges.

On x86_64, the guest `rdtsc` and `rdtscp` instructions trap to Brackish. Brackish
returns a counter from the host `CLOCK_MONOTONIC`, thus `mach_absolute_time`
gives the same nanoseconds as the AArch64 Mach time trap.

[PureDarwin target status](https://puredarwin.org/handbook/targets.html)

On ARM64, `task_set_exception_ports` and `thread_set_exception_ports` accept
`EXCEPTION_DEFAULT`, `EXCEPTION_STATE` and `EXCEPTION_STATE_IDENTITY`, each
with or without `MACH_EXCEPTION_CODES`. A handler that uses an identity
behavior gets the faulting thread and its task as port descriptors. The task
keeps a send right to each handler port, so a handler that waits for
no-senders stays alive until the exception port is cleared.
