//! PureDarwin libc entry points used by Zig's I/O implementation in the guest ICD.

const std = @import("std");
const builtin = @import("builtin");

extern "c" fn realloc(memory: ?*anyopaque, size: usize) ?*anyopaque;

const Action = extern struct {
    kind: c_int,
    fd: c_int,
    data: [1032]u8 = @splat(0),
};

const Actions = extern struct {
    capacity: c_int,
    count: c_int,

    fn items(self: *Actions) [*]Action {
        return @ptrCast(@as([*]Actions, @ptrCast(self)) + 1);
    }
};

export fn posix_spawn_file_actions_addfchdir_np(slot: ?*?*Actions, fd: c_int) c_int {
    const out = slot orelse return 22; // EINVAL
    var actions = out.* orelse return 22;
    if (fd < 0 or fd >= 10240) return 9; // EBADF
    if (actions.capacity <= 0 or actions.count < 0 or actions.count > actions.capacity) return 22;
    if (actions.count == actions.capacity) {
        const capacity = std.math.mul(c_int, actions.capacity, 2) catch return 12; // ENOMEM
        const size = @sizeOf(Actions) + @as(usize, @intCast(capacity)) * @sizeOf(Action);
        actions = @ptrCast(@alignCast(realloc(actions, size) orelse return 12));
        actions.capacity = capacity;
        out.* = actions;
    }
    actions.items()[@intCast(actions.count)] = .{ .kind = 6, .fd = fd }; // PSFA_FCHDIR
    actions.count += 1;
    return 0;
}

comptime {
    asm (switch (builtin.cpu.arch) {
            .aarch64 =>
            \\.text
            \\.globl _preadv, _pwritev
            \\_preadv:
            \\    mov x16, #540
            \\    b Lpositioned_vector
            \\_pwritev:
            \\    mov x16, #541
            \\Lpositioned_vector:
            \\    svc #0x80
            \\    b.cc Lpositioned_vector_return
            \\    stp x29, x30, [sp, #-32]!
            \\    mov x29, sp
            \\    str w0, [sp, #16]
            \\    bl ___error
            \\    ldr w9, [sp, #16]
            \\    str w9, [x0]
            \\    mov x0, #-1
            \\    ldp x29, x30, [sp], #32
            \\Lpositioned_vector_return:
            \\    ret
            ,
            .x86_64 =>
            \\.text
            \\.globl _preadv, _pwritev
            \\_preadv:
            \\    movl $0x0200021c, %eax
            \\    jmp Lpositioned_vector
            \\_pwritev:
            \\    movl $0x0200021d, %eax
            \\Lpositioned_vector:
            \\    movq %rcx, %r10
            \\    syscall
            \\    jnc Lpositioned_vector_return
            \\    pushq %rax
            \\    callq ___error
            \\    popq %rdx
            \\    movl %edx, (%rax)
            \\    movq $-1, %rax
            \\Lpositioned_vector_return:
            \\    retq
            ,
            else => @compileError("unsupported PureDarwin guest architecture"),
        });
}
