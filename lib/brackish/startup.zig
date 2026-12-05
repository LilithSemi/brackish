const std = @import("std");
const linux = std.os.linux;
pub const exec_argv0 = "brackish:guest-exec";
pub const default_environment = [_][:0]const u8{ "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=/tmp" };

pub const Stack = struct {
    memory: []u8,
    pointer: usize,

    pub fn init(header: ?usize, executable: [:0]const u8, argv0: [:0]const u8, arguments: []const [:0]const u8, environment: []const [:0]const u8, wayland_socket: ?linux.fd_t) !Stack {
        const guard = std.heap.pageSize();
        const result = linux.mmap(null, guard + 8 * 1024 * 1024, .{}, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .STACK = true }, -1, 0);
        if (linux.errno(result) != .SUCCESS) return error.StackMapFailed;
        const memory = @as([*]u8, @ptrFromInt(result))[0 .. guard + 8 * 1024 * 1024];
        errdefer _ = linux.munmap(memory.ptr, memory.len);
        const usable = memory[guard..];
        if (linux.errno(linux.mprotect(usable.ptr, usable.len, .{ .READ = true, .WRITE = true })) != .SUCCESS)
            return error.StackProtectFailed;
        // Leave the lower half of the stack available to dyld and the guest.
        var stack_entry: [88]u8 = undefined;
        const main_stack = try std.fmt.bufPrintSentinel(&stack_entry, "main_stack=0x{x},0x{x},0x{x},0x{x}", .{
            @intFromPtr(usable.ptr) + usable.len,
            usable.len,
            @intFromPtr(memory.ptr),
            memory.len,
        }, 0);
        const pointer = try writeFrame(usable[usable.len / 2 ..], header, executable, argv0, arguments, environment, wayland_socket, main_stack);
        return .{ .memory = memory, .pointer = pointer };
    }

    pub fn deinit(stack: Stack) void {
        _ = linux.munmap(stack.memory.ptr, stack.memory.len);
    }
};

fn writeFrame(memory: []u8, header: ?usize, executable: [:0]const u8, argv0: [:0]const u8, arguments: []const [:0]const u8, environment: []const [:0]const u8, wayland_socket: ?linux.fd_t, main_stack: [:0]const u8) !usize {
    const path_prefix = "executable_path=";
    var socket_entry: [32]u8 = undefined;
    const socket = if (wayland_socket) |fd| try std.fmt.bufPrintSentinel(&socket_entry, "WAYLAND_SOCKET={d}", .{fd}, 0) else null;
    const env_count = environment.len + @intFromBool(socket != null);
    // Header when dyld starts the program, argc, argv including argv[0], argv terminator, envp, apple, and their terminators.
    const header_words: usize = @intFromBool(header != null);
    const word_count = try std.math.add(usize, arguments.len, try std.math.add(usize, 7 + header_words, env_count));
    const table_size = try std.math.mul(usize, word_count, @sizeOf(usize));
    var strings_size = path_prefix.len + 1 + main_stack.len + 1;
    for (environment) |entry| strings_size = try std.math.add(usize, strings_size, entry.len + 1);
    if (socket) |entry| strings_size = try std.math.add(usize, strings_size, entry.len + 1);
    strings_size = try std.math.add(usize, strings_size, argv0.len + 1);
    strings_size = try std.math.add(usize, strings_size, executable.len + 1);
    for (arguments) |arg| strings_size = try std.math.add(usize, strings_size, arg.len + 1);
    const frame_size = try std.math.add(usize, table_size, strings_size);
    if (frame_size > memory.len) return error.GuestArgumentsTooLarge;
    const start = std.mem.alignBackward(usize, @intFromPtr(memory.ptr) + memory.len - frame_size, 16);
    if (start < @intFromPtr(memory.ptr)) return error.GuestArgumentsTooLarge;

    const base: [*]usize = @ptrFromInt(start);
    if (header) |value| base[0] = value;
    const words = base + header_words;
    var strings: [*]u8 = @ptrFromInt(start + table_size);
    words[0] = 1 + arguments.len;
    words[1] = putString(&strings, argv0);
    for (arguments, 2..) |arg, i| words[i] = putString(&strings, arg);
    const end = 2 + arguments.len;
    words[end] = 0;
    for (environment, end + 1..) |entry, i| words[i] = putString(&strings, entry);
    if (socket) |entry| words[end + 1 + environment.len] = putString(&strings, entry);
    const apple = end + 2 + env_count;
    words[apple - 1] = 0;
    words[apple] = @intFromPtr(strings);
    @memcpy(strings[0..path_prefix.len], path_prefix);
    strings += path_prefix.len;
    _ = putString(&strings, executable);
    words[apple + 1] = putString(&strings, main_stack);
    words[apple + 2] = 0;
    return start;
}

fn putString(cursor: *[*]u8, value: [:0]const u8) usize {
    const start = @intFromPtr(cursor.*);
    @memcpy(cursor.*[0 .. value.len + 1], value[0 .. value.len + 1]);
    cursor.* += value.len + 1;
    return start;
}

test "Darwin startup stack contains argv, envp and apple vectors" {
    var buffer: [512]u8 align(16) = undefined;
    const pointer = try writeFrame(&buffer, 0x1000, "/bin/sh", "custom-shell", &.{ "-c", "exit 7" }, &default_environment, null, "main_stack=0x9000,0x8000,0x0,0x9000");
    const words: [*]const usize = @ptrFromInt(pointer);
    try std.testing.expectEqual(@as(usize, 0), pointer % 16);
    try std.testing.expectEqual(@as(usize, 0x1000), words[0]);
    try std.testing.expectEqual(@as(usize, 3), words[1]);
    const expected = [_]?[]const u8{ "custom-shell", "-c", "exit 7", null, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=/tmp", null, "executable_path=/bin/sh", "main_stack=0x9000,0x8000,0x0,0x9000", null };
    for (expected, words[2..][0..expected.len]) |value, word| {
        if (value) |str| {
            try std.testing.expectEqualStrings(str, std.mem.span(@as([*:0]const u8, @ptrFromInt(word))));
        } else try std.testing.expectEqual(@as(usize, 0), word);
    }
}
