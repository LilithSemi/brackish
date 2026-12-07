//! Answer the launchd job routines that find the root bootstrap and the bootstrap of a user.
//! Every guest process shares one bootstrap namespace, so the root bootstrap is the caller's own.

const std = @import("std");
const linux = std.os.linux;
const mach = @import("../mach.zig");
const trace_guest_memory = @import("guest_memory.zig");

pub const get_root_id = 436; // get_root_bootstrap
pub const per_user_id = 418; // lookup_per_user_context

const bootstrap_unknown_service = 1102;

pub fn handles(id: u32) bool {
    return id == get_root_id or id == per_user_id;
}

/// Reply to a request on the bootstrap port. A caller that asks for a user's bootstrap gets
/// BOOTSTRAP_UNKNOWN_SERVICE, since the guest runs no launchd for a user.
pub fn message(pid: linux.pid_t, id: u32, address: usize, sent_size: usize, capacity: usize) isize {
    var request: [40]u8 = undefined;
    if (sent_size < 24 or sent_size > request.len or !trace_guest_memory.readGuest(pid, address, request[0..sent_size]))
        return mach.invalid_data;
    var reply: [96]u8 = undefined;
    const bytes = if (id == get_root_id)
        mach.portReply(id, mach.bootstrap_port, &reply)
    else
        mach.vmReply(id, null, null, bootstrap_unknown_service, &reply);
    if (bytes.len > capacity) return mach.receive_too_large;
    return if (trace_guest_memory.writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
}

test "only the two session routines are handled" {
    try std.testing.expect(handles(436));
    try std.testing.expect(handles(418));
    try std.testing.expect(!handles(402));
    try std.testing.expect(!handles(404));
}
