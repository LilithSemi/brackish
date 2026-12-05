const std = @import("std");

pub const DiskImage = @import("brackish/DiskImage.zig");
pub const Ext4 = @import("brackish/Ext4.zig");
pub const JobChannel = @import("brackish/JobChannel.zig");
pub const Environment = @import("brackish/Environment.zig");
pub const Executable = @import("brackish/Executable.zig");
pub const Account = @import("brackish/Account.zig");
pub const AudioOutput = @import("brackish/AudioOutput.zig");
pub const Framebuffer = @import("brackish/Framebuffer.zig");
pub const DesktopInput = @import("brackish/DesktopInput.zig");
pub const X11 = @import("brackish/X11.zig");
pub const exec_argv0 = @import("brackish/startup.zig").exec_argv0;
pub const restoreExecTrace = @import("brackish/ExecHandoff.zig").restore;
pub const enableTimestampCounter = @import("brackish/commpage.zig").enableTimestampCounter;

test {
    std.testing.refAllDecls(AudioOutput);
    _ = DesktopInput;
    _ = Framebuffer;
    _ = X11;
    _ = @import("brackish/tests.zig");
    _ = @import("brackish/startup.zig");
    _ = @import("brackish/trace.zig");
    _ = @import("brackish/trace/events.zig");
    _ = @import("brackish/trace/gpu.zig");
    _ = @import("brackish/trace/guest_memory.zig");
    _ = @import("brackish/trace/iokit.zig");
    _ = @import("brackish/trace/mach.zig");
    _ = @import("brackish/trace/paths.zig");
    _ = @import("brackish/trace/processes.zig");
    _ = @import("brackish/trace/sockets.zig");
    _ = @import("brackish/filesystem.zig");
    _ = @import("brackish/GuestPages.zig");
    _ = @import("brackish/macho.zig");
    _ = @import("brackish/trace/pages.zig");
    _ = @import("brackish/commpage.zig");
    _ = JobChannel;
    _ = @import("brackish/sandbox_profile.zig");
    _ = @import("brackish/descriptor_notification.zig");
    _ = @import("brackish/MachMemoryBacking.zig");
    _ = @import("brackish/TraceMemory.zig");
    _ = @import("brackish/xpc_dictionary.zig");
    _ = @import("brackish/launch_message.zig");
    _ = @import("brackish/keychain_request.zig");
    _ = @import("brackish/keychain_reply.zig");
    _ = @import("brackish/keychain_message.zig");
    _ = @import("brackish/SecretService.zig");
}
