const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    _ = b.option([]const u8, "version", "Brackish version string");

    if (target.result.os.tag != .linux) @panic("Brackish requires a Linux host target");

    const runtime = b.addModule("brackish", .{
        .root_source_file = b.path("lib/brackish.zig"),
        .target = target,
        .optimize = optimize,
    });
    const chorus = b.dependency("chorus", .{ .target = target, .optimize = optimize });
    runtime.addImport("chorus", chorus.module("chorus"));
    const dbus = b.dependency("dbus", .{ .target = target, .optimize = optimize });
    runtime.addImport("dbus", dbus.module("dbus"));
    const palisade = b.dependency("palisade", .{ .target = target, .optimize = optimize });
    runtime.addImport("palisade", palisade.module("palisade"));

    const exe = b.addExecutable(.{
        .name = "brackish",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "brackish", .module = runtime },
                .{ .name = "palisade", .module = palisade.module("palisade") },
            },
        }),
    });

    const lattice = b.dependency("lattice", .{
        .target = target,
        .optimize = optimize,
        .@"client-backends" = @as([]const []const u8, &.{ "wayland", "x11" }),
        .@"compositor-backends" = @as([]const []const u8, &.{"wayland"}),
    });
    const lattice_module = lattice.module("lattice");
    exe.root_module.addImport("lattice", lattice_module);
    exe.root_module.addImport("wayland", lattice_module.import_table.get("wayland").?);
    exe.root_module.addImport("wayland_protocol", lattice_module.import_table.get("wayland_protocol").?);
    b.installArtifact(exe);

    const unit_tests = b.addTest(.{ .root_module = runtime });
    b.step("test", "Test Mach-O loading and Darwin process startup").dependOn(&b.addRunArtifact(unit_tests).step);
}
