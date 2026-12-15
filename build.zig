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

    const reexport_tool = b.addExecutable(.{
        .name = "brackish-reexport",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/reexport.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
        }),
    });
    if (target.result.cpu.arch == .aarch64) {
        const shim = b.addLibrary(.{
            .name = "system_kernel",
            .linkage = .dynamic,
            .root_module = b.createModule(.{
                .root_source_file = b.path("shim/libsystem_kernel.zig"),
                .target = b.resolveTargetQuery(.{ .cpu_arch = .aarch64, .os_tag = .macos }),
                .optimize = .ReleaseSmall,
            }),
        });
        shim.root_module.addImport("syscall_gate", b.createModule(.{ .root_source_file = b.path("lib/brackish/syscall_gate.zig") }));
        shim.root_module.addImport("darwin_errno", b.createModule(.{ .root_source_file = b.path("lib/brackish/darwin_errno.zig") }));
        shim.root_module.addImport("darwin_signal", b.createModule(.{ .root_source_file = b.path("lib/brackish/darwin_signal.zig") }));
        shim.root_module.addImport("darwin_stat", b.createModule(.{ .root_source_file = b.path("lib/brackish/darwin_stat.zig") }));
        shim.root_module.addObjectFile(b.path("shim/original.tbd"));
        shim.install_name = "/usr/lib/system/libsystem_kernel.dylib";
        const run_reexport = b.addRunArtifact(reexport_tool);
        run_reexport.addArtifactArg(shim);
        run_reexport.addArg("/System/Library/Brackish/Original/usr/lib/system/libsystem_kernel.dylib");
        const wrapped = run_reexport.addOutputFileArg("libsystem_kernel.dylib");
        b.getInstallStep().dependOn(&b.addInstallFileWithDir(wrapped, .lib, "brackish/aarch64/usr/lib/system/libsystem_kernel.dylib").step);
    }

    const unit_tests = b.addTest(.{ .root_module = runtime });
    const reexport_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tools/reexport.zig"),
        .target = b.graph.host,
    }) });
    const test_step = b.step("test", "Test Mach-O loading and Darwin process startup");
    test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    test_step.dependOn(&b.addRunArtifact(reexport_tests).step);
}
