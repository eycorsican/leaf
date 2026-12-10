//! Standalone build for the SOCKS5 Zig plugin.
//!
//! `zig build` produces the shared library under `zig-out`, and `zig build
//! test` runs the unit tests in `src/main.zig`. leaf's end-to-end harness
//! builds it the same way, with `--prefix`, and copies the library out.
//!
//! The ABI header is translated here and imported as the module `c`, rather
//! than with `@cImport`, which Zig 0.17 removed. Works on 0.16 and 0.17.

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const abi = b.addTranslateC(.{
        .root_source_file = b.path("../../leaf-plugin-abi/include/leaf_plugin_abi.h"),
        .target = target,
        .optimize = optimize,
    });

    const module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        // libc for the allocator.
        .link_libc = true,
        .imports = &.{.{ .name = "c", .module = abi.createModule() }},
    });

    const library = b.addLibrary(.{
        .name = "socks5_cabi_zig",
        .root_module = module,
        .linkage = .dynamic,
    });
    b.installArtifact(library);

    const unit_tests = b.addTest(.{ .root_module = module });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run the plugin's unit tests");
    test_step.dependOn(&run_unit_tests.step);
}
