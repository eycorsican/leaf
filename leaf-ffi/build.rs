//! Compiles the C plugins this library is built with, and links the Go plugin
//! bundle when it is asked for.
//!
//! A C plugin linked in rather than loaded is compiled with
//! `LEAF_PLUGIN_STATIC_NAME`, which renames its descriptor function to
//! `leaf_plugin_<name>_get_descriptor` and stops it being exported; see
//! `leaf_plugin_abi.h`. `src/lib.rs` declares that function and registers it.

fn main() {
    #[cfg(feature = "plugin-socks5-c")]
    compile_c_plugin("socks5_c", "../leaf-plugins/socks5-cabi-c/socks5.c");
    #[cfg(feature = "plugin-go-bundle")]
    link_go_bundle();
}

/// Links the bundle scripts/build-go-bundle.sh built for the target. It is
/// built beforehand rather than here so that cargo needs no Go toolchain, and
/// no Go cross-compiler for iOS or Android, in any other build.
#[cfg(feature = "plugin-go-bundle")]
fn link_go_bundle() {
    use std::{env, path::PathBuf};

    println!("cargo:rerun-if-env-changed=LEAF_GO_BUNDLE_DIR");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && target_env == "msvc" {
        panic!(
            "plugin-go-bundle: Go builds its libraries with a GNU toolchain, which an \
             MSVC target cannot link; build for a windows-gnu target, or load the Go \
             plugins as libraries"
        );
    }
    // Android has no c-archive in Go: there the bundle is a shared library,
    // which libleaf.so names as a dependency.
    let (kind, file) = if os == "android" {
        ("dylib", "libleafgo.so")
    } else {
        ("static", "libleafgo.a")
    };
    let dir = env::var_os("LEAF_GO_BUNDLE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            panic!(
                "plugin-go-bundle: set LEAF_GO_BUNDLE_DIR to the directory that holds {} for \
             this target, as scripts/build-go-bundle.sh writes it under target/go-bundle/",
                file
            )
        });
    let lib = dir.join(file);
    if !lib.is_file() {
        panic!(
            "plugin-go-bundle: there is no {} in LEAF_GO_BUNDLE_DIR [{}]",
            file,
            dir.display()
        );
    }
    println!("cargo:rerun-if-changed={}", lib.display());
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib={}=leafgo", kind);
    // What the Go runtime and the standard library the plugins use need from
    // the system. An app that links libleaf.a itself links these too; cargo
    // prints the whole list as `native-static-libs` with
    // `--print native-static-libs`.
    match os.as_str() {
        "macos" | "ios" => {
            println!("cargo:rustc-link-lib=framework=CoreFoundation");
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=resolv");
        }
        "linux" => {
            println!("cargo:rustc-link-lib=pthread");
            println!("cargo:rustc-link-lib=dl");
            println!("cargo:rustc-link-lib=resolv");
        }
        "windows" => {
            println!("cargo:rustc-link-lib=winmm");
            println!("cargo:rustc-link-lib=ws2_32");
        }
        _ => {}
    }
}

#[cfg(feature = "plugin-socks5-c")]
fn compile_c_plugin(name: &str, source: &str) {
    println!("cargo:rerun-if-changed={}", source);
    println!("cargo:rerun-if-changed=../leaf-plugin-abi/include/leaf_plugin_abi.h");
    let mut build = cc::Build::new();
    build
        .file(source)
        .include("../leaf-plugin-abi/include")
        .define("LEAF_PLUGIN_STATIC_NAME", name)
        .warnings(true);
    // MSVC has no -std flag to give; everything else wants C11.
    if !build.get_compiler().is_like_msvc() {
        build.flag("-std=c11");
    }
    build.compile(&format!("leaf_plugin_{}", name));
}
