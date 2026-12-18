//! Exposes the reported binary version as `MEOW_VERSION`.
//!
//! Normally this is just `CARGO_PKG_VERSION`. The rolling alpha prerelease
//! workflow sets `MEOW_VERSION_SUFFIX` (e.g. `-alpha+abc1234`) so an alpha
//! binary is identifiable in `meow -v` / `meow --version` (issue #565).

fn main() {
    println!("cargo:rerun-if-env-changed=MEOW_VERSION_SUFFIX");
    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let suffix = std::env::var("MEOW_VERSION_SUFFIX").unwrap_or_default();
    println!("cargo:rustc-env=MEOW_VERSION={base}{}", suffix.trim());

    // Android bare-core binary must not DT_NEEDED libc++_shared.so (not a
    // system library). boring-sys links it shared; pull the static
    // archives late (link-lib directives land after the rlibs, unlike
    // RUSTFLAGS link-args) and let --as-needed drop the shared entry.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        if let Ok(ndk) =
            std::env::var("ANDROID_NDK_HOME").or_else(|_| std::env::var("ANDROID_NDK_ROOT"))
        {
            println!(
                "cargo:rustc-link-search=native={ndk}/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android"
            );
        }
        println!("cargo:rustc-link-lib=static=c++_static");
        println!("cargo:rustc-link-lib=static=c++abi");
        // Second pass: c++_static objects pulled above reference
        // __cxa_guard_* from c++abi; archives are single-pass.
        println!("cargo:rustc-link-lib=static=c++abi");
        println!("cargo:rustc-link-lib=static=c++_static");
        println!("cargo:rustc-link-arg=-Wl,--as-needed");
    }
}
