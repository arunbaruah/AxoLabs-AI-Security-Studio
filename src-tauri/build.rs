fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Ensure `synchronization.lib` resolves `WaitOnAddress` / `WakeByAddressAll`
        // before transitive `windows_x86_64_msvc 0.36.1` (`windows.lib`).
        println!("cargo:rustc-link-lib=synchronization");
    }
    tauri_build::build()
}
