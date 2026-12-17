// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // macOS: the same binary is the tunnel's root helper when started with
    // `--qrypt-root-helper` (macos_helper.rs); it never opens a window.
    #[cfg(target_os = "macos")]
    if let Some(code) = desktop_lib::macos_helper::run_if_requested() {
        std::process::exit(code);
    }
    if let Some(code) = desktop_lib::restore_if_requested() {
        std::process::exit(code);
    }
    desktop_lib::run()
}
