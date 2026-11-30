fn main() {
    println!("cargo:rerun-if-changed=windows-admin.manifest");

    // Week 11: release builds (the installer) ask for administrator rights
    // on start, since bringing the WireGuard tunnel up needs them. Debug
    // builds keep Tauri's default manifest: a requireAdministrator exe
    // can't be launched from a non-elevated `npm run tauri dev` at all.
    let release = std::env::var("PROFILE").is_ok_and(|p| p == "release");
    if release {
        let windows = tauri_build::WindowsAttributes::new()
            .app_manifest(include_str!("windows-admin.manifest"));
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
            .expect("tauri-build failed");
    } else {
        tauri_build::build()
    }
}
