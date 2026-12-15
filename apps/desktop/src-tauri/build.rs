const COMMANDS: &[&str] = &["connect", "connection_state", "call", "input", "vote", "data_dirs"];

fn main() {
    // Listing the commands generates one permission per command, so the
    // capability file decides which ones the window may call.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)))
        .expect("tauri build script");
}
