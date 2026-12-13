pub fn enable_screen_share_stealth(window: &tauri::WebviewWindow) {
    let _ = window.set_content_protected(true);
}

pub const MANUAL_SUMMON_HOTKEY: &str = "CommandOrControl+Shift+Space";
