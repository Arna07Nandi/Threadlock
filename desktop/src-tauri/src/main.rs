#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod stealth;

use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, WindowEvent,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

fn toggle_hud(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("whisper-hud") {
        let visible = window.is_visible().unwrap_or(false);
        if visible {
            let _ = window.hide();
        } else {
            stealth::enable_screen_share_stealth(&window);
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        toggle_hud(app);
                    }
                })
                .build(),
        )
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(|app| {
            if let Some(window) = app.get_webview_window("whisper-hud") {
                stealth::enable_screen_share_stealth(&window);
            }
            let _ = app.global_shortcut().register(stealth::MANUAL_SUMMON_HOTKEY);

            let toggle_item = MenuItem::with_id(app, "toggle", "Show / Hide Threadlock", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Threadlock", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&toggle_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "toggle" => toggle_hud(app),
                    "quit" => app.exit(0),
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _ = tray_builder.build(app);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Threadlock desktop app");
}
