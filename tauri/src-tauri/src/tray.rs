// Security Center Tauri - System tray
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

const TRAY_ID: &str = "security-center-tray";

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn build(app: &AppHandle) -> Result<(), String> {
    let show_item = MenuItem::with_id(app, "show", "Show Security Center", true, None::<&str>)
        .map_err(|error| format!("Failed to build tray menu: {error}"))?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Security Center", true, None::<&str>)
        .map_err(|error| format!("Failed to build tray menu: {error}"))?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])
        .map_err(|error| format!("Failed to build tray menu: {error}"))?;

    let icon = app
        .default_window_icon()
        .cloned()
        .ok_or_else(|| "Application icon is unavailable".to_string())?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("Security Center")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)
        .map_err(|error| format!("Failed to create tray icon: {error}"))?;

    Ok(())
}

/// Create or remove the tray icon. Called at startup and whenever the
/// "Show system tray icon" preference changes.
pub fn set_enabled(app: &AppHandle, enabled: bool) -> Result<(), String> {
    let existing = app.tray_by_id(TRAY_ID).is_some();
    match (enabled, existing) {
        (true, false) => build(app),
        (false, true) => {
            app.remove_tray_by_id(TRAY_ID);
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Called when the window close button is pressed. Returns true when the app
/// should stay alive in the tray instead of exiting.
pub fn hide_on_close(app: &AppHandle) -> bool {
    app.tray_by_id(TRAY_ID).is_some()
}
