// Security Center Tauri - Settings commands
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

use tauri::{AppHandle, State};

use crate::config::{DASHBOARD_MAX_APPS_MAX, DASHBOARD_MAX_APPS_MIN};
use crate::dto::{SettingsDto, SettingsPatch};
use crate::state::AppState;

/// Return the complete persisted settings set. `autostart_on_login` reflects
/// the real .desktop entry rather than a stale JSON flag.
#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<SettingsDto, String> {
    state.settings_dto()
}

/// Apply a patch of user settings. Every field is optional so the frontend can
/// save one control at a time while the same command covers the whole page.
#[tauri::command]
pub fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: SettingsPatch,
) -> Result<SettingsDto, String> {
    if let Some(theme) = patch.theme.as_deref() {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        settings.set_theme(theme);
    }

    if let Some(enabled) = patch.autostart_on_login {
        crate::autostart::set_enabled(enabled)?;
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        settings.set_autostart_on_login(enabled);
    }

    if let Some(enabled) = patch.show_tray_icon {
        crate::tray::set_enabled(&app, enabled)?;
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        settings.set_show_tray_icon(enabled);
    }

    if let Some(visible) = patch.show_connections_overview {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        settings.set_show_connections_overview(visible);
    }

    if let Some(count) = patch.dashboard_max_apps {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        settings
            .set_dashboard_max_apps(count.clamp(DASHBOARD_MAX_APPS_MIN, DASHBOARD_MAX_APPS_MAX));
    }

    if let Some(enabled) = patch.enable_online_ip_lookup {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        settings.set_enable_online_ip_lookup(enabled);
    }

    state.settings_dto()
}

/// Persist the window geometry after resize/maximize. Kept separate from the
/// generic patch because the frontend calls it while the user drags a window
/// edge and it must never fail loudly.
#[tauri::command]
pub fn save_window_state(
    state: State<'_, AppState>,
    width: i32,
    height: i32,
    maximized: bool,
) -> Result<(), String> {
    let width = width.clamp(100, 10000);
    let height = height.clamp(100, 10000);
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "Settings lock poisoned".to_string())?;
    if settings.window_width() != width {
        settings.set_window_width(width);
    }
    if settings.window_height() != height {
        settings.set_window_height(height);
    }
    if settings.is_maximized() != maximized {
        settings.set_maximized(maximized);
    }
    Ok(())
}

#[tauri::command]
pub fn reset_window_state(state: State<'_, AppState>) -> Result<SettingsDto, String> {
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "Settings lock poisoned".to_string())?;
    settings.set_window_width(1386);
    settings.set_window_height(880);
    settings.set_maximized(false);
    drop(settings);
    state.settings_dto()
}
