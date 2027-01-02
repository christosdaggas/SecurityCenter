// Security Center Tauri - Shared application state
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

use std::sync::Mutex;

use crate::config::Settings;
use crate::dto::SettingsDto;

pub struct AppState {
    pub settings: Mutex<Settings>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            settings: Mutex::new(Settings::new()),
        }
    }

    pub fn settings_dto(&self) -> Result<SettingsDto, String> {
        let settings = self
            .settings
            .lock()
            .map_err(|_| "Settings lock poisoned".to_string())?;
        Ok(SettingsDto {
            theme: settings.theme().to_string(),
            autostart_on_login: crate::autostart::is_enabled(),
            show_tray_icon: settings.show_tray_icon(),
            show_connections_overview: settings.show_connections_overview(),
            dashboard_max_apps: settings.dashboard_max_apps(),
            enable_online_ip_lookup: settings.enable_online_ip_lookup(),
            window_width: settings.window_width(),
            window_height: settings.window_height(),
            is_maximized: settings.is_maximized(),
        })
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
