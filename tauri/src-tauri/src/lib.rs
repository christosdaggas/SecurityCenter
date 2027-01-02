// Security Center Tauri - Library root
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

//! Tauri desktop shell for Security Center.
//!
//! The system-facing backend lives in the repository's `src/` tree and is
//! included directly by this crate. Keeping one implementation means firewalld,
//! systemd, GeoIP, validation and storage behaviour cannot drift between the
//! shell and the backend.
//!
//! The backend exposes a slightly wider API surface than this front end uses
//! today (shared helpers, cached accessors and model constructors), so dead
//! code lints are allowed for the included modules as a whole.

#[allow(dead_code)]
#[path = "../../../src/admin/mod.rs"]
mod admin;
#[allow(dead_code)]
#[path = "../../../src/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../../../src/firewall/mod.rs"]
mod firewall;
#[allow(dead_code)]
#[path = "../../../src/models/mod.rs"]
mod models;
#[allow(dead_code)]
#[path = "../../../src/storage.rs"]
mod storage;
#[allow(dead_code)]
#[path = "../../../src/systemd/mod.rs"]
mod systemd;
#[allow(dead_code)]
#[path = "../../../src/validation.rs"]
mod validation;
#[allow(dead_code)]
#[path = "../../../src/version_check.rs"]
mod version_check;

mod autostart;
mod commands;
mod dto;
mod state;
mod tray;

use tauri::{Manager, WindowEvent};

use state::AppState;

fn persist_window_geometry(
    state: &AppState,
    size: tauri::PhysicalSize<u32>,
    scale: f64,
    maximized: bool,
) {
    let logical = size.to_logical::<i32>(scale);
    let Ok(mut settings) = state.settings.lock() else {
        return;
    };
    // A maximized window reports the screen-sized inner geometry. Keep the
    // last restored size so unmaximizing does not leave an oversized window.
    if !maximized {
        if settings.window_width() != logical.width {
            settings.set_window_width(logical.width);
        }
        if settings.window_height() != logical.height {
            settings.set_window_height(logical.height);
        }
    }
    if settings.is_maximized() != maximized {
        settings.set_maximized(maximized);
    }
}

fn save_window_geometry(window: &tauri::Window) {
    let Some(state) = window.try_state::<AppState>() else {
        return;
    };
    let Ok(scale) = window.scale_factor() else {
        return;
    };
    let Ok(size) = window.inner_size() else {
        return;
    };
    let maximized = window.is_maximized().unwrap_or(false);
    persist_window_geometry(&state, size, scale, maximized);
}

fn save_webview_window_geometry(window: &tauri::WebviewWindow) {
    let Some(state) = window.try_state::<AppState>() else {
        return;
    };
    let Ok(scale) = window.scale_factor() else {
        return;
    };
    let Ok(size) = window.inner_size() else {
        return;
    };
    let maximized = window.is_maximized().unwrap_or(false);
    persist_window_geometry(&state, size, scale, maximized);
}

pub fn run() {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::new())
        .setup(|app| {
            commands::monitor::start();
            let state = app.state::<AppState>();
            let settings = state.settings_dto()?;

            if settings.show_tray_icon {
                if let Err(error) = tray::set_enabled(app.handle(), true) {
                    tracing::warn!("Could not create system tray icon: {error}");
                    if let Ok(mut stored) = state.settings.lock() {
                        stored.set_show_tray_icon(false);
                    }
                }
            }

            if let Some(window) = app.get_webview_window("main") {
                // Match the minimum width of the compact dashboard.
                let width = settings.window_width.max(1060);
                if width != 1386 || settings.window_height != 880 {
                    let _ = window.set_size(tauri::LogicalSize::new(width, settings.window_height));
                }
                if settings.is_maximized {
                    let _ = window.maximize();
                }
                if std::env::args().any(|argument| argument == "--minimized")
                    && tray::hide_on_close(app.handle())
                {
                    let _ = window.hide();
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                save_window_geometry(window);
                if tray::hide_on_close(window.app_handle()) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app::app_info,
            commands::app::check_for_updates,
            commands::app::lookup_ip,
            commands::app::world_map,
            commands::monitor::history,
            commands::monitor::monitor_options,
            commands::monitor::clear_history,
            commands::monitor::timers,
            commands::tools::security_checkup,
            commands::tools::network_profiles,
            commands::tools::assign_profile,
            commands::tools::log_mode,
            commands::tools::block_source,
            commands::tools::package_owner,
            commands::tools::export_data,
            commands::backups::snapshots,
            commands::backups::save_snapshot,
            commands::backups::delete_snapshot,
            commands::backups::restore_snapshot,
            commands::firewall::add_port_rules,
            commands::firewall::delete_port_rule,
            commands::firewall::edit_port_rule,
            commands::firewall::enrich_port_names,
            commands::firewall::firewall_snapshot,
            commands::firewall::reload_firewall,
            commands::firewall::set_default_zone,
            commands::firewall::set_panic_mode,
            commands::firewall::set_zone_service,
            commands::network::block_port,
            commands::network::live_connections,
            commands::network::network_counters,
            commands::network::network_exposure,
            commands::network::stop_system_unit,
            commands::settings::get_settings,
            commands::settings::reset_window_state,
            commands::settings::save_window_state,
            commands::settings::update_settings,
            commands::system::execute_quick_action,
            commands::system::list_system_services,
            commands::system::quick_actions,
            commands::system::system_service_action,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Security Center")
        .run(|app, event| {
            // Tray "Quit" exits the process without a window CloseRequested.
            if matches!(event, tauri::RunEvent::ExitRequested { .. }) {
                if let Some(window) = app.get_webview_window("main") {
                    save_webview_window_geometry(&window);
                }
            }
        });
}
