// Security Center Tauri - Systemd and quick action commands
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

use crate::admin::{ActionCategory, QuickActionsManager, QUICK_ACTIONS};
use crate::dto::{ActionResultDto, QuickActionDto, SystemServiceDto};
use crate::systemd::SystemdClient;

use super::{blocking, error_chain};

#[tauri::command]
pub async fn list_system_services() -> Result<Vec<SystemServiceDto>, String> {
    blocking(|| {
        let mut client = SystemdClient::new();
        client
            .connect()
            .map_err(|error| format!("Not connected to systemd: {error:#}"))?;
        let services = client.list_security_services().map_err(error_chain)?;
        Ok(services.iter().map(SystemServiceDto::from).collect())
    })
    .await
}

#[tauri::command]
pub async fn system_service_action(unit: String, action: String) -> Result<String, String> {
    blocking(move || {
        let mut client = SystemdClient::new();
        client
            .connect()
            .map_err(|error| format!("Not connected to systemd: {error:#}"))?;

        let clean = unit.trim_end_matches(".service");
        match action.as_str() {
            "start" => {
                client.start_service(&unit).map_err(error_chain)?;
                Ok(format!("Started {clean}"))
            }
            "stop" => {
                client.stop_service(&unit).map_err(error_chain)?;
                Ok(format!("Stopped {clean}"))
            }
            "restart" => {
                client.restart_service(&unit).map_err(error_chain)?;
                Ok(format!("Restarted {clean}"))
            }
            "enable" => {
                client.enable_service(&unit).map_err(error_chain)?;
                Ok(format!("Enabled {clean} at boot"))
            }
            "disable" => {
                client.disable_service(&unit).map_err(error_chain)?;
                Ok(format!("Disabled {clean} at boot"))
            }
            // Matches the GTK switch semantics: enabling also starts, and
            // disabling also stops so the visible state never lies.
            "enable-start" => {
                client.enable_service(&unit).map_err(error_chain)?;
                client
                    .start_service(&unit)
                    .map_err(|error| format!("Enabled at boot but failed to start: {error:#}"))?;
                Ok(format!("Started {clean} and enabled at boot"))
            }
            "disable-stop" => {
                client.stop_service(&unit).map_err(error_chain)?;
                client
                    .disable_service(&unit)
                    .map_err(|error| format!("Stopped but failed to disable at boot: {error:#}"))?;
                Ok(format!("Stopped {clean} and disabled at boot"))
            }
            "daemon-reload" => {
                client.daemon_reload().map_err(error_chain)?;
                Ok("Systemd configuration reloaded".to_string())
            }
            other => Err(format!("Unsupported systemd action: {other}")),
        }
    })
    .await
}

#[tauri::command]
pub fn quick_actions() -> Vec<QuickActionDto> {
    QUICK_ACTIONS
        .iter()
        .map(|action| {
            let category = match action.category {
                ActionCategory::Firewall => "firewall",
                ActionCategory::Network => "network",
                ActionCategory::Services => "services",
            };
            QuickActionDto {
                id: action.id.to_string(),
                title: action.title.to_string(),
                description: action.description.to_string(),
                icon: action.icon.to_string(),
                destructive: action.destructive,
                category: category.to_string(),
            }
        })
        .collect()
}

#[tauri::command]
pub async fn execute_quick_action(action_id: String) -> Result<ActionResultDto, String> {
    blocking(move || {
        if action_id == "firewall_runtime_to_permanent" {
            let c = super::monitor::db().map_err(error_chain)?;
            let active: bool = c
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM timers WHERE expires>?)",
                    [super::monitor::now()],
                    |r| r.get(0),
                )
                .map_err(error_chain)?;
            if active {
                return Err(
                    "Wait for temporary rules to expire before saving runtime settings.".into(),
                );
            }
            super::backups::before(
                &mut super::firewall::connect_client()?,
                "Before saving runtime rules",
            )?;
        }
        let mut manager = QuickActionsManager::new();
        let result = manager.execute(&action_id);
        Ok(ActionResultDto {
            success: result.success,
            message: result.message,
        })
    })
    .await
}
