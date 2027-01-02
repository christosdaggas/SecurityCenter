// Security Center Tauri - Command modules
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

pub mod app;
pub mod backups;
pub mod firewall;
pub mod monitor;
pub mod network;
pub mod settings;
pub mod system;
pub mod tools;

/// Run a blocking backend operation without ever occupying the UI thread.
pub(crate) async fn blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|error| format!("Background task failed: {error}"))?
}

pub(crate) fn error_chain(error: impl std::fmt::Display) -> String {
    format!("{error:#}")
}
