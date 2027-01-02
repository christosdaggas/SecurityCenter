// Security Center Tauri - Desktop autostart
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

//! Manages the freedesktop autostart entry for the Tauri binary. The GTK app's
//! helper writes a fixed command name; this version points at the actual
//! running executable so development and packaged builds both work.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

const APP_ID: &str = "com.chrisdaggas.security-center";
const APP_NAME: &str = "Security Center";

fn autostart_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|path| path.join("autostart"))
}

fn autostart_file() -> Option<PathBuf> {
    autostart_dir().map(|path| path.join(format!("{APP_ID}.desktop")))
}

pub fn is_enabled() -> bool {
    let Some(path) = autostart_file() else {
        return false;
    };
    match fs::read_to_string(path) {
        Ok(content) => !content
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case("Hidden=true")),
        Err(_) => false,
    }
}

fn quote_exec(path: &str) -> String {
    format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    let Some(path) = autostart_file() else {
        return Err("Could not determine the autostart directory".to_string());
    };

    if !enabled {
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|error| format!("Failed to remove autostart entry: {error}"))?;
        }
        return Ok(());
    }

    let directory = path
        .parent()
        .ok_or_else(|| "Autostart path has no parent directory".to_string())?;
    fs::create_dir_all(directory)
        .map_err(|error| format!("Failed to create autostart directory: {error}"))?;

    let executable = std::env::current_exe()
        .map_err(|error| format!("Could not resolve the application path: {error}"))?;
    let exec = quote_exec(&executable.to_string_lossy());

    let desktop = format!(
        "[Desktop Entry]\nName={APP_NAME}\nComment=Manage system security and firewall\nExec={exec}\nIcon={APP_ID}\nTerminal=false\nType=Application\nCategories=System;Security;Settings;\nX-GNOME-Autostart-enabled=true\n"
    );

    let mut file = fs::File::create(&path)
        .map_err(|error| format!("Failed to create autostart entry: {error}"))?;
    file.write_all(desktop.as_bytes())
        .map_err(|error| format!("Failed to write autostart entry: {error}"))?;
    Ok(())
}
