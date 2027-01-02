// Security Center Tauri - Main Entry Point
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    security_center_tauri_lib::run()
}
