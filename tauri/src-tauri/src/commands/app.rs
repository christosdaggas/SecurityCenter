// Security Center Tauri - App-level commands
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

use std::sync::OnceLock;

use tauri::State;

use crate::dto::{AppInfoDto, IpDetailsDto, MapCountryDto, MapRingDto, UpdateInfoDto, WorldMapDto};
use crate::state::AppState;

use super::blocking;

#[tauri::command]
pub fn app_info() -> AppInfoDto {
    AppInfoDto {
        version: env!("CARGO_PKG_VERSION").to_string(),
        name: "Security Center".to_string(),
        developer: "Christos A. Daggas".to_string(),
        website: "https://chrisdaggas.com".to_string(),
        issue_url: "https://github.com/christosdaggas/SecurityCenter/issues".to_string(),
        license: "MIT + Commons Clause 1.0".to_string(),
    }
}

#[tauri::command]
pub async fn check_for_updates() -> Option<UpdateInfoDto> {
    crate::version_check::check_for_update(env!("CARGO_PKG_VERSION"))
        .await
        .map(|info| UpdateInfoDto {
            latest_version: info.latest_version,
            download_url: info.download_url,
            release_name: info.release_name,
        })
}

#[tauri::command]
pub async fn lookup_ip(state: State<'_, AppState>, ip: String) -> Result<IpDetailsDto, String> {
    if !state.settings_dto()?.enable_online_ip_lookup {
        return Err("Online IP lookups are disabled in Preferences".to_string());
    }
    let address = ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| format!("Invalid IP address: {ip}"))?;
    blocking(move || {
        crate::admin::lookup_ip_online(address)
            .map(IpDetailsDto::from)
            .map_err(|error| format!("{error:#}"))
    })
    .await
}

static WORLD_MAP: OnceLock<WorldMapDto> = OnceLock::new();

#[tauri::command]
pub fn world_map() -> WorldMapDto {
    WORLD_MAP.get_or_init(build_world_map).clone()
}

fn build_world_map() -> WorldMapDto {
    type WorldData = world_data::world_data_types::data::WorldData;
    let data: WorldData = world_data::load();
    let mut countries: Vec<MapCountryDto> = data
        .countries
        .values()
        .filter_map(|country| {
            let iso = country.iso_a2.to_uppercase();
            if iso.len() != 2 {
                return None;
            }

            let mut rings: Vec<MapRingDto> = Vec::new();
            for polygon in &country.polygons {
                append_ring(
                    &mut rings,
                    polygon
                        .exterior()
                        .0
                        .iter()
                        .map(|c| (c.x as f64, c.y as f64)),
                );
                for hole in polygon.interiors() {
                    append_ring(&mut rings, hole.0.iter().map(|c| (c.x as f64, c.y as f64)));
                }
                if rings.len() > 80 {
                    break;
                }
            }

            if rings.is_empty() {
                return None;
            }

            Some(MapCountryDto {
                iso,
                name: country.common_name.clone(),
                rings,
            })
        })
        .collect();

    countries.sort_by(|a, b| a.name.cmp(&b.name));

    WorldMapDto {
        width: 1000.0,
        height: 500.0,
        countries,
    }
}

/// Project a lon/lat ring and simplify it for display. Rings are split where
/// they cross the antimeridian so Russia/Fiji/Alaska do not draw a streak
/// across the entire map.
fn append_ring<I>(rings: &mut Vec<MapRingDto>, coordinates: I)
where
    I: Iterator<Item = (f64, f64)>,
{
    const MIN_DISTANCE: f64 = 1.1;
    const MAX_POINTS: usize = 220;

    let mut segment: Vec<[f32; 2]> = Vec::new();
    let mut previous_lon: Option<f64> = None;
    let mut last_kept: Option<[f32; 2]> = None;

    let mut flush = |segment: &mut Vec<[f32; 2]>| {
        if segment.len() >= 3 {
            if segment.len() > MAX_POINTS {
                let step = (segment.len() as f64 / MAX_POINTS as f64).ceil() as usize;
                let reduced: Vec<[f32; 2]> = segment.iter().step_by(step.max(1)).copied().collect();
                rings.push(MapRingDto { points: reduced });
            } else {
                rings.push(MapRingDto {
                    points: std::mem::take(segment),
                });
            }
        }
        segment.clear();
    };

    for (lon, lat) in coordinates {
        let jump = previous_lon
            .map(|previous| (lon - previous).abs() > 180.0)
            .unwrap_or(false);
        if jump {
            flush(&mut segment);
            last_kept = None;
        }
        previous_lon = Some(lon);

        let x = ((lon + 180.0) / 360.0 * 1000.0) as f32;
        let y = ((90.0 - lat) / 180.0 * 500.0) as f32;
        let point = [x, y];

        let keep = match last_kept {
            None => true,
            Some(previous) => {
                let dx = (point[0] - previous[0]) as f64;
                let dy = (point[1] - previous[1]) as f64;
                (dx * dx + dy * dy).sqrt() >= MIN_DISTANCE
            }
        };
        if keep {
            segment.push(point);
            last_kept = Some(point);
        }
    }

    flush(&mut segment);
}
