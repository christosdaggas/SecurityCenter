// Security Center Tauri - Network introspection commands
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use crate::admin::{
    collect_socket_bytes, collect_top_talkers, GeoIp, ListeningEndpoint, NetworkExposure,
};
use crate::dto::{
    ConnectionDto, InterfaceCountersDto, LiveConnectionsDto, MessageDto, NetworkCountersDto,
    NetworkExposureDto, TalkerDto,
};
use crate::firewall::FirewallClient;
use crate::systemd::SystemdClient;
use crate::validation::validate_protocol;

use super::{blocking, error_chain};

/// Opening the MaxMind database reads the whole file; keep one reader for the
/// process lifetime instead of re-reading it on every 5-second refresh.
static GEOIP: OnceLock<GeoIp> = OnceLock::new();

pub(super) fn geoip() -> &'static GeoIp {
    GEOIP.get_or_init(GeoIp::load)
}

fn enrich_connections(
    connections: Vec<crate::admin::ActiveConnection>,
    socket_bytes: &HashMap<u64, (u64, u64)>,
) -> Vec<ConnectionDto> {
    let geo = geoip();
    let mut labels: HashMap<IpAddr, (Option<String>, Option<String>)> = HashMap::new();

    connections
        .iter()
        .map(|connection| {
            let (label, iso) = labels
                .entry(connection.remote_addr)
                .or_insert_with(|| {
                    (
                        geo.country_label(connection.remote_addr),
                        geo.country_iso(connection.remote_addr),
                    )
                })
                .clone();
            ConnectionDto::from_parts(
                connection,
                socket_bytes.get(&connection.inode).copied(),
                label,
                iso,
            )
        })
        .collect()
}

fn now_label() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

#[tauri::command]
pub async fn live_connections() -> Result<LiveConnectionsDto, String> {
    blocking(|| {
        let mut scanner = NetworkExposure::new();
        let connections = scanner.scan_connections().unwrap_or_default();
        let listening = scanner.listeners();
        let listening_scan_ok = listening.is_ok();
        let listening_count = listening.map(|endpoints| endpoints.len()).unwrap_or(0);
        let socket_bytes = collect_socket_bytes().unwrap_or_default();
        let connections = enrich_connections(connections, &socket_bytes);

        Ok(LiveConnectionsDto {
            connections,
            listening_count,
            listening_scan_ok,
            updated_at: now_label(),
        })
    })
    .await
}

#[tauri::command]
pub async fn network_exposure() -> Result<NetworkExposureDto, String> {
    blocking(|| {
        let mut scanner = NetworkExposure::new();
        let endpoints: Vec<ListeningEndpoint> = scanner
            .scan()
            .map_err(|error| format!("Failed to scan network: {error:#}"))?;
        let connections = scanner.scan_connections().unwrap_or_default();
        let talkers = collect_top_talkers().ok();
        let socket_bytes = collect_socket_bytes().unwrap_or_default();
        let connections = enrich_connections(connections, &socket_bytes);

        let exposed = endpoints
            .iter()
            .filter(|endpoint| endpoint.is_exposed())
            .count();
        let blocked = endpoints
            .iter()
            .filter(|endpoint| {
                matches!(
                    endpoint.firewall_status,
                    crate::admin::FirewallStatus::Blocked
                )
            })
            .count();

        Ok(NetworkExposureDto {
            endpoints: endpoints.iter().map(Into::into).collect(),
            connections,
            talkers: talkers
                .as_ref()
                .map(|talkers| talkers.iter().map(TalkerDto::from).collect()),
            total: endpoints.len(),
            exposed,
            blocked,
            updated_at: now_label(),
        })
    })
    .await
}

#[tauri::command]
pub fn network_counters() -> NetworkCountersDto {
    let mut interfaces: Vec<InterfaceCountersDto> = Vec::new();

    if let Ok(content) = std::fs::read_to_string("/proc/net/dev") {
        for line in content.lines().skip(2) {
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() < 9 {
                continue;
            }
            let Ok(rx_bytes) = parts[0].parse::<u64>() else {
                continue;
            };
            let Ok(tx_bytes) = parts[8].parse::<u64>() else {
                continue;
            };
            interfaces.push(InterfaceCountersDto {
                name: name.to_string(),
                rx_bytes,
                tx_bytes,
            });
        }
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    NetworkCountersDto { interfaces }
}

#[tauri::command]
pub async fn block_port(port: u16, protocol: String, zone: String) -> Result<MessageDto, String> {
    blocking(move || {
        let valid_protocol = validate_protocol(&protocol)
            .ok_or_else(|| format!("Invalid protocol: {protocol}"))?;
        let mut client = FirewallClient::new();
        client
            .connect()
            .map_err(|error| format!("Failed to connect to firewalld: {error:#}"))?;
        if port==0 || !client.get_zones().map_err(error_chain)?.iter().any(|z|z.is_active&&z.name==zone){
            return Err("The selected zone is no longer active. Refresh exposure.".into());
        }
        super::backups::before(&mut client,"Before blocking a port")?;
        let rule = format!(
            "rule port port=\"{}\" protocol=\"{}\" reject",
            port, valid_protocol
        );
        let outcome = client
            .add_rich_rule(&zone, &rule, true)
            .map_err(error_chain)?;
        let message = if outcome.failed() {
            format!(
                "Port {port}/{valid_protocol} blocked in '{zone}' for this session only — saving permanently failed"
            )
        } else {
            format!("Port {port}/{valid_protocol} blocked in zone '{zone}'")
        };
        Ok(MessageDto { message })
    })
    .await
}

#[tauri::command]
pub async fn stop_system_unit(unit: String) -> Result<MessageDto, String> {
    blocking(move || {
        let mut client = SystemdClient::new();
        client
            .connect()
            .map_err(|error| format!("Not connected to systemd: {error:#}"))?;
        client.stop_service(&unit).map_err(error_chain)?;
        Ok(MessageDto {
            message: format!("Stopped {}", unit.trim_end_matches(".service")),
        })
    })
    .await
}
