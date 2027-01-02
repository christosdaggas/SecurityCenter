// Security Center Tauri - Frontend data transfer objects
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

//! Serializable views of the existing core models. The GTK app and the Tauri
//! app share one backend; these DTOs are the stable JSON contract for the web
//! frontend and intentionally expose only display-ready data.

use serde::{Deserialize, Serialize};

use crate::admin::{FirewallStatus, ListeningEndpoint, TalkerBytes};
use crate::models::{ConsolidatedPort, Service, Zone};
use crate::systemd::{ServiceInfo, ServiceState};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneDto {
    pub name: String,
    pub description: String,
    pub purpose: String,
    pub target: String,
    pub is_active: bool,
    pub is_default: bool,
    pub services: Vec<String>,
    pub ports: Vec<String>,
    pub interfaces: Vec<String>,
    pub sources: Vec<String>,
    pub rich_rules: Vec<String>,
    pub masquerade: bool,
    pub forward: bool,
}

impl From<&Zone> for ZoneDto {
    fn from(zone: &Zone) -> Self {
        Self {
            name: zone.name.clone(),
            description: zone.description.clone(),
            purpose: zone.purpose().to_string(),
            target: zone.target.clone(),
            is_active: zone.is_active,
            is_default: zone.is_default,
            services: zone.services.clone(),
            ports: zone.ports.clone(),
            interfaces: zone.interfaces.clone(),
            sources: zone.sources.clone(),
            rich_rules: zone.rich_rules.clone(),
            masquerade: zone.masquerade,
            forward: zone.forward,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePortDto {
    pub port: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDto {
    pub name: String,
    pub description: String,
    pub human_description: String,
    pub ports: Vec<ServicePortDto>,
    pub ports_summary: String,
    pub risk_level: String,
}

impl From<&Service> for ServiceDto {
    fn from(service: &Service) -> Self {
        Self {
            name: service.name.clone(),
            description: service.description.clone(),
            human_description: service.human_description().to_string(),
            ports: service
                .ports
                .iter()
                .map(|(port, protocol)| ServicePortDto {
                    port: port.clone(),
                    protocol: protocol.clone(),
                })
                .collect(),
            ports_summary: service.ports_summary(),
            risk_level: service.risk_level().to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsolidatedPortDto {
    pub number: u16,
    pub end_number: Option<u16>,
    pub name: Option<String>,
    pub protocols: Vec<String>,
    pub zones: Vec<String>,
    pub action: String,
    pub is_permanent: bool,
    pub raw_rules: Vec<String>,
    pub port_spec: String,
    pub is_range: bool,
    pub is_blocked: bool,
    pub protocol_display: String,
    pub display_title: String,
    pub well_known_service: Option<String>,
}

impl From<&ConsolidatedPort> for ConsolidatedPortDto {
    fn from(port: &ConsolidatedPort) -> Self {
        Self {
            number: port.number,
            end_number: port.end_number,
            name: port.name.clone(),
            protocols: port.protocols.clone(),
            zones: port.zones.clone(),
            action: port.action.clone(),
            is_permanent: port.is_permanent,
            raw_rules: port.raw_rules.clone(),
            port_spec: port.port_spec(),
            is_range: port.is_range(),
            is_blocked: port.is_blocked(),
            protocol_display: port.protocol_display(),
            display_title: port.display_title(),
            well_known_service: port.well_known_service().map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortTotalsDto {
    pub tcp_allowed: usize,
    pub tcp_blocked: usize,
    pub udp_allowed: usize,
    pub udp_blocked: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallSnapshotDto {
    pub connected: bool,
    pub panic_mode: bool,
    pub error: Option<String>,
    pub default_zone: Option<String>,
    pub zones: Vec<ZoneDto>,
    pub services: Vec<ServiceDto>,
    pub zone_services: std::collections::HashMap<String, Vec<String>>,
    pub consolidated_ports: Vec<ConsolidatedPortDto>,
    pub blocked_port_count: usize,
    pub port_totals: PortTotalsDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetFailureDto {
    pub zone: String,
    pub protocol: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortBatchDto {
    pub applied: usize,
    pub total: usize,
    pub permanent_failed: usize,
    pub failed: Vec<TargetFailureDto>,
    pub message: String,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceToggleDto {
    pub message: String,
    pub permanent_failed: bool,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDto {
    pub exe: String,
    pub process: String,
    pub pid: Option<u32>,
    pub protocol: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub inode: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub country: Option<String>,
    pub country_iso: Option<String>,
}

impl ConnectionDto {
    pub fn from_parts(
        conn: &crate::admin::ActiveConnection,
        bytes: Option<(u64, u64)>,
        country: Option<String>,
        country_iso: Option<String>,
    ) -> Self {
        let (bytes_in, bytes_out) = bytes.unwrap_or((0, 0));
        Self {
            exe: conn
                .pid
                .and_then(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).ok())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            process: conn.process_label(),
            pid: conn.pid,
            protocol: conn.protocol.as_str().to_string(),
            remote_addr: conn.remote_addr.to_string(),
            remote_port: conn.remote_port,
            inode: conn.inode,
            bytes_in,
            bytes_out,
            country,
            country_iso,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConnectionsDto {
    pub connections: Vec<ConnectionDto>,
    pub listening_count: usize,
    pub listening_scan_ok: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatusDto {
    pub kind: String,
    pub label: String,
    pub zone: Option<String>,
}

impl From<&FirewallStatus> for FirewallStatusDto {
    fn from(status: &FirewallStatus) -> Self {
        let (kind, zone) = match status {
            FirewallStatus::Allowed { zone } => ("allowed".to_string(), Some(zone.clone())),
            FirewallStatus::Blocked => ("blocked".to_string(), None),
            FirewallStatus::Unknown => ("unknown".to_string(), None),
        };
        Self {
            kind,
            label: status.label(),
            zone,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningEndpointDto {
    pub local_addr: String,
    pub port: u16,
    pub protocol: String,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub cmdline: Option<String>,
    pub firewall_status: FirewallStatusDto,
    pub access: Vec<crate::admin::ZoneAccess>,
    pub is_exposed: bool,
    pub warning: Option<String>,
    pub display_name: String,
    pub service_name: Option<String>,
}

impl From<&ListeningEndpoint> for ListeningEndpointDto {
    fn from(endpoint: &ListeningEndpoint) -> Self {
        Self {
            local_addr: endpoint.local_addr.to_string(),
            port: endpoint.port,
            protocol: endpoint.protocol.as_str().to_string(),
            inode: endpoint.inode,
            pid: endpoint.pid,
            process_name: endpoint.process_name.clone(),
            cmdline: endpoint.cmdline.clone(),
            firewall_status: FirewallStatusDto::from(&endpoint.firewall_status),
            access: endpoint.access.clone(),
            is_exposed: endpoint.is_exposed(),
            warning: endpoint.warning().map(str::to_string),
            display_name: endpoint.display_name(),
            service_name: crate::admin::get_service_name(endpoint.port).map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TalkerDto {
    pub addr: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub total: u64,
}

impl From<&TalkerBytes> for TalkerDto {
    fn from(talker: &TalkerBytes) -> Self {
        Self {
            addr: talker.addr.to_string(),
            bytes_in: talker.bytes_in,
            bytes_out: talker.bytes_out,
            total: talker.total(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkExposureDto {
    pub endpoints: Vec<ListeningEndpointDto>,
    pub connections: Vec<ConnectionDto>,
    pub talkers: Option<Vec<TalkerDto>>,
    pub total: usize,
    pub exposed: usize,
    pub blocked: usize,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemServiceDto {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub state: String,
    pub state_kind: String,
    pub is_enabled: bool,
    pub unit_path: String,
    pub main_pid: u32,
    pub memory_current: Option<u64>,
    pub memory_display: Option<String>,
}

impl From<&ServiceInfo> for SystemServiceDto {
    fn from(service: &ServiceInfo) -> Self {
        let (state, state_kind) = match service.state {
            ServiceState::Running => ("Running".to_string(), "running".to_string()),
            ServiceState::Stopped => ("Stopped".to_string(), "stopped".to_string()),
            ServiceState::Failed => ("Failed".to_string(), "failed".to_string()),
            ServiceState::Unknown => ("Unknown".to_string(), "unknown".to_string()),
        };
        Self {
            name: service.name.clone(),
            display_name: service.display_name.clone(),
            description: service.description.clone(),
            state,
            state_kind,
            is_enabled: service.is_enabled,
            unit_path: service.unit_path.clone(),
            main_pid: service.main_pid,
            memory_current: service.memory_current,
            memory_display: service.memory_display(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResultDto {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickActionDto {
    pub id: String,
    pub title: String,
    pub description: String,
    pub icon: String,
    pub destructive: bool,
    pub category: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageDto {
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceCountersDto {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkCountersDto {
    pub interfaces: Vec<InterfaceCountersDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MapRingDto {
    pub points: Vec<[f32; 2]>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MapCountryDto {
    pub iso: String,
    pub name: String,
    pub rings: Vec<MapRingDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorldMapDto {
    pub width: f32,
    pub height: f32,
    pub countries: Vec<MapCountryDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    pub theme: String,
    pub autostart_on_login: bool,
    pub show_tray_icon: bool,
    pub show_connections_overview: bool,
    pub dashboard_max_apps: usize,
    pub enable_online_ip_lookup: bool,
    pub window_width: i32,
    pub window_height: i32,
    pub is_maximized: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsPatch {
    pub theme: Option<String>,
    pub autostart_on_login: Option<bool>,
    pub show_tray_icon: Option<bool>,
    pub show_connections_overview: Option<bool>,
    pub dashboard_max_apps: Option<usize>,
    pub enable_online_ip_lookup: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfoDto {
    pub latest_version: String,
    pub download_url: String,
    pub release_name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfoDto {
    pub version: String,
    pub name: String,
    pub developer: String,
    pub website: String,
    pub issue_url: String,
    pub license: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpDetailsDto {
    pub source: String,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub asn_org: Option<String>,
    pub reverse_hostname: Option<String>,
    pub is_proxy: Option<bool>,
    pub is_hosting: Option<bool>,
    pub is_mobile: Option<bool>,
    pub flag_emoji: Option<String>,
}

impl From<crate::admin::IpDetails> for IpDetailsDto {
    fn from(details: crate::admin::IpDetails) -> Self {
        Self {
            source: details.source,
            country: details.country,
            region: details.region,
            city: details.city,
            latitude: details.latitude,
            longitude: details.longitude,
            timezone: details.timezone,
            isp: details.isp,
            org: details.org,
            asn: details.asn,
            asn_org: details.asn_org,
            reverse_hostname: details.reverse_hostname,
            is_proxy: details.is_proxy,
            is_hosting: details.is_hosting,
            is_mobile: details.is_mobile,
            flag_emoji: details.flag_emoji,
        }
    }
}
