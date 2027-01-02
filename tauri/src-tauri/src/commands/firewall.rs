// Security Center Tauri - Firewall commands
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

//! Tauri command surface for firewalld. Every command creates a fresh
//! blocking client inside a worker thread, mirroring the GTK UI's threading
//! model while keeping the webview responsive.

use std::collections::{HashMap, HashSet};

use crate::dto::{
    ConsolidatedPortDto, FirewallSnapshotDto, PortBatchDto, PortTotalsDto, ServiceDto,
    ServiceToggleDto, TargetFailureDto, ZoneDto,
};
use crate::firewall::{FirewallClient, PermanentOutcome};
use crate::models::{ConsolidatedPort, Port, Service, Zone};
use crate::storage::{PortMetadata, PortStorage};
use crate::validation::{
    format_port_spec, parse_port_spec, validate_port_name, validate_protocol, validate_zone_name,
};
use serde::Deserialize;

use super::{blocking, error_chain};

pub(super) fn connect_client() -> Result<FirewallClient, String> {
    let mut client = FirewallClient::new();
    client
        .connect()
        .map_err(|error| format!("Not connected to firewalld: {error:#}"))?;
    Ok(client)
}

fn empty_snapshot(error: Option<String>) -> FirewallSnapshotDto {
    FirewallSnapshotDto {
        connected: false,
        panic_mode: false,
        error,
        default_zone: None,
        zones: Vec::new(),
        services: Vec::new(),
        zone_services: HashMap::new(),
        consolidated_ports: Vec::new(),
        blocked_port_count: 0,
        port_totals: PortTotalsDto {
            tcp_allowed: 0,
            tcp_blocked: 0,
            udp_allowed: 0,
            udp_blocked: 0,
        },
    }
}

/// Enrich firewalld ports with locally stored names, normalize range
/// metadata, garbage-collect dead keys, and build the consolidated view.
fn enrich_ports(zones: &[Zone]) -> Vec<Port> {
    let mut all_ports: Vec<Port> = zones
        .iter()
        .flat_map(|zone| {
            zone.ports
                .iter()
                .filter_map(|value| Port::parse_with_zone(value, &zone.name))
        })
        .collect();

    let blocked: Vec<Port> = zones
        .iter()
        .flat_map(|zone| {
            zone.rich_rules
                .iter()
                .filter_map(|rule| Port::parse_from_rich_rule(rule, &zone.name))
        })
        .collect();
    all_ports.extend(blocked);

    let mut storage = PortStorage::new();

    let single_keys: HashSet<(u16, String, String)> = all_ports
        .iter()
        .filter(|port| !port.is_range())
        .map(|port| {
            (
                port.number,
                port.protocol.clone(),
                port.zone.clone().unwrap_or_default(),
            )
        })
        .collect();

    for port in &mut all_ports {
        if port.name.is_some() {
            continue;
        }
        let zone = port.zone.as_deref().unwrap_or("");
        let key = PortStorage::make_key(&port.port_spec(), &port.protocol, zone);
        if let Some(metadata) = storage.get(&key) {
            if !metadata.name.is_empty() {
                port.name = Some(metadata.name);
            }
        } else if port.is_range()
            && !single_keys.contains(&(port.number, port.protocol.clone(), zone.to_string()))
        {
            // Range metadata can be keyed by the first port alone.
            let start_key = PortStorage::make_key(&port.number.to_string(), &port.protocol, zone);
            if let Some(mut metadata) = storage.get(&start_key) {
                if metadata.end_port == 0 {
                    metadata.end_port = port.end_number.unwrap_or(0);
                    if !metadata.name.is_empty() {
                        port.name = Some(metadata.name.clone());
                    }
                    storage.set(key, metadata);
                    storage.remove(&start_key);
                }
            }
        }
    }

    // Reconcile metadata against live rules. Guarded by a non-empty scan so a
    // transient firewalld hiccup cannot wipe every saved name.
    if !all_ports.is_empty() {
        let live_keys: HashSet<String> = all_ports
            .iter()
            .map(|port| {
                PortStorage::make_key(
                    &port.port_spec(),
                    &port.protocol,
                    port.zone.as_deref().unwrap_or(""),
                )
            })
            .collect();
        for key in storage.keys() {
            if !live_keys.contains(&key) {
                storage.remove(&key);
            }
        }
    }

    all_ports
}

fn port_totals(ports: &[Port]) -> (PortTotalsDto, usize) {
    let mut totals = PortTotalsDto {
        tcp_allowed: 0,
        tcp_blocked: 0,
        udp_allowed: 0,
        udp_blocked: 0,
    };
    let mut blocked = 0usize;

    for port in ports {
        let is_blocked = matches!(port.action.as_str(), "deny" | "reject" | "drop");
        if is_blocked {
            blocked += 1;
        }
        match (port.protocol.as_str(), is_blocked) {
            ("tcp", false) => totals.tcp_allowed += 1,
            ("tcp", true) => totals.tcp_blocked += 1,
            ("udp", false) => totals.udp_allowed += 1,
            ("udp", true) => totals.udp_blocked += 1,
            _ => {}
        }
    }

    (totals, blocked)
}

fn snapshot_inner() -> Result<FirewallSnapshotDto, String> {
    let mut client = match connect_client() {
        Ok(client) => client,
        Err(error) => return Ok(empty_snapshot(Some(error))),
    };

    let zones = match client.get_zones() {
        Ok(zones) => zones,
        Err(error) => return Ok(empty_snapshot(Some(error_chain(error)))),
    };
    let services = client.get_services().unwrap_or_default();
    let default_zone = client.get_default_zone().ok();
    let panic_mode = client.query_panic_mode().unwrap_or(false);

    let mut all_ports = enrich_ports(&zones);
    for zone in &zones {
        let mut entries = all_ports
            .iter_mut()
            .filter(|p| p.zone.as_ref() == Some(&zone.name))
            .peekable();
        if entries.peek().is_none() {
            continue;
        }
        let saved = client.saved_zone(&zone.name).ok();
        for port in entries {
            port.is_permanent = saved.as_ref().is_some_and(|s| match &port.raw_rule {
                Some(rule) => s.rich_rules.contains(rule),
                None => s
                    .ports
                    .contains(&format!("{}/{}", port.port_spec(), port.protocol)),
            });
        }
    }
    let (totals, blocked_port_count) = port_totals(&all_ports);
    let consolidated: Vec<ConsolidatedPortDto> = ConsolidatedPort::consolidate(&all_ports)
        .iter()
        .map(Into::into)
        .collect();

    let zone_services = zones
        .iter()
        .map(|zone| (zone.name.clone(), zone.services.clone()))
        .collect();

    Ok(FirewallSnapshotDto {
        connected: true,
        panic_mode,
        error: None,
        default_zone,
        zones: zones.iter().map(ZoneDto::from).collect(),
        services: services.iter().map(ServiceDto::from).collect(),
        zone_services,
        consolidated_ports: consolidated,
        blocked_port_count,
        port_totals: totals,
    })
}

#[tauri::command]
pub async fn firewall_snapshot() -> Result<FirewallSnapshotDto, String> {
    blocking(snapshot_inner).await
}

#[tauri::command]
pub async fn reload_firewall() -> Result<String, String> {
    blocking(|| {
        let client = connect_client()?;
        client.reload().map_err(error_chain)?;
        Ok("Firewall rules reloaded successfully".to_string())
    })
    .await
}

#[tauri::command]
pub async fn set_panic_mode(enabled: bool) -> Result<String, String> {
    blocking(move || {
        let client = connect_client()?;
        if enabled {
            client.enable_panic_mode().map_err(error_chain)?;
            Ok("Panic mode enabled — all traffic is blocked".to_string())
        } else {
            client.disable_panic_mode().map_err(error_chain)?;
            Ok("Panic mode disabled — normal traffic restored".to_string())
        }
    })
    .await
}

#[tauri::command]
pub async fn set_default_zone(zone: String) -> Result<String, String> {
    blocking(move || {
        validate_zone_name(&zone).ok_or_else(|| format!("Invalid zone name: {zone}"))?;
        let mut client = connect_client()?;
        super::backups::before(&mut client, "Before default zone change")?;
        client.set_default_zone(&zone).map_err(error_chain)?;
        Ok(format!("Default zone set to '{zone}'"))
    })
    .await
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddPortRequest {
    #[serde(default)]
    pub timeout: i32,
    pub zones: Vec<String>,
    pub port_spec: String,
    pub protocols: Vec<String>,
    pub action: String,
    pub permanent: bool,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortRuleRef {
    pub port_spec: String,
    pub zones: Vec<String>,
    pub protocols: Vec<String>,
    pub raw_rules: Vec<String>,
    pub is_blocked: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditPortRequest {
    pub original: PortRuleRef,
    pub new_zones: Vec<String>,
    pub new_protocols: Vec<String>,
    pub action: String,
    pub permanent: bool,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletePortRequest {
    pub port_spec: String,
    pub zones: Vec<String>,
    pub protocols: Vec<String>,
    pub raw_rules: Vec<String>,
    pub is_blocked: bool,
}

#[derive(Debug, Default)]
struct BatchResult {
    applied: Vec<(String, String)>,
    permanent_failed: Vec<(String, String)>,
    failed: Vec<TargetFailureDto>,
}

fn batch_message(port: &str, blocked: bool, batch: &BatchResult) -> String {
    let applied = batch.applied.len();
    let total = applied + batch.failed.len();
    let verb = if blocked { "blocked" } else { "opened" };

    if !batch.failed.is_empty() {
        let failures = batch
            .failed
            .iter()
            .map(|failure| format!("{}/{} ({})", failure.zone, failure.protocol, failure.error))
            .collect::<Vec<_>>()
            .join(", ");
        format!("Port {port} {verb} for {applied}/{total} targets; failed: {failures}")
    } else if !batch.permanent_failed.is_empty() {
        format!(
            "Port {port} {verb} for all {total} targets; {} permanent save(s) failed",
            batch.permanent_failed.len()
        )
    } else {
        format!("Port {port} {verb} for all {total} zone/protocol targets")
    }
}

fn apply_targets(
    client: &FirewallClient,
    targets: &[(String, String)],
    port_spec: &str,
    blocked: bool,
    permanent: bool,
    timeout: i32,
) -> BatchResult {
    let mut result = BatchResult::default();

    for (zone, protocol) in targets {
        let Some(valid_protocol) = validate_protocol(protocol) else {
            result.failed.push(TargetFailureDto {
                zone: zone.clone(),
                protocol: protocol.clone(),
                error: format!("Invalid protocol: {protocol}"),
            });
            continue;
        };

        let outcome = if blocked {
            let rule = format!(
                "rule port port=\"{}\" protocol=\"{}\" reject",
                port_spec, valid_protocol
            );
            client.add_rich_rule_timed(zone, &rule, permanent, timeout)
        } else {
            client.add_port_timed(zone, port_spec, valid_protocol, permanent, timeout)
        };

        match outcome {
            Ok(outcome) => {
                super::monitor::deadline(
                    zone,
                    &format!(
                        "{} {port_spec}/{valid_protocol}",
                        if blocked { "Block" } else { "Allow" }
                    ),
                    timeout,
                );
                let target = (zone.clone(), valid_protocol.to_string());
                if outcome.failed() {
                    result.permanent_failed.push(target.clone());
                }
                result.applied.push(target);
            }
            Err(error) => result.failed.push(TargetFailureDto {
                zone: zone.clone(),
                protocol: valid_protocol.to_string(),
                error: error_chain(error),
            }),
        }
    }

    result
}

fn targets(zones: &[String], protocols: &[String]) -> Vec<(String, String)> {
    zones
        .iter()
        .flat_map(|zone| {
            protocols
                .iter()
                .map(move |protocol| (zone.clone(), protocol.clone()))
        })
        .collect()
}

fn store_port_metadata(
    applied: &[(String, String)],
    port_spec: &str,
    action: &str,
    name: Option<&str>,
) {
    let Some((start, end)) = parse_port_spec(port_spec) else {
        return;
    };
    let mut storage = PortStorage::new();
    for (zone, protocol) in applied {
        let key = PortStorage::make_key(&format_port_spec(start, end), protocol, zone);
        let mut metadata = PortMetadata::new(name.unwrap_or(""));
        metadata.port = start;
        metadata.end_port = if end > start { end } else { 0 };
        metadata.protocol = protocol.clone();
        metadata.zone = zone.clone();
        metadata.incoming_action = if action == "block" {
            "block".to_string()
        } else {
            "allow".to_string()
        };
        metadata.description = if action == "block" {
            "Incoming: Blocked".to_string()
        } else {
            "Incoming: Allowed".to_string()
        };
        storage.set(key, metadata);
    }
}

#[tauri::command]
pub async fn add_port_rules(request: AddPortRequest) -> Result<PortBatchDto, String> {
    blocking(move || {
        crate::firewall::validate_duration(request.permanent, request.timeout)
            .map_err(error_chain)?;
        if !matches!(request.action.as_str(), "allow" | "block") {
            return Err("Invalid rule action".into());
        }
        let sanitized_name = validate_port_name(request.name.as_deref().unwrap_or(""))
            .ok_or_else(|| "Invalid port name".to_string())?;
        let (start, end) = parse_port_spec(&request.port_spec)
            .ok_or_else(|| "Invalid port or range".to_string())?;
        if request.zones.is_empty() {
            return Err("Select at least one zone".to_string());
        }
        let port_spec = format_port_spec(start, end);
        let protocols: Vec<String> = request
            .protocols
            .iter()
            .filter_map(|protocol| validate_protocol(protocol).map(str::to_string))
            .collect();
        if protocols.is_empty() {
            return Err("Select at least one protocol".to_string());
        }
        let blocked = request.action == "block";
        let mut client = connect_client()?;
        if request.permanent {
            super::backups::before(&mut client, "Before adding a port")?;
        }
        let batch = apply_targets(
            &client,
            &targets(&request.zones, &protocols),
            &port_spec,
            blocked,
            request.permanent,
            request.timeout,
        );
        let stored_name = (!sanitized_name.is_empty()).then_some(sanitized_name.as_str());
        store_port_metadata(
            &batch.applied,
            &port_spec,
            if blocked { "block" } else { "allow" },
            stored_name,
        );
        let message = batch_message(&port_spec, blocked, &batch);
        let success = batch.failed.is_empty();
        Ok(PortBatchDto {
            applied: batch.applied.len(),
            total: batch.applied.len() + batch.failed.len(),
            permanent_failed: batch.permanent_failed.len(),
            failed: batch.failed,
            success,
            message,
        })
    })
    .await
}

fn remove_rule_everywhere(
    client: &mut FirewallClient,
    request: &PortRuleRef,
) -> Result<(), String> {
    // Consolidated rows can span different protocols in different zones.
    // Only touch rules actually present in that zone; never guess variants.
    let zones = client.get_zones().map_err(error_chain)?;
    let mut removed = 0;
    for zone in zones.iter().filter(|z| request.zones.contains(&z.name)) {
        let saved = client.saved_zone(&zone.name).map_err(error_chain)?;
        for protocol in &request.protocols {
            let spec = format!("{}/{protocol}", request.port_spec);
            let mut outcomes = vec![];
            if request.is_blocked {
                for rule in &zone.rich_rules {
                    if request.raw_rules.contains(rule)
                        && Port::parse_from_rich_rule(rule, &zone.name).is_some_and(|p| {
                            p.port_spec() == request.port_spec && &p.protocol == protocol
                        })
                    {
                        outcomes.push(
                            client
                                .remove_rich_rule(&zone.name, rule, saved.rich_rules.contains(rule))
                                .map_err(error_chain)?,
                        );
                    }
                }
            } else if zone.ports.contains(&spec) {
                outcomes.push(
                    client
                        .remove_port(
                            &zone.name,
                            &request.port_spec,
                            protocol,
                            saved.ports.contains(&spec),
                        )
                        .map_err(error_chain)?,
                );
            }
            if !outcomes.is_empty() {
                removed += outcomes.len();
                super::monitor::deadline(
                    &zone.name,
                    &format!(
                        "{} {spec}",
                        if request.is_blocked { "Block" } else { "Allow" }
                    ),
                    0,
                );
                if outcomes.iter().any(PermanentOutcome::failed) {
                    return Err("Runtime rule removed but the saved rule could not be removed. Review the recovery snapshot.".into());
                }
            }
        }
    }
    if removed == 0 {
        return Err("Rule no longer present. Refresh the list.".into());
    }
    Ok(())
}

#[tauri::command]
pub async fn delete_port_rule(request: DeletePortRequest) -> Result<String, String> {
    blocking(move || {
        let mut client = connect_client()?;
        super::backups::before(&mut client, "Before deleting a port")?;
        let rule_ref = PortRuleRef {
            port_spec: request.port_spec.clone(),
            zones: request.zones.clone(),
            protocols: request.protocols.clone(),
            raw_rules: request.raw_rules,
            is_blocked: request.is_blocked,
        };
        remove_rule_everywhere(&mut client, &rule_ref)?;

        let mut storage = PortStorage::new();
        for zone in &request.zones {
            for protocol in &request.protocols {
                let key = PortStorage::make_key(&request.port_spec, protocol, zone);
                storage.remove(&key);
            }
        }

        Ok(format!(
            "Port {} deleted from {} zone(s)",
            request.port_spec,
            request.zones.len()
        ))
    })
    .await
}

#[tauri::command]
pub async fn edit_port_rule(request: EditPortRequest) -> Result<PortBatchDto, String> {
    blocking(move || {
        let sanitized_name = validate_port_name(request.name.as_deref().unwrap_or(""))
            .ok_or_else(|| "Invalid port name".to_string())?;
        if request.new_zones.is_empty() {
            return Err("Select at least one zone".to_string());
        }
        let protocols: Vec<String> = request
            .new_protocols
            .iter()
            .filter_map(|protocol| validate_protocol(protocol).map(str::to_string))
            .collect();
        if protocols.is_empty() {
            return Err("Select at least one protocol".to_string());
        }

        let mut client = connect_client()?;
        super::backups::before(&mut client, "Before editing a port")?;
        if !matches!(request.action.as_str(), "allow" | "block")
            || request
                .new_zones
                .iter()
                .any(|z| validate_zone_name(z).is_none())
        {
            return Err("Invalid replacement rule".into());
        }
        remove_rule_everywhere(&mut client, &request.original)?;

        let blocked = request.action == "block";
        let batch = apply_targets(
            &client,
            &targets(&request.new_zones, &protocols),
            &request.original.port_spec,
            blocked,
            request.permanent,
            0,
        );

        let mut storage = PortStorage::new();
        for zone in &request.original.zones {
            for protocol in &request.original.protocols {
                storage.remove(&PortStorage::make_key(
                    &request.original.port_spec,
                    protocol,
                    zone,
                ));
            }
        }
        let stored_name = (!sanitized_name.is_empty()).then_some(sanitized_name.as_str());
        store_port_metadata(
            &batch.applied,
            &request.original.port_spec,
            if blocked { "block" } else { "allow" },
            stored_name,
        );

        let message = batch_message(&request.original.port_spec, blocked, &batch);
        let success = batch.failed.is_empty();
        Ok(PortBatchDto {
            applied: batch.applied.len(),
            total: batch.applied.len() + batch.failed.len(),
            permanent_failed: batch.permanent_failed.len(),
            failed: batch.failed,
            success,
            message,
        })
    })
    .await
}

#[tauri::command]
pub async fn set_zone_service(
    zone: String,
    service: String,
    enabled: bool,
    timeout: Option<i32>,
) -> Result<ServiceToggleDto, String> {
    blocking(move || {
        validate_zone_name(&zone).ok_or_else(|| format!("Invalid zone name: {zone}"))?;
        let mut client = connect_client()?;
        let timeout = timeout.unwrap_or(0);
        if timeout == 0 {
            super::backups::before(&mut client, "Before service change")?;
        }
        if !enabled && timeout != 0 {
            return Err("Only new allowances can be timed".into());
        }
        let outcome: PermanentOutcome = if enabled {
            client
                .enable_service_timed(&zone, &service, timeout == 0, timeout)
                .map_err(error_chain)?
        } else {
            client
                .disable_service(&zone, &service, true)
                .map_err(error_chain)?
        };
        let permanent_failed = outcome.failed();
        super::monitor::deadline(&zone, &format!("Service {service}"), timeout);
        let message = if permanent_failed {
            format!(
                "Service '{service}' {} for this session only — saving permanently failed",
                if enabled { "enabled" } else { "disabled" }
            )
        } else {
            format!(
                "Service '{service}' {}",
                if enabled { "enabled" } else { "disabled" }
            )
        };
        Ok(ServiceToggleDto {
            message,
            permanent_failed,
            success: true,
        })
    })
    .await
}

/// Small helper used by the dashboard's quick "reload" action.
#[tauri::command]
pub async fn enrich_port_names() -> Result<Vec<ConsolidatedPortDto>, String> {
    blocking(|| {
        let mut client = connect_client()?;
        let zones = client.get_zones().map_err(error_chain)?;
        let ports = enrich_ports(&zones);
        Ok(ConsolidatedPort::consolidate(&ports)
            .iter()
            .map(Into::into)
            .collect())
    })
    .await
}

// Keep the core Service/Zone types visibly referenced for future commands.
#[allow(dead_code)]
fn _type_anchor(_: &Service, _: &Zone) {}
