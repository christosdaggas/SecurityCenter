use super::{blocking, error_chain, firewall::connect_client, monitor};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{io::Write, net::IpAddr, os::unix::fs::OpenOptionsExt, process::Command};

/// Fixed executable paths and separate arguments. Never use a shell, ask for a
/// password on stdin, or let a stuck diagnostic block the rest of the app.
pub(super) fn run(tool: &str, args: &[&str]) -> Result<String> {
    let output = Command::new("/usr/bin/timeout")
        .args(["-k", "2", "20"])
        .arg(format!("/usr/bin/{tool}"))
        .args(args)
        .env("LC_ALL", "C")
        .env("NO_COLOR", "1")
        .output()?;
    let err = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "{tool}: {} ({})",
        err.trim().chars().take(240).collect::<String>(),
        output.status
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn root_encrypted(nodes: &Value, encrypted: bool) -> Option<bool> {
    for node in nodes.as_array()? {
        let crypt = encrypted || node["type"] == "crypt";
        if node["mountpoints"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "/"))
        {
            return Some(crypt);
        }
        if let Some(found) = root_encrypted(&node["children"], crypt) {
            return Some(found);
        }
    }
    None
}

fn checks() -> Vec<Value> {
    let mut list = vec![];
    let mut check = |title: &str, route: &str, result: Result<(bool, String)>| {
        let (state, detail) = match result {
            Ok((true, d)) => ("Passed", d),
            Ok((false, d)) => ("Review", d),
            Err(e) => ("Unknown", e.to_string()),
        };
        list.push(json!({"title":title,"route":route,"state":state,"detail":detail}));
    };
    check(
        "Firewall",
        "quick-actions",
        run(
            "systemctl",
            &["show", "firewalld.service", "-p", "ActiveState", "--value"],
        )
        .map(|s| (s == "active", format!("firewalld is {s}"))),
    );
    check(
        "Firewall at startup",
        "system-services",
        run(
            "systemctl",
            &[
                "show",
                "firewalld.service",
                "-p",
                "UnitFileState",
                "--value",
            ],
        )
        .map(|s| (s == "enabled", format!("Boot setting: {s}"))),
    );
    check(
        "SELinux",
        "",
        run("getenforce", &[]).map(|s| {
            (
                s == "Enforcing",
                format!("{s} · Enforcing applies mandatory access controls."),
            )
        }),
    );
    check(
        "Failed units",
        "system-services",
        run(
            "systemctl",
            &["--failed", "--no-legend", "--plain", "--no-pager"],
        )
        .map(|s| {
            (
                s.is_empty(),
                if s.is_empty() {
                    "No failed units reported".into()
                } else {
                    s.lines()
                        .filter_map(|l| l.split_whitespace().next())
                        .take(10)
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            )
        }),
    );
    check(
        "SSH root login",
        "system-services",
        run("sshd", &["-T"]).and_then(|s| {
            let policy = s
                .lines()
                .find_map(|s| s.strip_prefix("permitrootlogin "))
                .context("SSH policy not readable")?;
            Ok((
                policy == "no",
                format!(
                    "PermitRootLogin {policy} · global setting; conditional overrides may apply."
                ),
            ))
        }),
    );
    check(
        "Secure Boot",
        "",
        run("mokutil", &["--sb-state"]).map(|s| (s.starts_with("SecureBoot enabled"), s)),
    );
    check(
        "Root filesystem",
        "",
        run("lsblk", &["-J", "-o", "TYPE,MOUNTPOINTS"]).and_then(|s| {
            let data: Value = serde_json::from_str(&s)?;
            let ok = root_encrypted(&data["blockdevices"], false)
                .context("Cannot identify the root block device")?;
            Ok((
                ok,
                if ok {
                    "Root is on a dm-crypt device"
                } else {
                    "No dm-crypt layer detected for root. Check storage encryption."
                }
                .into(),
            ))
        }),
    );
    check(
        "Automatic updates",
        "",
        run(
            "systemctl",
            &[
                "list-unit-files",
                "dnf*automatic*.timer",
                "--no-legend",
                "--no-pager",
            ],
        )
        .map(|s| {
            let enabled = s
                .lines()
                .any(|l| l.split_whitespace().nth(1) == Some("enabled"));
            (
                enabled,
                if enabled {
                    "A DNF automatic timer is enabled. Check its installation policy."
                } else {
                    "No enabled DNF automatic timer found. Other update tools may be active."
                }
                .into(),
            )
        }),
    );
    check("Security advisories", "", advisories());
    check(
        "Network listeners",
        "network-exposure",
        crate::admin::NetworkExposure::new()
            .scan()
            .and_then(|items| {
                ensure!(connect_client().is_ok(), "Cannot evaluate firewall policy");
                let mut review = items
                    .iter()
                    .filter(|e| {
                        e.is_exposed()
                            && !matches!(e.firewall_status, crate::admin::FirewallStatus::Blocked)
                    })
                    .map(|e| format!("{}/{}", e.port, e.protocol.as_str()))
                    .collect::<Vec<_>>();
                review.sort();
                review.dedup();
                Ok((
                    review.is_empty(),
                    if review.is_empty() {
                        "No network listeners flagged by the zone check.".into()
                    } else {
                        format!(
                            "Allowed or uncertain: {}. Review whether these are expected.",
                            review.join(", ")
                        )
                    },
                ))
            }),
    );
    list
}
fn advisories() -> Result<(bool, String)> {
    let s = run(
        "dnf5",
        &[
            "--cacheonly",
            "--quiet",
            "advisory",
            "list",
            "--security",
            "--updates",
        ],
    )?;
    if s.is_empty() {
        let available = run("dnf5", &["--cacheonly", "--quiet", "advisory", "summary"])?;
        ensure!(
            available.contains("Security"),
            "No usable cached advisory list. Refresh Fedora metadata."
        );
    } else {
        ensure!(
            s.contains("FEDORA-"),
            "Unrecognized advisory list. Check Fedora Software."
        );
    }
    let n = s.lines().filter(|l| l.contains("FEDORA-")).count();
    Ok((n==0,format!("{n} Fedora update entries in cached metadata. Use Software to check for newer updates.")))
}
#[tauri::command]
pub async fn security_checkup() -> Result<Vec<Value>, String> {
    blocking(|| Ok(checks())).await
}

fn fields(s: &str) -> Vec<String> {
    let mut result = vec![];
    let mut field = String::new();
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            field.push(ch);
            escaped = false
        } else if ch == '\\' {
            escaped = true
        } else if ch == ':' {
            result.push(std::mem::take(&mut field))
        } else {
            field.push(ch)
        }
    }
    result.push(field);
    result
}
fn profile_zone(id: &str) -> Result<String> {
    ensure!(
        id.len() == 36 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-'),
        "Invalid connection UUID"
    );
    run(
        "nmcli",
        &["-g", "connection.zone", "connection", "show", "uuid", id],
    )
}
#[tauri::command]
pub async fn network_profiles() -> Result<Vec<Value>, String> {
    blocking(|| {
        let fields_to_show = [
            "--colors",
            "no",
            "-t",
            "-f",
            "UUID,NAME,TYPE,DEVICE",
            "connection",
            "show",
        ];
        let s = run("nmcli", &fields_to_show).map_err(error_chain)?;
        let mut rows = vec![];
        for line in s.lines() {
            let f = fields(line);
            if let [id, name, kind, device] = f.as_slice() {
                if kind == "loopback" {
                    continue;
                }
                rows.push(json!({
                    "id":id,"name":name,"kind":kind,"device":device,"zone":profile_zone(id).ok()
                }));
            }
        }
        Ok(rows)
    })
    .await
}
#[tauri::command]
pub async fn assign_profile(id: String, previous: String, zone: String) -> Result<(), String> {
    blocking(move || {
        if profile_zone(&id).map_err(error_chain)? != previous {
            return Err("Profile changed. Refresh and review it again.".into());
        }
        if !zone.is_empty()
            && !connect_client()?
                .get_zones()
                .map_err(error_chain)?
                .iter()
                .any(|z| z.name == zone)
        {
            return Err("Unknown zone".into());
        }
        run(
            "nmcli",
            &[
                "connection",
                "modify",
                "uuid",
                &id,
                "connection.zone",
                &zone,
            ],
        )
        .map_err(error_chain)?;
        if profile_zone(&id).map_err(error_chain)? != zone {
            return Err("NetworkManager did not confirm the zone.".into());
        }
        Ok(())
    })
    .await
}
#[tauri::command]
pub async fn log_mode(mode: Option<String>) -> Result<String, String> {
    blocking(move || {
        let client = connect_client()?;
        if let Some(mode) = mode {
            client.set_log_denied(&mode).map_err(error_chain)?;
        }
        client.log_denied().map_err(error_chain)
    })
    .await
}
#[tauri::command]
pub async fn block_source(
    ip: String,
    zone: String,
    timeout: i32,
    remove: Option<bool>,
) -> Result<String, String> {
    blocking(move || {
        let addr = ip.parse::<IpAddr>().map_err(error_chain)?.to_canonical();
        if addr.is_loopback() || addr.is_multicast() || addr.is_unspecified() {
            return Err("Select a unicast source address".into());
        }
        let mut client = connect_client()?;
        let zones = client.get_zones().map_err(error_chain)?;
        let current = zones
            .iter()
            .find(|z| z.name == zone)
            .ok_or("Unknown zone")?;
        let family = if addr.is_ipv4() { "ipv4" } else { "ipv6" };
        let rule = format!("rule family=\"{family}\" source address=\"{addr}\" drop");
        if remove == Some(true) {
            if !current.rich_rules.contains(&rule) {
                return Err("Block no longer present. Refresh the list.".into());
            }
            let saved = client
                .saved_zone(&zone)
                .map_err(error_chain)?
                .rich_rules
                .contains(&rule);
            if saved {
                super::backups::before(&mut client, "Before removing an address block")?;
            }
            let outcome = client
                .remove_rich_rule(&zone, &rule, saved)
                .map_err(error_chain)?;
            monitor::deadline(&zone, &format!("Block {addr}"), 0);
            if outcome.failed() {
                return Err("Runtime block removed. Could not remove the saved block.".into());
            }
            return Ok(format!("Removed source block in {zone}"));
        }
        if !current.is_active {
            return Err("No such active zone".into());
        }
        if current.rich_rules.contains(&rule) {
            return Err("Source block already exists in this zone.".into());
        }
        if timeout == 0 {
            super::backups::before(&mut client, "Before blocking an address")?;
        }
        let outcome = client
            .add_rich_rule_timed(&zone, &rule, timeout == 0, timeout)
            .map_err(error_chain)?;
        monitor::deadline(&zone, &format!("Block {addr}"), timeout);
        if outcome.failed() {
            return Err("Blocked for this session only. Permanent save failed.".into());
        }
        Ok(format!("Added source block in {zone}"))
    })
    .await
}
#[tauri::command]
pub async fn package_owner(pid: u32) -> Result<String, String> {
    blocking(move || {
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).map_err(error_chain)?;
        let exe = path.to_string_lossy();
        let owner = run(
            "rpm",
            &["-qf", "--qf", "%{NAME} %{VERSION} · %{VENDOR}", "--", &exe],
        )
        .unwrap_or_else(|_| "No RPM owner found".into());
        Ok(format!("{exe} · {owner}"))
    })
    .await
}
#[tauri::command]
pub async fn export_data(kind: String, content: String) -> Result<String, String> {
    blocking(move || {
        if !matches!(
            kind.as_str(),
            "events.json" | "events.csv" | "firewall.json"
        ) || content.len() > 32 * 1024 * 1024
        {
            return Err("Invalid export type or size".into());
        }
        let dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .ok_or("Downloads folder unavailable")?;
        let file = dir.join(format!(
            "security-center-{}-{kind}",
            chrono::Local::now().format("%Y%m%d-%H%M%S-%3f")
        ));
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .map_err(error_chain)?;
        out.write_all(content.as_bytes()).map_err(error_chain)?;
        Ok(file.to_string_lossy().into_owned())
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_profile() {
        assert_eq!(
            fields(r"a:Office\: 1\\2:wifi:"),
            ["a", "Office: 1\\2", "wifi", ""]
        )
    }
    #[test]
    fn encryption_is_specific_to_root() {
        let data =
            json!([{"type":"crypt","mountpoints":["/home"]},{"type":"part","mountpoints":["/"]}]);
        assert_eq!(root_encrypted(&data, false), Some(false));
    }
}
