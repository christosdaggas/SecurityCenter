//! Saved zone rules only. Never copy a runtime lease into permanent policy.
use super::{
    blocking, error_chain,
    firewall::connect_client,
    monitor::{db, now},
};
use crate::{
    firewall::{FirewallClient, PermanentOutcome},
    validation::{
        parse_port_spec, validate_firewalld_service, validate_rich_rule, validate_zone_name,
    },
};
use anyhow::{ensure, Context, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", content = "value", deny_unknown_fields)]
enum Rule {
    Port(String),
    Service(String),
    Rich(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Saved {
    version: u8,
    default: String,
    zones: BTreeMap<String, BTreeSet<Rule>>,
}

impl Saved {
    fn read(client: &mut FirewallClient) -> Result<Self> {
        let mut zones = BTreeMap::new();
        for z in client.get_zones()? {
            let saved = client.saved_zone(&z.name)?;
            let rules = saved
                .ports
                .into_iter()
                .map(Rule::Port)
                .chain(saved.services.into_iter().map(Rule::Service))
                .chain(saved.rich_rules.into_iter().map(Rule::Rich))
                .collect();
            zones.insert(z.name, rules);
        }
        Ok(Self {
            version: 1,
            default: client.get_default_zone()?,
            zones,
        })
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1 && self.zones.contains_key(&self.default) && self.zones.len() <= 256,
            "Invalid snapshot format or default zone"
        );
        for (z, rules) in &self.zones {
            ensure!(
                validate_zone_name(z).is_some() && rules.len() <= 4096,
                "Invalid zone or rule count"
            );
            for rule in rules {
                match rule {
                    Rule::Port(p) => {
                        let (port, proto) = p.split_once('/').context("Invalid port")?;
                        ensure!(
                            parse_port_spec(port).is_some()
                                && matches!(proto, "tcp" | "udp" | "sctp" | "dccp"),
                            "Invalid port or protocol"
                        );
                    }
                    Rule::Service(s) => validate_firewalld_service(s)?,
                    Rule::Rich(r) => {
                        validate_rich_rule(r)?;
                        ensure!(r.starts_with("rule "), "Invalid rich rule")
                    }
                }
            }
        }
        Ok(())
    }
    fn store(&self, name: &str, automatic: bool) -> Result<()> {
        self.validate()?;
        ensure!(
            !name.trim().is_empty() && name.len() <= 120,
            "Name the snapshot (up to 120 bytes)"
        );
        let c = db()?;
        let data = serde_json::to_string(self)?;
        ensure!(data.len() <= 2_000_000, "Snapshot exceeds 2 MB");
        let name = if automatic {
            format!("Auto · {name}")
        } else {
            format!("Saved · {name}")
        };
        c.execute(
            "INSERT INTO snapshots(ts,name,data) VALUES(?,?,?)",
            params![now(), name, data],
        )?;
        c.execute("DELETE FROM snapshots WHERE id IN (SELECT id FROM snapshots WHERE name LIKE 'Auto · %' ORDER BY id DESC LIMIT -1 OFFSET 20)",[])?;
        Ok(())
    }
}

pub(super) fn before(client: &mut FirewallClient, action: &str) -> Result<(), String> {
    Saved::read(client)
        .and_then(|s| s.store(action, true))
        .map_err(|e| format!("Cannot save a recovery snapshot: {e}"))
}

#[tauri::command]
pub async fn snapshots() -> Result<Value, String> {
    blocking(|| {
        let c = db().map_err(error_chain)?;
        let mut s = c
            .prepare("SELECT id,ts,name,data FROM snapshots ORDER BY id DESC")
            .map_err(error_chain)?;
        let mut rows = vec![];
        let mut q = s.query([]).map_err(error_chain)?;
        while let Some(row) = q.next().map_err(error_chain)? {
            let data: String = row.get(3).map_err(error_chain)?;
            let saved: Saved = serde_json::from_str(&data).map_err(error_chain)?;
            rows.push(json!({
                "id":row.get::<_,i64>(0).map_err(error_chain)?,
                "ts":row.get::<_,i64>(1).map_err(error_chain)?,
                "name":row.get::<_,String>(2).map_err(error_chain)?,
                "data":saved
            }));
        }
        let current = connect_client().and_then(|mut c| Saved::read(&mut c).map_err(error_chain));
        Ok(json!({"items":rows,"current":current.as_ref().ok(),"error":current.as_ref().err()}))
    })
    .await
}
#[tauri::command]
pub async fn save_snapshot(name: String, import: Option<String>) -> Result<(), String> {
    blocking(move || {
        let saved = if let Some(source) = import {
            if source.len() > 2_000_000 {
                return Err("Import must be under 2 MB".into());
            }
            serde_json::from_str::<Saved>(&source).map_err(error_chain)?
        } else {
            Saved::read(&mut connect_client()?).map_err(error_chain)?
        };
        saved.store(&name, false).map_err(error_chain)
    })
    .await
}
#[tauri::command]
pub async fn delete_snapshot(id: i64) -> Result<(), String> {
    blocking(move || {
        db().map_err(error_chain)?
            .execute("DELETE FROM snapshots WHERE id=?", [id])
            .map(|_| ())
            .map_err(error_chain)
    })
    .await
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Change {
    zone: String,
    add: bool,
    rule: Rule,
}

fn changes(current: &Saved, target: &Saved) -> Vec<Change> {
    let mut result = vec![];
    for (zone, after) in &target.zones {
        if let Some(before) = current.zones.get(zone) {
            for rule in before.symmetric_difference(after) {
                result.push(Change {
                    zone: zone.clone(),
                    add: after.contains(rule),
                    rule: rule.clone(),
                })
            }
        }
    }
    result
}
fn apply(client: &FirewallClient, change: &Change) -> Result<()> {
    let zone = &change.zone;
    let add = change.add;
    let result = match &change.rule {
        Rule::Service(s) => client.apply_permanent(
            zone,
            if add { "addService" } else { "removeService" },
            &(s.as_str(),),
        ),
        Rule::Rich(s) => client.apply_permanent(
            zone,
            if add { "addRichRule" } else { "removeRichRule" },
            &(s.as_str(),),
        ),
        Rule::Port(s) => client.apply_permanent(
            zone,
            if add { "addPort" } else { "removePort" },
            &s.split_once('/').context("Invalid port")?,
        ),
    };
    if let PermanentOutcome::Failed(e) = result {
        anyhow::bail!("{e}")
    }
    Ok(())
}
#[tauri::command]
pub async fn restore_snapshot(
    id: i64,
    expected: Saved,
    selected: Vec<Change>,
    default_zone: Option<String>,
) -> Result<String, String> {
    blocking(move || {
        let text: String = db()
            .map_err(error_chain)?
            .query_row("SELECT data FROM snapshots WHERE id=?", [id], |r| r.get(0))
            .map_err(error_chain)?;
        let target: Saved = serde_json::from_str(&text).map_err(error_chain)?;
        target.validate().map_err(error_chain)?;
        let mut client = connect_client()?;
        let mut current = Saved::read(&mut client).map_err(error_chain)?;
        if current != expected {
            return Err("Configuration changed since preview. Refresh and compare again.".into());
        }
        let mut diff:BTreeSet<_> = changes(&current, &target).into_iter().collect();
        if (selected.is_empty()&&default_zone.is_none())
            || selected.iter().any(|change| !diff.remove(change))
            || default_zone
                .as_ref()
                .is_some_and(|z| z != &target.default || !current.zones.contains_key(z))
        {
            return Err("Snapshot or selected changes no longer match the preview".into());
        }
        current.store("Before restore", true).map_err(error_chain)?;
        for (i, change) in selected.iter().enumerate() {
            apply(&client, change).map_err(|e| {
                format!(
                    "{i} changes applied. Stopped in {}: {e}. Review the recovery snapshot.",
                    change.zone
                )
            })?;
            if let Some(rules) = current.zones.get_mut(&change.zone) {
                if change.add {
                    rules.insert(change.rule.clone());
                } else {
                    rules.remove(&change.rule);
                }
            }
        }
        if let Some(zone) = default_zone {
            if client.get_default_zone().map_err(error_chain)?!=current.default{
                return Err("Saved rules applied. The default zone changed during restore and was left untouched.".into())
            }
            client
                .set_default_zone(&zone)
                .map_err(|e| format!("Rules saved but default zone unchanged: {e}"))?;
            current.default = zone;
        }
        if Saved::read(&mut client).map_err(error_chain)? != current {
            return Err(
                "Saved configuration differs from the preview. Check the recovery snapshot.".into(),
            );
        }
        Ok("Saved changes verified. Reload rules to activate saved ports and services.".into())
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires local firewalld; read-only"]
    fn read_fedora_configuration() -> Result<()> {
        let mut client = FirewallClient::new();
        client.connect()?;
        let snapshot = Saved::read(&mut client)?;
        snapshot.validate()?;
        let zones = client.get_zones()?;
        for zone in zones.iter().filter(|z| z.is_active) {
            for name in &zone.services {
                client.service_rules(name)?;
            }
        }
        client.log_denied()?;
        client.host_policies()?;
        client.query_panic_mode()?;
        Ok(())
    }
    #[test]
    fn changes_preserve_unrelated_zones() {
        let mut a = Saved {
            version: 1,
            default: "home".into(),
            zones: BTreeMap::from([("home".into(), BTreeSet::new())]),
        };
        let mut b = a.clone();
        a.zones.insert(
            "other".into(),
            BTreeSet::from([Rule::Service("ssh".into())]),
        );
        b.zones
            .get_mut("home")
            .unwrap()
            .insert(Rule::Port("80/tcp".into()));
        assert_eq!(changes(&a, &b).len(), 1);
        assert!(changes(&a, &b)[0].add);
        b.zones
            .get_mut("home")
            .unwrap()
            .insert(Rule::Port("70000/tcp".into()));
        assert!(b.validate().is_err());
    }
}
