//! Opt-in local observation. No privileged helper or process command-line history.
use super::{blocking, error_chain, network::geoip};
use crate::admin::{collect_socket_bytes, FirewallStatus, NetworkExposure};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    sync::{mpsc, Mutex, OnceLock},
    thread,
    time::Duration,
};

pub(super) fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn init(c: &Connection) -> Result<()> {
    c.busy_timeout(Duration::from_secs(3))?;
    c.execute_batch("PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS pref(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS capture(id INTEGER PRIMARY KEY, since INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS events(ts INTEGER,kind TEXT,level TEXT,detail TEXT,ip TEXT,port INTEGER,proto TEXT,source TEXT UNIQUE);
        CREATE INDEX IF NOT EXISTS event_time ON events(ts);
        CREATE TABLE IF NOT EXISTS traffic(day TEXT,app TEXT,exe TEXT,ip TEXT,port INTEGER,rx INTEGER,tx INTEGER,first INTEGER,last INTEGER,PRIMARY KEY(day,app,exe,ip,port));
        CREATE INDEX IF NOT EXISTS app_history ON traffic(app,exe,ip);
        CREATE INDEX IF NOT EXISTS last_sample ON traffic(last);
        CREATE TABLE IF NOT EXISTS timers(zone TEXT,description TEXT,expires INTEGER,PRIMARY KEY(zone,description));
        CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,name TEXT,data TEXT);")?;
    Ok(())
}
pub(super) fn db() -> Result<Connection> {
    let dir = dirs::data_local_dir()
        .context("No local data directory")?
        .join("daggas/security-center/history");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let metadata = dir.symlink_metadata()?;
    anyhow::ensure!(metadata.is_dir(), "Invalid history directory");
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let file = dir.join("local.db");
    if !file.try_exists()? {
        match fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&file)
        {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => (),
        }
    }
    anyhow::ensure!(file.symlink_metadata()?.is_file(), "Invalid history file");
    let c = Connection::open(file)?;
    init(&c)?;
    Ok(c)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Options {
    enabled: bool,
    days: i64,
    alerts: Vec<String>,
}

fn options(c: &Connection) -> Result<Options> {
    let saved: Option<String> = c
        .query_row("SELECT data FROM pref WHERE id=1", [], |r| r.get(0))
        .optional()?;
    Ok(match saved {
        Some(s) => serde_json::from_str(&s)?,
        None => Options {
            enabled: false,
            days: 30,
            alerts: vec![],
        },
    })
}
fn capture_start(c: &Connection) -> Result<i64> {
    Ok(
        c.query_row("SELECT since FROM capture WHERE id=1", [], |row| row.get(0))
            .optional()?
            .unwrap_or(0),
    )
}
fn reset_capture(c: &Connection) -> Result<()> {
    // Both the journal and the signal queue may still contain observations
    // from before consent, or from the second in which history was cleared.
    c.execute("INSERT OR REPLACE INTO capture VALUES(1,?)", [now() + 1])?;
    Ok(())
}
fn prune(c: &Connection, days: i64) -> Result<()> {
    let cutoff = now() - days * 86400;
    c.execute("DELETE FROM events WHERE ts<?", [cutoff])?;
    c.execute("DELETE FROM traffic WHERE first<?", [cutoff])?;
    c.execute("DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY ts DESC LIMIT -1 OFFSET 50000)",[])?;
    c.execute("DELETE FROM traffic WHERE rowid IN (SELECT rowid FROM traffic ORDER BY last DESC LIMIT -1 OFFSET 100000)",[])?;
    Ok(())
}

#[tauri::command]
pub async fn monitor_options(settings: Option<Options>) -> Result<Options, String> {
    blocking(move || {
        let mut c = db().map_err(error_chain)?;
        if let Some(o) = settings {
            if !matches!(o.days, 7 | 30 | 90)
                || o.alerts.len() > 8
                || o.alerts.iter().any(|a| {
                    !matches!(
                        a.as_str(),
                        "Firewall"
                            | "Exposure"
                            | "Service"
                            | "SSH"
                            | "Application"
                            | "Destination"
                            | "Network"
                            | "Blocked"
                    )
                })
            {
                return Err("Invalid monitoring settings".into());
            }
            let tx = c.transaction().map_err(error_chain)?;
            if o.enabled != options(&tx).map_err(error_chain)?.enabled {
                reset_capture(&tx).map_err(error_chain)?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO pref VALUES(1,?)",
                [serde_json::to_string(&o).map_err(error_chain)?],
            )
            .map_err(error_chain)?;
            prune(&tx, o.days).map_err(error_chain)?;
            tx.commit().map_err(error_chain)?;
        }
        options(&c).map_err(error_chain)
    })
    .await
}
#[tauri::command]
pub async fn clear_history() -> Result<(), String> {
    blocking(|| {
        let mut c = db().map_err(error_chain)?;
        let tx = c.transaction().map_err(error_chain)?;
        reset_capture(&tx).map_err(error_chain)?;
        tx.execute_batch("DELETE FROM events; DELETE FROM traffic;")
            .map_err(error_chain)?;
        tx.commit().map_err(error_chain)
    })
    .await
}

pub(super) fn deadline(zone: &str, description: &str, timeout: i32) {
    if let Err(e) = db().and_then(|c| {
        if timeout == 0 {
            c.execute(
                "DELETE FROM timers WHERE zone=? AND description=?",
                params![zone, description],
            )?;
        } else {
            c.execute(
                "INSERT OR REPLACE INTO timers VALUES(?,?,?)",
                params![zone, description, now() + i64::from(timeout)],
            )?;
        }
        Ok(())
    }) {
        tracing::warn!("Could not record rule expiry: {e}")
    }
}
#[tauri::command]
pub async fn timers() -> Result<Vec<Value>, String> {
    blocking(|| {
        let c = db().map_err(error_chain)?;
        c.execute("DELETE FROM timers WHERE expires<=?", [now()])
            .map_err(error_chain)?;
        let mut s = c
            .prepare("SELECT zone,description,expires FROM timers ORDER BY expires")
            .map_err(error_chain)?;
        let rows = s
            .query_map([], |r| {
                Ok(json!({
                    "zone":r.get::<_,String>(0)?,
                    "description":r.get::<_,String>(1)?,
                    "expires":r.get::<_,i64>(2)?
                }))
            })
            .map_err(error_chain)?;
        rows.collect::<Result<_, _>>().map_err(error_chain)
    })
    .await
}

#[derive(Default)]
struct Status {
    last: i64,
    error: String,
    journal: String,
    signals: bool,
}
fn status() -> std::sync::MutexGuard<'static, Status> {
    static STATUS: OnceLock<Mutex<Status>> = OnceLock::new();
    STATUS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
#[tauri::command]
pub async fn history(applications: bool) -> Result<Value, String> {
    blocking(move || read_history(&db().map_err(error_chain)?, applications).map_err(error_chain))
        .await
}
fn read_history(c: &Connection, apps: bool) -> Result<Value> {
    let opts = options(c)?;
    let mut rows = vec![];
    let mut s=c.prepare(if apps {
        "SELECT day,app,exe,ip,port,rx,tx,first,last FROM traffic WHERE last>=? ORDER BY last DESC LIMIT 10001"
    }else{"SELECT ts,kind,level,detail,ip,port,proto FROM events WHERE ts>=? ORDER BY ts DESC,rowid DESC LIMIT 10001"})?;
    let mut result = s.query([now() - opts.days * 86400])?;
    let mut countries = HashMap::new();
    while let Some(r) = result.next()? {
        let ip: String = r.get(if apps { 3 } else { 4 })?;
        let country = countries
            .entry(ip.clone())
            .or_insert_with(|| ip.parse().ok().and_then(|ip| geoip().country_label(ip)));
        let text = |i: usize| r.get::<_, String>(i);
        let n = |i: usize| r.get::<_, i64>(i);
        rows.push(if apps {
            json!({
                "day":text(0)?, "app":text(1)?, "exe":text(2)?, "ip":ip, "port":n(4)?,
                "rx":n(5)?, "tx":n(6)?, "first":n(7)?, "last":n(8)?, "country":country
            })
        } else {
            json!({
                "ts":n(0)?, "kind":text(1)?, "level":text(2)?, "detail":text(3)?,
                "ip":ip, "port":n(5)?, "proto":text(6)?, "country":country
            })
        });
    }
    let limited = rows.len() > 10000;
    rows.truncate(10000);
    let state = status();
    Ok(
        json!({"options":opts,"rows":rows,"limited":limited,"last":state.last,"error":state.error,"journal":state.journal,"signals":state.signals}),
    )
}

struct Event {
    ts: i64,
    kind: &'static str,
    level: &'static str,
    detail: String,
    ip: String,
    port: u16,
    proto: String,
    source: Option<String>,
}
impl Event {
    fn new(kind: &'static str, level: &'static str, detail: impl Into<String>) -> Self {
        Self {
            ts: now(),
            kind,
            level,
            detail: detail.into(),
            ip: String::new(),
            port: 0,
            proto: String::new(),
            source: None,
        }
    }
    fn save(&self, c: &Connection) -> Result<bool> {
        Ok(c.execute(
            "INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?)",
            params![
                self.ts,
                self.kind,
                self.level,
                self.detail,
                self.ip,
                self.port,
                self.proto,
                self.source
            ],
        )? == 1)
    }
}
fn parse_journal(v: &Value) -> Option<Event> {
    let msg = v["MESSAGE"].as_str()?;
    let mut e = if v["_TRANSPORT"] == "kernel" {
        let (prefix, fields) = msg.split_once("IN=")?;
        if !["REJECT", "DROP", "DENIED"]
            .iter()
            .any(|k| prefix.to_ascii_uppercase().contains(k))
        {
            return None;
        }
        let field = |key: &str| fields.split_whitespace().find_map(|s| s.strip_prefix(key));
        let ip = field("SRC=")?.parse::<IpAddr>().ok()?;
        let mut e = Event::new(
            "Blocked",
            "Info",
            prefix.trim().chars().take(100).collect::<String>(),
        );
        e.ip = ip.to_string();
        e.port = field("DPT=")
            .and_then(|s| s.parse().ok())
            .unwrap_or_default();
        e.proto = field("PROTO=")?.chars().take(12).collect();
        e
    } else if v["_SYSTEMD_UNIT"] == "sshd.service"
        && (msg.contains("Failed password")
            || msg.contains("authentication failure")
            || msg.contains("Failed publickey"))
    {
        let mut e = Event::new("SSH", "Attention", "SSH authentication failure");
        e.ip = msg
            .split_whitespace()
            .find_map(|x| x.trim_start_matches("rhost=").parse::<IpAddr>().ok())
            .map(|x| x.to_string())
            .unwrap_or_default();
        e
    } else if v["_PID"] == "1" && msg.contains("Failed with result") {
        Event::new(
            "Service",
            "Critical",
            msg.chars().take(180).collect::<String>(),
        )
    } else if v["_SYSTEMD_UNIT"] == "firewalld.service" && msg.contains("ERROR") {
        Event::new(
            "Firewall",
            "Attention",
            "firewalld reported an error. Review the system journal.",
        )
    } else {
        return None;
    };
    e.ts = v["__REALTIME_TIMESTAMP"].as_str()?.parse::<i64>().ok()? / 1_000_000;
    e.source = Some(v["__CURSOR"].as_str()?.to_owned());
    Some(e)
}
fn journal(since: i64) -> Result<Vec<Event>> {
    let out = super::tools::run(
        "journalctl",
        &[
            "--no-pager",
            "-o",
            "json",
            "--output-fields=MESSAGE,_TRANSPORT,_PID,_SYSTEMD_UNIT",
            "-n",
            "1000",
            "--since",
            &format!("@{since}"),
            "_TRANSPORT=kernel",
            "+",
            "_SYSTEMD_UNIT=sshd.service",
            "+",
            "_PID=1",
            "+",
            "_SYSTEMD_UNIT=firewalld.service",
        ],
    )?;
    status().journal = if out.lines().count() >= 1000 {
        "Busy journal: some records may be missing."
    } else if out.trim().is_empty() {
        "No recent records visible. Journal access depends on your account."
    } else {
        "Only journal records readable by your account are included."
    }
    .into();
    Ok(out
        .lines()
        .filter_map(|line| {
            serde_json::from_str(line)
                .ok()
                .and_then(|v| parse_journal(&v))
        })
        .collect())
}

fn listen(tx: &mpsc::SyncSender<Event>) -> Result<()> {
    let conn = zbus::blocking::Connection::system()?;
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(crate::firewall::BUS_NAME)?
        .path(crate::firewall::paths::ROOT)?
        .build();
    let iter = zbus::blocking::MessageIterator::for_match_rule(rule, &conn, Some(128))?;
    status().signals = true;
    for msg in iter {
        let msg = msg?;
        let header = msg.header();
        let Some(member) = header.member() else {
            continue;
        };
        let name = member.as_str();
        let b = msg.body();
        let detail = match name {
            "PortAdded" => b
                .deserialize::<(String, String, String, i32)>()
                .map(|(z, p, t, _)| format!("{z}: allowed {p}/{t}"))
                .ok(),
            "PortRemoved" => b
                .deserialize::<(String, String, String)>()
                .map(|(z, p, t)| format!("{z}: removed {p}/{t}"))
                .ok(),
            "ServiceAdded" | "RichRuleAdded" => b
                .deserialize::<(String, String, i32)>()
                .map(|(z, v, _)| format!("{z}: added {v}"))
                .ok(),
            "ServiceRemoved" | "RichRuleRemoved" | "ZoneOfInterfaceChanged" => b
                .deserialize::<(String, String)>()
                .map(|(z, v)| format!("{name}: {z} · {v}"))
                .ok(),
            "DefaultZoneChanged" | "LogDeniedChanged" => b
                .deserialize::<String>()
                .map(|v| format!("{name}: {v}"))
                .ok(),
            "Reloaded" | "PanicModeEnabled" | "PanicModeDisabled" | "ZoneUpdated"
            | "ForwardPortAdded" | "ForwardPortRemoved" | "SourcePortAdded"
            | "SourcePortRemoved" => Some(name.to_string()),
            _ => None,
        };
        if let Some(detail) = detail {
            if name == "Reloaded" {
                if let Ok(c) = db() {
                    let _ = c.execute("DELETE FROM timers", []);
                }
            }
            let _ = tx.try_send(Event::new(
                if name == "ZoneOfInterfaceChanged" {
                    "Network"
                } else {
                    "Firewall"
                },
                "Info",
                detail,
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
struct Sampler {
    sockets: HashMap<(u64, String, String, u16), (u64, u64)>,
    exposed: Option<HashSet<String>>,
    connected: Option<bool>,
    last: i64,
    since: i64,
    alerted: HashMap<&'static str, i64>,
}

fn delta(old: Option<&(u64, u64)>, current: (u64, u64)) -> (u64, u64) {
    old.map(|(rx, tx)| (current.0.saturating_sub(*rx), current.1.saturating_sub(*tx)))
        .unwrap_or_default()
}
impl Sampler {
    fn sample(&mut self, c: &mut Connection, rx: &mpsc::Receiver<Event>) -> Result<()> {
        let start = now();
        let since = capture_start(c)?;
        if self.since != since {
            *self = Self {
                since,
                ..Default::default()
            };
        }
        if start < since {
            return Ok(());
        }
        let mut events: Vec<_> = rx.try_iter().collect();
        match journal(since.max(if self.last == 0 {
            start - 60
        } else {
            self.last
        })) {
            Ok(batch) => events.extend(batch),
            Err(e) => status().journal = format!("Journal unavailable: {e}"),
        }
        let mut scanner = NetworkExposure::new();
        let up = super::firewall::connect_client().is_ok();
        if self.connected.replace(up).is_some_and(|was| was != up) {
            events.push(if up {
                Event::new("Firewall", "Info", "firewalld is available")
            } else {
                Event::new("Firewall", "Critical", "Lost contact with firewalld")
            });
        }
        if up {
            let listeners = scanner.scan()?;
            let exposed: HashSet<_> = listeners
                .iter()
                .filter(|e| {
                    e.is_exposed() && matches!(e.firewall_status, FirewallStatus::Allowed { .. })
                })
                .map(|e| {
                    format!(
                        "{} · {}:{}/{}",
                        e.process_name.as_deref().unwrap_or("Unknown"),
                        e.local_addr,
                        e.port,
                        e.protocol.as_str()
                    )
                })
                .collect();
            if let Some(old) = &self.exposed {
                for item in exposed.difference(old) {
                    events.push(Event::new(
                        "Exposure",
                        "Attention",
                        format!("New allowed listener: {item}"),
                    ))
                }
                for item in old.difference(&exposed) {
                    events.push(Event::new(
                        "Exposure",
                        "Info",
                        format!("Listener no longer observed as allowed: {item}"),
                    ));
                }
            }
            self.exposed = Some(exposed);
        }
        let connections = scanner.scan_connections()?;
        let bytes = collect_socket_bytes().unwrap_or_default();
        let mut sockets = HashMap::new();
        let day = chrono::Local::now().format("%F").to_string();
        let tx = c.transaction()?;
        let opts = options(&tx)?;
        if !opts.enabled || capture_start(&tx)? != since {
            return Ok(());
        }
        for item in connections.iter().filter(|x| x.is_remote()) {
            let app = item.process_label();
            let exe = item
                .pid
                .and_then(|pid| fs::read_link(format!("/proc/{pid}/exe")).ok())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ip = item.remote_addr.to_string();
            let port = item.remote_port;
            let key = (item.inode, exe.clone(), ip.clone(), port);
            let first_sample = !self.sockets.contains_key(&key);
            let (down, up) = if let Some(current) = bytes.get(&item.inode) {
                let d = delta(self.sockets.get(&key), *current);
                sockets.insert(key, *current);
                d
            } else {
                (0, 0)
            };
            if app != "unknown" && first_sample {
                let seen: i64 = tx.query_row(
                    "SELECT CASE
                     WHEN EXISTS(SELECT 1 FROM traffic WHERE app=?1 AND exe=?2 AND ip=?3) THEN 2
                     WHEN EXISTS(SELECT 1 FROM traffic WHERE app=?1 AND exe=?2) THEN 1
                     ELSE 0 END",
                    params![app, exe, ip],
                    |r| r.get(0),
                )?;
                if seen < 2 {
                    let mut e = if seen == 0 {
                        Event::new(
                            "Application",
                            "Info",
                            format!("First observed connection: {app}"),
                        )
                    } else {
                        Event::new("Destination", "Info", format!("New destination for {app}"))
                    };
                    e.ip = ip.clone();
                    e.port = port;
                    e.proto = "TCP".into();
                    events.push(e);
                }
            }
            tx.execute(
                "INSERT INTO traffic VALUES(?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(day,app,exe,ip,port) DO UPDATE SET
                 rx=rx+excluded.rx,tx=tx+excluded.tx,last=excluded.last",
                params![day, app, exe, ip, port, down, up, start, start],
            )?;
        }
        let mut notify = HashMap::new();
        for e in events.into_iter().filter(|e| e.ts >= since) {
            if e.save(&tx)? && opts.alerts.iter().any(|k| k == e.kind) && e.ts >= start - 60 {
                if e.kind == "SSH"
                    && tx.query_row(
                        "SELECT count(*) FROM events WHERE kind='SSH' AND ts>=?",
                        [start - 300],
                        |r| r.get::<_, i64>(0),
                    )? < 3
                {
                    continue;
                }
                let group = notify.entry(e.kind).or_insert((0, e.detail));
                group.0 += 1;
            }
        }
        if self.last == 0 || self.last / 600 != start / 600 {
            prune(&tx, opts.days)?
        }
        tx.commit()?;
        self.sockets = sockets;
        self.last = start;
        for (kind, (count, detail)) in notify {
            if start - self.alerted.get(kind).copied().unwrap_or_default() < 60 {
                continue;
            }
            self.alerted.insert(kind, start);
            let body = if count > 1 {
                format!("{count} new events. Open Security events for details.")
            } else {
                detail
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            super::tools::run(
                "notify-send",
                &[
                    "-a",
                    "Security Center",
                    "--",
                    &format!("Security Center · {kind}"),
                    &body,
                ],
            )?;
        }
        Ok(())
    }
}

pub fn start() {
    let (tx, rx) = mpsc::sync_channel(256);
    thread::spawn(move || loop {
        if let Err(e) = listen(&tx) {
            tracing::warn!("Firewall events unavailable: {e}")
        }
        status().signals = false;
        thread::sleep(Duration::from_secs(30));
    });
    thread::spawn(move || {
        let mut sampler = Sampler::default();
        let mut maintenance = 0;
        loop {
            let result = db().and_then(|mut c| {
                let opts = options(&c)?;
                if now() >= maintenance {
                    prune(&c, opts.days)?;
                    c.execute("DELETE FROM timers WHERE expires<=?", [now()])?;
                    maintenance = now() + 3600;
                }
                if opts.enabled {
                    sampler.sample(&mut c, &rx)?;
                    status().last = sampler.last;
                } else {
                    sampler = Sampler::default();
                    rx.try_iter().for_each(drop);
                    status().last = 0;
                }
                Ok(())
            });
            status().error = result.err().map(|e| e.to_string()).unwrap_or_default();
            thread::sleep(Duration::from_secs(10));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "read-only system sampling; in-memory database"]
    fn sample_with_no_alerts() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        init(&c)?;
        c.execute(
            "INSERT INTO pref VALUES(1,?)",
            [r#"{"enabled":true,"days":7,"alerts":[]}"#],
        )?;
        let (tx, rx) = mpsc::sync_channel(2);
        tx.send(Event::new("Firewall", "Info", "Test")).unwrap();
        let mut sampler = Sampler::default();
        sampler.sample(&mut c, &rx)?;
        anyhow::ensure!(sampler.last > 0);
        anyhow::ensure!(
            c.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))? > 0
        );
        Ok(())
    }
    #[test]
    fn no_initial_or_reset_spike() {
        assert_eq!(delta(None, (100, 200)), (0, 0));
        assert_eq!(delta(Some(&(10, 12)), (28, 1)), (18, 0));
    }
    #[test]
    fn journal_dedup_and_retention() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        let mut v = json!({"MESSAGE":"filter_IN_public_REJECT: IN=en0 SRC=192.0.2.1 PROTO=TCP DPT=22","_TRANSPORT":"kernel","__CURSOR":"record","__REALTIME_TIMESTAMP":"123456789"});
        let e = parse_journal(&v).unwrap();
        assert_eq!(e.port, 22);
        assert!(e.save(&c).unwrap());
        assert!(!e.save(&c).unwrap());
        v["_TRANSPORT"] = json!("stdout");
        assert!(parse_journal(&v).is_none());
        prune(&c, 7).unwrap();
        assert!(e.save(&c).unwrap());
        assert!(!options(&c).unwrap().enabled);
    }
}
