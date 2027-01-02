// Security Center - Offline GeoIP lookup
// Copyright (C) 2026 Christos Daggas
// SPDX-License-Identifier: LicenseRef-MIT-Commons-Clause-1.0

//! Fully offline country lookup for remote IPs, backed by a GeoIP2-compatible
//! MaxMind database. The default source is IP2Location LITE DB1 (CC BY-SA 4.0).
//!
//! No network calls are ever made — a security app must not leak the hosts a
//! user connects to by querying an online IP-geolocation service. If no local
//! database is present, the app downloads the free IP2Location LITE database
//! into the user's data directory and refreshes it periodically. Individual IP
//! lookups always stay offline.
//!
//! Database search order:
//!   1. `$SECURITY_CENTER_GEOIP_DB`
//!   2. user data directory (`$XDG_DATA_HOME/daggas/security-center/GeoIP`)
//!      for `ip2location-lite-db1.mmdb`, or a fallback `dbip-country-lite.mmdb`
//!   3. common system paths (`/usr/share/GeoIP`, `/var/lib/GeoIP`, …)
//!      for `ip2location-lite-db1.mmdb`, `dbip-country-lite.mmdb`,
//!      `GeoLite2-Country.mmdb`, or `country.mmdb`.

use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use maxminddb::{geoip2, Reader};

const DB_NAME: &str = "ip2location-lite-db1.mmdb";
const DBIP_DB_NAME: &str = "dbip-country-lite.mmdb";
const DATABASE_URL: &str = "https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.MMDB.ZIP";
const MAX_COMPRESSED_DB_SIZE: u64 = 64 * 1024 * 1024;
const MAX_DATABASE_SIZE: u64 = 128 * 1024 * 1024;
const DB_REFRESH_AGE: Duration = Duration::from_secs(32 * 24 * 60 * 60);
static DOWNLOAD_ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// A loaded GeoIP database (or a no-op when none is available).
pub struct GeoIp {
    reader: Option<Reader<Vec<u8>>>,
}

impl GeoIp {
    /// Load the first database found, downloading IP2Location LITE on first
    /// use when no local database is already installed.
    pub fn load() -> Self {
        Self {
            reader: find_database().and_then(|path| match Reader::open_readfile(&path) {
                Ok(r) => {
                    tracing::info!("Loaded GeoIP database: {}", path.display());
                    Some(r)
                }
                Err(e) => {
                    tracing::warn!("Failed to open GeoIP database {}: {}", path.display(), e);
                    None
                }
            }),
        }
    }

    /// Whether a database is loaded and lookups can return results.
    #[allow(dead_code)] // public API; used by tests and future UI hints
    pub fn is_available(&self) -> bool {
        self.reader.is_some()
    }

    /// Look up the ISO 3166-1 alpha-2 country code for an address.
    #[allow(dead_code)] // public API; useful for tests and future filtering
    pub fn country_iso(&self, addr: IpAddr) -> Option<String> {
        self.country_details(addr).map(|(iso, _)| iso)
    }

    /// Look up a display label: "🇩🇪 Germany" when the database resolves a
    /// country, otherwise `None`.
    pub fn country_label(&self, addr: IpAddr) -> Option<String> {
        let (iso, name) = self.country_details(addr)?;
        Some(format!("{} {}", flag_emoji(&iso), name))
    }

    fn country_details(&self, addr: IpAddr) -> Option<(String, String)> {
        let reader = self.reader.as_ref()?;
        // Private/loopback ranges are never in the DB — skip the lookup.
        // Shared helper keeps geoip/ipinfo/network in agreement (ULA,
        // link-local, mapped-v4-private included).
        if is_private(&addr) {
            return None;
        }
        let country: geoip2::Country = reader.lookup(addr).ok()?.decode().ok()??;
        let iso = country.country.iso_code?.to_uppercase();
        let name = country.country.names.english.unwrap_or(iso.as_str());
        let display = friendly_country_name(name).to_string();
        Some((iso, display))
    }
}

/// Shorten official country names used by the IP2Location data set so labels
/// fit the connection cards and match the wording people expect.
fn friendly_country_name(name: &str) -> &str {
    match name {
        "United States of America" => "United States",
        "United Kingdom of Great Britain and Northern Ireland" => "United Kingdom",
        "Russian Federation" => "Russia",
        "Korea (Republic of)" => "South Korea",
        "Korea (Democratic People's Republic of)" => "North Korea",
        "Iran (Islamic Republic of)" => "Iran",
        "Syrian Arab Republic" => "Syria",
        "Viet Nam" => "Vietnam",
        "Bolivia (Plurinational State of)" => "Bolivia",
        "Venezuela (Bolivarian Republic of)" => "Venezuela",
        "Tanzania, United Republic of" => "Tanzania",
        "Moldova (Republic of)" => "Moldova",
        "Taiwan, Province of China" => "Taiwan",
        other => other,
    }
}

/// Convert a 2-letter ISO country code into its Unicode flag emoji.
/// Returns an empty string for anything that is not two ASCII letters.
pub fn flag_emoji(iso: &str) -> String {
    let iso = iso.trim();
    if iso.len() != 2 || !iso.chars().all(|c| c.is_ascii_alphabetic()) {
        return String::new();
    }
    // Each letter maps to a Regional Indicator Symbol (U+1F1E6..U+1F1FF).
    iso.to_ascii_uppercase()
        .chars()
        .filter_map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect()
}

/// Reserved / non-routable ranges that never have a GeoIP entry.
/// Delegates to the shared validator so all modules agree.
fn is_private(addr: &IpAddr) -> bool {
    crate::validation::is_non_routable_ip(addr)
}

/// Find a MaxMind-format database in known locations.
fn find_database() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("SECURITY_CENTER_GEOIP_DB") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Some(candidate) = user_database_path() {
        if candidate.is_file() {
            if user_database_is_stale(&candidate) {
                tracing::info!(
                    "GeoIP database is older than {} days; checking for an update",
                    DB_REFRESH_AGE.as_secs() / 86_400
                );
                if let Some(updated) = download_database_once() {
                    return Some(updated);
                }
                tracing::warn!("GeoIP update failed; continuing with the existing database");
            }
            return Some(candidate);
        }
    }

    // Prefer IP2Location and keep DB-IP Lite as an offline fallback.
    if let Some(dbip) = dbip_database_path() {
        if dbip.is_file() {
            if let Some(updated) = download_database_once() {
                return Some(updated);
            }
            tracing::warn!("GeoIP update unavailable; using the DB-IP fallback database");
            return Some(dbip);
        }
    }

    const DIRS: [&str; 4] = [
        "/usr/share/GeoIP",
        "/var/lib/GeoIP",
        "/usr/share/dbip",
        "/usr/local/share/GeoIP",
    ];
    const NAMES: [&str; 4] = [
        DB_NAME,
        DBIP_DB_NAME,
        "GeoLite2-Country.mmdb",
        "country.mmdb",
    ];

    for dir in DIRS {
        for name in NAMES {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    download_database_once()
}

fn user_database_is_stale(path: &Path) -> bool {
    let modified = match fs::metadata(path).and_then(|metadata| metadata.modified()) {
        Ok(modified) => modified,
        Err(error) => {
            tracing::warn!(
                "Could not read GeoIP database age for {}: {}",
                path.display(),
                error
            );
            return false;
        }
    };

    database_age_exceeds(modified, SystemTime::now(), DB_REFRESH_AGE)
}

fn database_age_exceeds(modified: SystemTime, now: SystemTime, max_age: Duration) -> bool {
    now.duration_since(modified).is_ok_and(|age| age > max_age)
}

fn user_database_path() -> Option<PathBuf> {
    crate::config::data_dir().map(|dir| dir.join("GeoIP").join(DB_NAME))
}

fn dbip_database_path() -> Option<PathBuf> {
    crate::config::data_dir().map(|dir| dir.join("GeoIP").join(DBIP_DB_NAME))
}

fn download_database_once() -> Option<PathBuf> {
    // Only claim the one-shot flag when the download actually succeeds, so a
    // transient failure retries on the next lookup instead of never again
    // until restart.
    if DOWNLOAD_ATTEMPTED.load(Ordering::Acquire) {
        return None;
    }

    match download_database() {
        Ok(path) => {
            DOWNLOAD_ATTEMPTED.store(true, Ordering::Release);
            Some(path)
        }
        Err(e) => {
            tracing::warn!("GeoIP database download failed: {}", e);
            None
        }
    }
}

fn download_database() -> Result<PathBuf, String> {
    let target =
        user_database_path().ok_or_else(|| "user data directory is unavailable".to_string())?;
    let parent = target
        .parent()
        .ok_or_else(|| "GeoIP database target has no parent directory".to_string())?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {}", parent.display(), e))?;

    tracing::info!("Downloading GeoIP database: {}", DATABASE_URL);

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(format!("security-center/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {}", e))?;

    let response = client
        .get(DATABASE_URL)
        .send()
        .map_err(|e| format!("download request failed: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("download returned HTTP {}", response.status()));
    }

    let mut compressed = Vec::new();
    // Take MAX+1 to detect truncation: a full-size read means the body was cut.
    response
        .take(MAX_COMPRESSED_DB_SIZE + 1)
        .read_to_end(&mut compressed)
        .map_err(|e| format!("failed to read download: {}", e))?;
    if compressed.is_empty() {
        return Err("download was empty".to_string());
    }
    if compressed.len() as u64 > MAX_COMPRESSED_DB_SIZE {
        return Err(format!(
            "download exceeds {} MiB limit, aborting",
            MAX_COMPRESSED_DB_SIZE / 1024 / 1024
        ));
    }

    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(compressed))
        .map_err(|e| format!("failed to open ZIP archive: {e}"))?;
    let entry_count = archive.len();
    let mut database = Vec::new();
    let mut found = false;
    for index in 0..entry_count {
        let entry = archive
            .by_index(index)
            .map_err(|e| format!("failed to read ZIP entry: {e}"))?;
        let name = entry
            .name()
            .map_err(|e| format!("failed to read ZIP entry name: {e}"))?
            .to_ascii_lowercase();
        if !name.ends_with(".mmdb") {
            continue;
        }
        entry
            .take(MAX_DATABASE_SIZE + 1)
            .read_to_end(&mut database)
            .map_err(|e| format!("failed to decompress database: {e}"))?;
        if database.len() as u64 > MAX_DATABASE_SIZE {
            return Err(format!(
                "decompressed database exceeds {} MiB limit, aborting",
                MAX_DATABASE_SIZE / 1024 / 1024
            ));
        }
        found = true;
        break;
    }
    if !found {
        return Err("ZIP archive contained no .mmdb database".to_string());
    }
    if database.is_empty() {
        return Err("decompressed database was empty".to_string());
    }

    let tmp = target.with_file_name(format!("{DB_NAME}.tmp"));
    let mut file =
        fs::File::create(&tmp).map_err(|e| format!("failed to create {}: {}", tmp.display(), e))?;
    file.write_all(&database)
        .map_err(|e| format!("failed to write {}: {}", tmp.display(), e))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync {}: {}", tmp.display(), e))?;

    Reader::open_readfile(&tmp)
        .map_err(|e| format!("downloaded database failed validation: {}", e))?;

    fs::rename(&tmp, &target).map_err(|e| {
        format!(
            "failed to move {} to {}: {}",
            tmp.display(),
            target.display(),
            e
        )
    })?;
    tracing::info!("Installed GeoIP database: {}", target.display());
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_flag_emoji() {
        assert_eq!(flag_emoji("DE"), "🇩🇪");
        assert_eq!(flag_emoji("us"), "🇺🇸"); // case-insensitive
        assert_eq!(flag_emoji("GR"), "🇬🇷");
    }

    #[test]
    fn test_friendly_country_names() {
        assert_eq!(
            friendly_country_name("United States of America"),
            "United States"
        );
        assert_eq!(
            friendly_country_name("United Kingdom of Great Britain and Northern Ireland"),
            "United Kingdom"
        );
        assert_eq!(friendly_country_name("Germany"), "Germany");
    }

    #[test]
    fn test_flag_emoji_invalid() {
        assert_eq!(flag_emoji(""), "");
        assert_eq!(flag_emoji("USA"), "");
        assert_eq!(flag_emoji("1A"), "");
        assert_eq!(flag_emoji("D"), "");
    }

    #[test]
    fn test_private_addresses_skipped() {
        // With no database loaded, lookups are always None and never panic.
        let geo = GeoIp { reader: None };
        assert_eq!(
            geo.country_iso(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            None
        );
        assert_eq!(geo.country_iso(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), None);
        assert!(!geo.is_available());
    }

    #[test]
    fn test_is_private() {
        assert!(is_private(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_private(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_private(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn test_configured_database_resolves_public_ip() {
        if std::env::var("SECURITY_CENTER_GEOIP_DB").is_err() {
            return;
        }

        let geo = GeoIp::load();
        let label = geo.country_label(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(label
            .as_deref()
            .is_some_and(|l| l.contains("United States")));
    }

    #[test]
    fn test_geoip_database_refresh_age() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100 * 86_400);
        let recent = now - Duration::from_secs(10 * 86_400);
        let stale = now - Duration::from_secs(33 * 86_400);
        let future = now + Duration::from_secs(1);

        assert!(!database_age_exceeds(recent, now, DB_REFRESH_AGE));
        assert!(database_age_exceeds(stale, now, DB_REFRESH_AGE));
        assert!(!database_age_exceeds(future, now, DB_REFRESH_AGE));
    }
}
