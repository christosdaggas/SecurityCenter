# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.0.x   | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities to the project maintainer via GitHub private vulnerability reporting or by opening a draft security advisory.

Do not open public issues for security bugs.

## Threat Model

- This application is a **single-user desktop utility** for managing Linux system security.
- It trusts the local system D-Bus, firewalld, systemd and NetworkManager.
- It does **not** trust the contents of user-writable configuration files (`~/.config/daggas/security-center/settings.json` or `~/.local/share/daggas/security-center/port_metadata.json`). These files are validated and sanitized at load time.
- Regular outbound HTTPS requests go **only** to `api.github.com` (update checks) and `download.ip2location.com` (offline GeoIP database download).
- On-demand IP lookups are opt-in per click, can be disabled in Preferences, and only contact `ipwho.is` (HTTPS) with an `ip-api.com` HTTP fallback.
- Firewall and service changes use D-Bus and Polkit. Connection zone assignments use `nmcli` with a saved UUID under NetworkManager policy.
- Local monitoring is opt-in. The SQLite database includes monitoring preferences, timers and recovery snapshots. When monitoring is enabled, it also records events, process names, executable paths, remote addresses and traffic estimates. The database is protected by account permissions and is not encrypted by the app. Notifications can expose details on the lock screen.

## Environment Variables

- `RUST_LOG` — Controls tracing log level. Defaults to `info`. Setting `RUST_LOG=trace` may log sensitive system information (firewall rules, service states, network topology) to the console.

## Security Features

- Configuration files are created with `0o600` permissions.
- Imported firewall snapshots have a size limit and a versioned schema. Rich rules receive basic text validation; firewalld performs semantic validation. Review every selected change, particularly rules in imported snapshots. A snapshot can change network access.
- Local tools are invoked by absolute path with separate arguments. The application runs under the desktop account.
- Restore compares the current saved rules with the preview and saves a recovery copy. Writes are incremental and can partially succeed. Recovery is manual; see [monitoring, privacy and recovery](tauri/README.md#monitoring-privacy-and-recovery).
- Outbound update checks validate URL scheme (`https`) and host (`api.github.com`).
