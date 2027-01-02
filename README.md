# Security Center

A modern desktop security console for Linux, built with **Tauri v2**, **TypeScript**
and **Rust**. It provides a clean interface to **firewalld**, **systemd** and live
network security monitoring.

![Security Center dashboard](docs/screenshots/app.png)

## Install on Fedora (x86_64)

Download the RPM and `SHA256SUMS` from the [Security Center 2.0.0 release](https://github.com/christosdaggas/SecurityCenter/releases/tag/v2.0.0).
In the download directory, verify the checksum before installing:

```bash
sha256sum --check SHA256SUMS
sudo dnf install ./Security_Center-2.0.0-1.x86_64.rpm
```

## Features

- **Firewall Management**: View and manage firewalld zones, services, ports and rich rules
- **Port Control**: Open and block custom TCP/UDP ports with live validation and multi-zone updates; the consolidated view groups same-port entries across zones and protocols
- **Network Exposure**: Inspect grouped or individual listeners, active zones, interfaces and service rules. Uncertain local verdicts are flagged for review.
- **Temporary Rules**: Use firewalld timeouts for ports, service access and source IP blocks. Reloading can end a timer early.
- **Security Events**: Filter local events, inspect details and export CSV or JSON. The Blocked traffic tab groups journal records by source, protocol and destination port.
- **Desktop Notifications**: Choose categories in Preferences. Alerts are rate-limited, with a threshold for repeated SSH failures.
- **Network Profiles**: Assign a firewalld zone to a saved NetworkManager connection after reviewing the change.
- **Security Checkup**: Check firewall status, failed services, SELinux, SSH, Secure Boot, storage and cached security updates.
- **Applications**: Inspect active processes, destinations and sampled TCP usage for today, seven days or thirty days.
- **Firewall Backups**: Save, import, export, compare and selectively restore permanent zone ports, services, rich rules and the default zone from Quick actions.
- **Active Connections**: Established sessions grouped by application, destination and port, with real per-socket upload/download rates via netlink `sock_diag`
- **System Services**: Start, stop, restart and enable security-related systemd units
- **Quick Actions**: Every backend administrative action, grouped by category, with confirmation for destructive operations
- **Overview**: Up to eight port groups per category, with `+N` links to Exposure, service health, live bandwidth, destination countries and active apps
- **Automatic GeoIP Database**: Downloads the free IP2Location LITE DB1 database on first use, then performs all country lookups locally
- **Preferences**: Every persisted setting is exposed, including theme, overview list length, autostart, tray icon, online IP lookup and window geometry
- **Themes**: Graphite dark, light and system appearance, Inter / JetBrains Mono typography and a frameless, resizable window
- **Safe by Default**: Read-only mode with Polkit authentication for changes
- **Desktop Integration**: Autostart entry and optional system tray icon

## Requirements

### Runtime Dependencies

- WebKitGTK 4.1, GTK 3 and libsoup 3
- firewalld
- polkit
- systemd
- SQLite, iproute, coreutils and libnotify
- NetworkManager (`nmcli`) for profiles; diagnostic tools vary by distribution

Local event and traffic history is **off by default**. See [monitoring, privacy and recovery](tauri/README.md#monitoring-privacy-and-recovery) for retention, data sources and restore limits.

### GeoIP country labels

Security Center shows a country flag and country name next to public remote IPs in
the dashboard and Network Exposure views. On first use, if no local database is
already installed, the app downloads the free
[IP2Location LITE DB1](https://lite.ip2location.com/) database
(CC BY-SA 4.0) to:

- `~/.local/share/daggas/security-center/GeoIP/ip2location-lite-db1.mmdb`

The app refreshes its user database when it is more than 32 days old. If a
refresh fails, the existing database remains in use. Automatic IP-to-country
lookups are local. A separate, user-initiated **Online lookup** sends the
selected public IP to an external provider; see [SECURITY.md](SECURITY.md).

Advanced users can override the database with `$SECURITY_CENTER_GEOIP_DB` or
install `ip2location-lite-db1.mmdb`, `dbip-country-lite.mmdb`,
`GeoLite2-Country.mmdb`, or `country.mmdb` under `/usr/share/GeoIP`,
`/var/lib/GeoIP`, `/usr/share/dbip`, or `/usr/local/share/GeoIP`.
`scripts/fetch-geoip.sh` is available for manual system-wide installation.

GeoIP data © [IP2Location](https://lite.ip2location.com/), licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).

### Build Dependencies

- Rust 1.89+
- Node.js 20+ and npm
- WebKitGTK 4.1 and Tauri Linux build dependencies
- `libayatana-appindicator3` (or `libappindicator-gtk3`) for the tray icon

**Fedora:**
```bash
sudo dnf install webkit2gtk4.1-devel gtk3-devel libsoup3-devel librsvg2-devel \
  libappindicator-gtk3-devel libdbusmenu-devel sqlite-devel nodejs npm
```

**Ubuntu/Debian:**
```bash
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \
  librsvg2-dev libayatana-appindicator3-dev libsqlite3-dev nodejs npm
```

**Arch Linux:**
```bash
sudo pacman -S webkit2gtk-4.1 gtk3 libsoup3 librsvg libayatana-appindicator sqlite nodejs npm
```

## Building

### From Source

```bash
# Clone the repository
git clone https://github.com/christosdaggas/SecurityCenter.git
cd SecurityCenter/tauri

# Install front-end dependencies
npm install

# Run in development mode
npm run tauri dev
```

### Production Build

```bash
cd tauri
npm run tauri build
```

Bundles are produced under `target/release/bundle/` at the repository root
(`deb`, `rpm`, `appimage` or the formats enabled by `bundle.targets`).

### Development

```bash
# Install development tools
rustup component add rustfmt clippy

# Lint and tests (from the repository root)
./scripts/lint.sh
cargo test --workspace

# Security checks
cargo audit
cargo deny check

# One-off front-end build (needed before running cargo directly)
cd tauri && npm run build
```

The repository is a Cargo workspace: the single member is the Tauri crate in
`tauri/src-tauri`, while the system-facing backend stays in `src/`.

## Security

- **Privilege Model**: Firewall and service changes use interactive Polkit via D-Bus. Network profiles use NetworkManager permissions through `nmcli`.
- **File Permissions**: Config and metadata files are created with `0o600` permissions.
- **Input Validation**: Port names, protocols, zone names, and systemctl parameters are validated against allowlists.
- **Update Check**: Outbound HTTPS requests are made to `api.github.com` for release checks.
- **GeoIP Download**: Outbound HTTPS to `download.ip2location.com` is used only to fetch the offline country database when it is missing.
- **Logging**: `RUST_LOG=trace` may log sensitive system information. Default log level is `info`.
- See [SECURITY.md](SECURITY.md) for the full security policy and threat model.

## Architecture

```
security-center/
├── Cargo.toml                # Workspace manifest
├── src/                      # Shared system-facing backend
│   ├── config.rs             # Settings persistence (XDG paths)
│   ├── storage.rs            # Port metadata persistence
│   ├── version_check.rs      # GitHub release update checker
│   ├── validation.rs         # Input validation
│   ├── admin/                # Administrative actions and network introspection
│   │   ├── actions.rs        # Quick action definitions
│   │   ├── geoip.rs          # IP2Location/MaxMind country database download and lookup
│   │   ├── ipinfo.rs         # On-demand online IP details
│   │   ├── network.rs        # Network exposure scanner
│   │   └── sock_diag.rs      # Per-socket byte accounting via netlink
│   ├── firewall/            # firewalld D-Bus client
│   ├── systemd/             # systemd D-Bus client
│   └── models/              # Firewall zone, port, service and interface models
├── tauri/
│   ├── src/                  # TypeScript UI (no framework)
│   │   ├── app.ts            # Shell, router, settings, theme, geometry
│   │   ├── api.ts            # Typed Tauri invoke wrappers
│   │   ├── components/       # Charts, dialogs, toasts, form primitives
│   │   ├── pages/            # One module per page + preferences/about/IP details
│   │   ├── styles/           # Design tokens, layout, components, page styles
│   │   └── assets/fonts/     # Inter + JetBrains Mono (OFL)
│   └── src-tauri/
│       ├── src/lib.rs        # Tauri setup, shared backend include, commands
│       ├── src/commands/     # Firewall, systemd, network, settings, app commands
│       ├── src/dto.rs        # Serializable, display-ready JSON contract
│       ├── src/tray.rs       # System tray
│       └── tauri.conf.json
├── data/                     # Desktop entry, AppStream metadata and icons
└── packaging/                # Arch PKGBUILD
```

### Key Design Decisions

1. **Privilege boundaries**: firewalld and systemd changes use D-Bus. Profiles use `nmcli`. Diagnostics and notifications run fixed executables with separate arguments and timeouts.
2. **Local Network Introspection**: Connections are read from procfs and netlink `sock_diag` without external tools.
3. **Offline country labels**: Automatic country labels use the local database. Online details require a separate request.
4. **Read-Only by Default**: Write operations require Polkit authentication.
5. **Single Backend**: The Tauri crate includes the repository's `src/` modules with `#[path]` attributes, so the backend is never duplicated.

## Packaging

```bash
# DEB, RPM and AppImage via the Tauri bundler
./scripts/release-build.sh all

# Individual formats
./scripts/package-deb.sh
./scripts/package-rpm.sh
./scripts/package-appimage.sh
```

The RPM script validates the desktop launcher, application icon and AppStream
metadata, then writes the installer to `dist/Rpm/`.

Arch Linux users can build from `packaging/arch/PKGBUILD`.

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Security Center is source-available under [MIT + Commons Clause 1.0](LICENSE).
You can use it internally, modify it and redistribute it with the complete
license notice. The Commons Clause restricts selling products or services
whose value comes entirely or substantially from Security Center’s functionality.
See the definition of “Sell” in the license for the full terms.

Third-party components, fonts and GeoIP data retain their own licenses.

## Credits

- Built with [Tauri](https://tauri.app/), [GTK](https://gtk.org/) and [WebKitGTK](https://webkitgtk.org/)
- Uses [firewalld](https://firewalld.org/) and [systemd](https://systemd.io/) D-Bus APIs
- Inspired by GNOME Circle applications

## See Also

- [firewalld Documentation](https://firewalld.org/documentation/)
- [Tauri Documentation](https://tauri.app/start/)
- [GTK Documentation](https://docs.gtk.org/)
