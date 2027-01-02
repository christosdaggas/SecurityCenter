# Security Center — Tauri desktop UI

A modern, corporate-style desktop interface for Security Center built with
**Tauri v2**, **TypeScript** and **WebKitGTK**. The system-facing backend lives
in the repository's `src/` tree and is included directly by the Tauri crate, so
firewalld, systemd, GeoIP, validation, storage and settings behaviour has a
single implementation.

The UI ships with light and Graphite dark themes, a collapsible navigation
rail, live dashboards, the port wall, a command palette (Ctrl+K), accessible
dialogs and a preferences pane that exposes **every persisted setting**.
The window is frameless: minimize, maximize/restore and close live in the
application top bar, while invisible edge and corner gutters keep the window
resizable.

## What is included

### Pages

- **Overview** — the port wall (up to eight port groups per category, with
  a `+N` button to see the rest in **Exposure**) with a
  plain-language summary, ports allowed by local policy, system service
  health, live network throughput chart, destination countries and the apps
  that are talking now. Select **Destinations** or search for it with Ctrl+K
  to open the offline map, protocol breakdown, top hosts and app history.
  Firewall state, reload and panic mode live in the top
  bar on every page.
- **Connections** — established remote TCP sessions grouped by application,
  destination and port; live search, sorting, byte totals and an IP details
  dialog.
- **Zones** — bound and available firewalld zones, services, ports,
  interfaces, sources and rich rules, plus “set default zone”.
- **Services** — per-zone service enablement, search, risk badges and
  authentication-aware toggles.
- **Ports** — consolidated open/blocked rules, an add/edit form beside the
  list with live validation and a plain-language preview, multi-zone selection, TCP/UDP, permanent rules and deletion.
- **System Services** — security-related systemd units in one table, filtered
  by state, with start/stop/restart and enable-at-boot controls.
- **Exposure** — inspect the sockets in each group and the firewalld verdict
  for each applicable active zone. **Review** flags uncertainty due to custom
  policies, source restrictions or missing information. This local assessment
  cannot verify Internet reachability, upstream routers or independent packet filters.
- **Applications** — review live TCP peers, process IDs, executable and RPM
  ownership where visible, and sampled traffic by day, week or 30-day period.
- **Security events** — search and export journal and firewall events. Open
  **Blocked traffic** to inspect drops and rejects, block an IP or remove an
  individual source block. Changing **LogDenied** reloads firewalld and can
  increase system journal volume.
- **Network profiles** — assign a zone by saved NetworkManager connection
  UUID. Select Default to remove the override. Changes may affect active sessions.
- **Security checkup** — run local checks, review unknown results and confirm
  starting or enabling firewalld if needed. Update checks use cached DNF data.
- **Quick Actions** — every backend quick action, grouped by category, with
  confirmation for destructive operations.
- **Help** — built-in documentation, security tips and keyboard shortcuts.

### Monitoring, privacy and recovery

Enable **Preferences → Local monitoring** to collect events and TCP usage.
The app samples roughly every 10 seconds while running, including in the tray.
TCP totals use counter differences between samples. Connections shorter than
the sampling interval, unreadable processes and missing counters can cause
undercounts. The system journal is limited by account permissions and the
latest 1,000 matching entries per poll. A missing record does not establish
that a connection was allowed. Desktop alerts are opt-in per category, limited
to one per minute per category. SSH alerts require three failure records in
five minutes. IP addresses can appear in notifications.

`$XDG_DATA_HOME/daggas/security-center/history/local.db` (normally under
`~/.local/share`) is a local SQLite database. Its parent directory is private
to your account. History includes program paths, remote addresses and ports.
Choose 7, 30 (default) or 90 days of retention. Cleanup also caps events at
50,000 rows and traffic at 100,000 rows. Reports and filtered exports use
the newest 10,000 rows per report. Clear history removes both types of history;
it leaves preferences, rule timers, snapshots, exported files and system logs
intact. Exports are written to Downloads with owner-only permissions.

For a new port rule, turn off persistence and choose **Expires after**.
For services, set **New access** before enabling a service. firewalld enforces
5, 15, 30, 60 or 240 minute timeouts even after the app exits. A reload or
restart may discard runtime changes early. Countdown labels are estimates for
rules created here; changes from other clients may invalidate them.

Open **Quick actions → Firewall backups** or search with Ctrl+K. A snapshot
contains the default zone and permanent ports, services and rich rules for
zones known to the running daemon. It excludes runtime changes, policies,
zone creation, other zone settings, network bindings and service definitions.
Import only trusted JSON. Compare a snapshot, select changes in shared zones
and confirm. A changed preview stops the operation. Restore saves a recovery
copy and verifies the result. Authorization failure can leave partial changes.
To undo, compare the **Before restore** copy and select the inverse changes.
The latest 20 automatic copies are retained. The default zone takes effect
immediately; use **Reload rules** to activate restored saved rules. No
automatic timed rollback runs after exit.

### Settings coverage

Every field in `AppSettings` is presented and persisted:

| Setting | Preferences location |
| --- | --- |
| `theme` (`system`, `light`, `dark`) | Appearance |
| `show_connections_overview` | Dashboard |
| `dashboard_max_apps` (1–24) | Dashboard |
| `autostart_on_login` | Startup & system integration |
| `show_tray_icon` | Startup & system integration |
| `enable_online_ip_lookup` | Privacy & network lookups |
| `window_width` / `window_height` / `is_maximized` | Window (saved automatically, reset control) |

The tray switch is backed by a real tray icon (Show / Quit). When enabled,
closing the window hides it to the tray instead of quitting.

## Architecture

```
tauri/
├── index.html
├── package.json
├── src/                     # TypeScript UI (no framework)
│   ├── app.ts               # Shell, router, settings, theme, geometry
│   ├── api.ts               # Typed Tauri invoke wrappers
│   ├── components/          # Charts, dialogs, toasts, form primitives
│   ├── pages/               # One module per page + preferences/about/IP details
│   ├── styles/              # Design tokens, layout, components, page styles
│   └── assets/fonts/        # Inter + JetBrains Mono (OFL)
└── src-tauri/
    ├── src/lib.rs           # Tauri setup, shared backend modules, commands
    ├── src/commands/        # Firewall, systemd, network, settings, app commands
    ├── src/dto.rs           # Serializable, display-ready JSON contract
    ├── src/state.rs         # Shared settings state
    ├── src/tray.rs          # System tray
    ├── src/autostart.rs     # Autostart entry for the Tauri binary
    └── tauri.conf.json
```

The system-facing backend is not duplicated. `src-tauri/src/lib.rs` includes the
repository's modules (`admin`, `firewall`, `systemd`, `models`, `storage`,
`validation`, `config`, `version_check`) directly with `#[path]` attributes.
The crate is the only member of the workspace declared in the repository root
`Cargo.toml`, so `cargo fmt`, `cargo clippy` and `cargo test` run from there.

## Requirements

- Rust 1.89+
- SQLite development headers (`sqlite-devel` on Fedora)
- Node.js 20+
- WebKitGTK 4.1 and Tauri Linux build dependencies (`libwebkit2gtk-4.1-dev`,
  `libgtk-3-dev`, `libsoup-3.0-dev`, `libjavascriptcoregtk-4.1-dev`,
  `librsvg2-dev`, `patchelf` on Debian/Ubuntu).
- `libayatana-appindicator3` (or `libappindicator-gtk3`) if you want the tray
  icon on Linux.

## Development

```bash
cd tauri
npm install
npm run tauri dev
```

The first build compiles the shared Rust backend. Vite runs on
`http://localhost:1420`.

## Production build

```bash
cd tauri
npm run tauri build
```

Packages are produced under `target/release/bundle/` at the repository root
(deb, rpm, AppImage or the formats enabled by `bundle.targets`).

## Notes

- Settings are stored at `~/.config/daggas/security-center/settings.json`.
  Application data (GeoIP database, port metadata) lives under
  `~/.local/share/daggas/security-center`, cache files under
  `~/.cache/daggas/security-center`, and WebView data under
  `~/.local/share/daggas/security-center/webview`.
- Firewall and service changes use interactive Polkit via D-Bus. Network
  profile changes run `nmcli` under the current account and NetworkManager policy.
- The web front end currently ships English strings.
- Online IP lookup is strictly opt-in per click and can be disabled in
  Preferences. Country flags always use the local GeoIP database.
