# Contributing to Security Center

Thank you for your interest in contributing to Security Center!

## Development Setup

### Prerequisites

- Rust 1.89 or later
- Node.js 20+ and npm
- WebKitGTK 4.1 and the Tauri Linux build dependencies
- D-Bus development headers (for zbus)
- AppIndicator development libraries for the tray icon

**Fedora:**
```bash
sudo dnf install webkit2gtk4.1-devel gtk3-devel libsoup3-devel librsvg2-devel \
  libappindicator-gtk3-devel dbus-devel nodejs npm
```

**Ubuntu:**
```bash
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \
  librsvg2-dev libayatana-appindicator3-dev libdbus-1-dev nodejs npm
```

### Development Tools

Install required Rust tools:
```bash
rustup component add rustfmt clippy
```

Front-end dependencies are installed inside `tauri/`:
```bash
cd tauri
npm install
```

### Building

The repository is a Cargo workspace whose only member is the Tauri crate. Build
the front end first, then the Rust shell:

```bash
cd tauri
npm run build
cd ..
cargo build --workspace
```

### Running

```bash
cd tauri
npm run tauri dev
```

**Note:** Some features require elevated privileges (e.g., firewall management).
For full functionality:
```bash
sudo -E npm run tauri dev
```

## Code Quality

### Before Submitting

Run these checks before submitting a PR:

```bash
# Format code
cargo fmt --all -- --check

# Run linter (with warnings as errors)
cargo clippy --workspace --all-targets -- -D warnings

# Run tests
cargo test --workspace

# Check for security advisories
cargo audit

# Check dependency policy
cargo deny check
```

`./scripts/lint.sh` runs the formatting and clippy checks in one step. A TypeScript
check runs as part of `npm run build` inside `tauri/`.

## Code Style

### Naming Conventions

- **Modules**: `snake_case` in Rust (e.g., `version_check.rs`), `kebab-case` for UI pages
- **Types**: `PascalCase` (e.g., `FirewallZone`, `SystemdService`)
- **Functions**: `snake_case` verbs in Rust, `camelCase` verbs in TypeScript
- **Constants**: `SCREAMING_SNAKE_CASE` (e.g., `APP_ID`)

### Architecture

The codebase follows a layered architecture:

```
src/                      # Shared system-facing backend (included by the Tauri crate)
├── config.rs             # Application settings
├── storage.rs            # Port metadata persistence
├── validation.rs         # Input validation
├── version_check.rs      # GitHub release update checker
├── admin/                # Admin quick actions and network introspection
│   ├── actions.rs        # Action definitions
│   ├── geoip.rs          # Offline country database
│   ├── ipinfo.rs         # On-demand IP details
│   ├── network.rs        # Network exposure scanner
│   └── sock_diag.rs      # Per-socket byte accounting
├── firewall/             # firewalld D-Bus client
├── systemd/              # systemd D-Bus client
└── models/               # Data models

tauri/
├── src/                  # TypeScript UI (pages, components, styles)
└── src-tauri/            # Tauri shell, commands and DTO contract
    ├── src/lib.rs        # Setup, shared backend include, window handling
    ├── src/commands/     # Firewall, systemd, network, settings, app commands
    └── src/dto.rs        # Display-ready JSON contract
```

### Key Rules

1. **Shared backend only**: System-facing logic belongs in `src/`, not duplicated in `tauri/src-tauri`.
2. **D-Bus error handling**: firewalld/systemd may not be available — handle gracefully.
3. **RwLock poisoning**: Use `unwrap_or_else(|e| e.into_inner())` pattern.
4. **PolicyKit integration**: Privileged operations need polkit authorization.
5. **Typed commands**: New backend data exposed to the UI goes through `dto.rs` and an `invoke` wrapper in `tauri/src/api.ts`.

## D-Bus Integration

### firewalld

The app uses zbus to communicate with firewalld:
- Interface: `org.fedoraproject.FirewallD1`
- Bus: System bus
- Handle case where firewalld is not installed/running

### systemd

For service management:
- Interface: `org.freedesktop.systemd1`
- Bus: System bus
- Requires PolicyKit authorization for start/stop

## Testing

### Unit Tests

```bash
cargo test --workspace
```

### Areas to Test

- `firewall/` — Zone parsing, service definitions
- `admin/` — /proc and netlink parsing
- `storage.rs` — CRUD operations
- `models/` — Validation

## Packaging

```bash
# DEB, RPM and AppImage via the Tauri bundler
./scripts/release-build.sh all

# Single format
./scripts/package-deb.sh
./scripts/package-rpm.sh
./scripts/package-appimage.sh
```

Arch Linux packaging lives in `packaging/arch/PKGBUILD`.

## Questions?

Open an issue for:
- Bug reports
- Feature requests
- Questions about the codebase


## License

By contributing, you agree to license your contributions under
[MIT + Commons Clause 1.0](LICENSE) and confirm that you have the right to do so.
