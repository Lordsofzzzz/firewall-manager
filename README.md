# Firewall Manager

A modern, minimalist firewall management application for GNOME, built with Rust, relm4, and libadwaita.

## Features
- **Auto-detection**: Automatically detects and uses `firewalld` (via D-Bus) or `nftables` (via CLI).
- **Mock Mode**: Falls back to a safe mock backend for testing/development.
- **Zone Management**: List and browse firewall zones/chains.
- **Rule Editor**: Simple interface to add new firewall rules.
- **Native UI**: Uses Libadwaita for a seamless GNOME experience.

## Installation

### Prerequisites
- Rust (latest stable)
- GTK4 and Libadwaita development libraries

### Build
```bash
cargo build --release
```

### Run
```bash
# Run with auto-detected backend
cargo run

# Run with mock backend for testing
# (Detection logic defaults to mock if no system firewall is found)
```

## Architecture
- **Models**: Unified types for Rules and Zones.
- **Backends**: 
  - `FirewalldBackend`: Native D-Bus integration.
  - `NftablesBackend`: CLI-based parsing.
  - `MockBackend`: In-memory state for testing.
- **UI**: Reactive components using `relm4`.

## License
MIT OR Apache-2.0
