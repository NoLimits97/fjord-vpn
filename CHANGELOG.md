# Changelog

All notable changes to Fjord VPN are documented in this file.

## [0.6.1-rc.2] - 2027-01-02

- Added application routing presets: save, apply, rename and delete named rule sets from the Apps page, with duplicate-name protection on RU and EN.
- Added in-place server switching within a profile without restarting TUN, the core or the proxy, with an option to keep existing connections during the switch.
- Added automatic TUN recovery after adapter loss, with up to two core restarts, and an option to temporarily block direct traffic while recovering.
- Fixed applying rule presets from the YAML tab, preset scrolling in narrow layouts and duplicate preset names across RU and EN.

## [0.6.1-rc.1] - 2026-12-28

- Added a Settings card for switching between standard and administrator mode with restart confirmation and creating a desktop shortcut that requests administrator rights.
- Added saved custom HTTPS targets to individual and batch site checks.
- Removed the legacy Work demo profile and city placeholders while preserving imported subscriptions.
- Refresh latency sorting as ping results arrive, at one-second intervals and when the batch finishes.

## [0.6.0] - 2026-12-28

- Bound the Clash-rs mixed proxy explicitly to 127.0.0.1 so it passes the client's local listener check.
- Added per-server latency animations, progress indicators for site checks and a favorite toggle next to the active server name.
- Updated the tray button and distinguished checking for updates from downloading Setup.
- Embedded the client version in Windows file properties. Local builds now place the client, runtime files and Setup together in `builds/<version>/`.

## [0.5.0-rc.6] - 2026

- Fixed Setup support for Cyrillic installation paths on Windows systems using a different code page.
- Bumped the client version to test upgrades from rc.5 through Setup.

## [0.5.0-rc.5] - 2026

- The Windows updater downloads and opens the full Setup package after verifying its size and SHA-256 against GitHub release metadata. Upgrade from rc.4 or earlier manually.
- Added `build-fast.ps1` for local GUI builds with optional uncompressed Setup packaging.
- GitHub Actions now builds and tests the Windows installer on main. Preview releases reuse the verified installer from the same commit.

## [0.5.0-rc.4] - 2026

### Fixed
- Fjord can start an update while running as administrator. Windows Explorer launches the updater and the new client with standard user rights. Restart as administrator to use TUN again.
- Repair and update can recreate missing Start menu and desktop shortcuts on request. Existing shortcuts are preserved.
- Setup and the in-app updater notify Windows Explorer to refresh the application icon.

## [0.5.0-rc.3] - 2026

### Fixed
- Embedded full multi-resolution Windows application icon (`256, 128, 64, 48, 32, 16`) generated from `fjord.svg` into `fjord-vpn.exe` instead of upscaling the `32x32` tray icon, fixing blurry desktop and taskbar shortcuts on HiDPI displays.

## [0.5.0-rc.2] - 2026

### Added
- Open-source release under `GPL-3.0-only` with `LICENSE`, `THIRD_PARTY_NOTICES.md`, bilingual documentation (`README.md`, `README.ru.md`), `docs/BUILD.md`, `CONTRIBUTING.md`, and `SECURITY.md`.
- Per-user Windows x64 installer source code in `installer/` (`build.ps1` + C# sources) with solid LZX:21 CAB packaging, SHA-256 verification, standalone uninstaller, and isolated self-tests.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) checking `cargo fmt`, `cargo clippy`, `cargo test`, and release builds on `windows-latest`.

### Notes
- Preview release: both external cores (`Mihomo v1.19.35` and `clash-rs v0.14.1`) are verified on local routes; external TUN traffic routing with live subscriptions and the full GitHub self-update cycle are undergoing final verification.
- Manual updates are recommended for `0.5.0-rc.2`.
