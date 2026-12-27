# Third-Party Notices

Fjord VPN is licensed under the GNU General Public License v3.0 (`GPL-3.0-only`).
Copyright (c) 2026 Masterhard1.

This project uses and, in binary release distributions, bundles the following third-party software components.

## UI Framework

- **Slint** (`1.19`)
  - License: GNU General Public License v3.0 (GPLv3) / Royalty-free / Commercial (used under GPLv3)
  - Source: https://github.com/slint-ui/slint

## External Network Cores (Release Distributions Only)

The external core binaries are **not** stored in this Git source repository. They are launched as separate external processes in binary releases and portable builds:

- **Mihomo (Clash.Meta)** (`v1.19.35`)
  - License: GNU General Public License v3.0 (GPLv3)
  - Source: https://github.com/MetaCubeX/mihomo
  - Integration: Executed as a separate external process (`cores/mihomo.exe`) in release builds.

- **clash-rs** (`v0.14.1`)
  - License: Apache License 2.0
  - Source: https://github.com/Watfaq/clash-rs
  - Integration: Executed as a separate external process (`cores/clash-rs.exe`) in release builds.

## Virtual Network Driver (Release Distributions Only)

- **Wintun** (`0.14.1`)
  - License: GNU General Public License v2.0 (driver source); precompiled signed `wintun.dll` binaries are provided by WireGuard LLC.
  - Website & Source: https://www.wintun.net/
  - Notice: Binary releases redistribute the official precompiled, digitally signed `wintun.dll` from WireGuard LLC. `wintun.dll` is not stored in this Git source repository.
  - Trademark Notice: "WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld. Fjord VPN is an independent project and is not affiliated with or endorsed by WireGuard LLC.

## Key Rust Crates

The workspace compiles against open-source Rust crates listed in `Cargo.lock`, including:

| Crate | License |
|---|---|
| `tokio` | MIT |
| `serde`, `serde_json`, `serde_yaml` | MIT OR Apache-2.0 |
| `rustls`, `tokio-rustls` | Apache-2.0 OR ISC OR MIT |
| `ring` | Apache-2.0 AND ISC |
| `webpki-roots` | CDLA-Permissive-2.0 / MPL-2.0 |
| `boringtun` | BSD-3-Clause |
| `tun-rs` | Apache-2.0 |
| `tray-icon` | Apache-2.0 OR MIT |
| `winreg` | MIT |
| `windows-sys` | MIT OR Apache-2.0 |

For the complete transitive dependency graph and exact crate versions, see [Cargo.lock](Cargo.lock).
