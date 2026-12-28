<p align="center">
  <img src="crates/fjord-gui/assets/fjord.svg" alt="Fjord VPN logo" width="72" height="72" />
</p>

<h1 align="center">Fjord VPN</h1>

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="#get-started">Get started</a> ·
  <a href="docs/BUILD.md">Build from source</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

> **Source version · 0.6.0**
> Both cores passed local routing checks. A user reported a successful Setup upgrade from rc.5 to rc.6. Testing of elevated updates and TUN routing across mode changes is still in progress.
>
> **Bring your own subscription:** Fjord VPN is a desktop client only and does not provide, bundle, or sell VPN servers.

Fjord VPN is a lightweight Windows desktop VPN client written in Rust and [Slint](https://github.com/slint-ui/slint) (software renderer). It manages two external proxy cores — **Mihomo** (primary) and **clash-rs** (secondary) — with support for local proxy, Windows system proxy, and Wintun TUN mode.

## Features

- **Dual-core architecture:** runs Mihomo (`v1.19.35`) or clash-rs (`v0.14.1`) as isolated external processes.
- **Flexible traffic interception:** Local proxy only, Windows System Proxy, TUN (via Wintun, elevated), or TUN + System Proxy.
- **Routing modes:** Rule-based (per-app, domain, and CIDR rules), Global, and Direct.
- **Subscription & server management:** Clash YAML and URI list imports (including Base64), gateway-aware parallel latency testing, filtering, favorites, and auto-select.
- **Self-contained Windows UI:** native system tray integration, light/dark themes, Russian and English localization, and 85%–130% UI scaling.
- **Per-user Windows installer:** reproducible C#/.NET installer (`installer/`) with solid LZX:21 CAB compression, SHA-256 verification, and standalone uninstaller.

## Get started

To build the preview from source, follow [docs/BUILD.md](docs/BUILD.md) and place the external core binaries (`cores/mihomo.exe`, `cores/clash-rs.exe`, `cores/wintun.dll`, and `wintun.dll`) alongside `fjord-vpn.exe`.

1. Launch `fjord-vpn.exe`. For TUN, restart as administrator from Settings.
2. Open **Profiles**, paste your own subscription URL (Clash YAML or link list), and click **Import**.
3. Open **Servers**, run a latency check, and pick a server manually or via **Auto-select**.
4. On **Home**, choose your interception mode (Local Proxy, System Proxy, or TUN) and connect.

### Updates and shortcuts

Run `Fjord-Setup-x64.exe` manually when upgrading from rc.4 or earlier. From rc.5 onward, enable pre-releases for RC builds, check for updates, then choose **Download and run Setup**. Fjord compares the download size and SHA-256 with GitHub release metadata and closes once Setup opens. Confirm the upgrade in Setup. This updates the installed client, cores and Wintun. A portable copy stays in place.

If Fjord is elevated, Windows Explorer launches the update with standard user rights. Restart as administrator in Settings to use TUN again.

To restore a missing Start menu or desktop shortcut, run Setup again, select the desired shortcuts and choose repair or update. Both boxes start unchecked on this screen. Existing shortcuts are preserved.

### Routing modes

| Mode | Behavior |
|---|---|
| **Rule** | Evaluates per-app, domain, and network rules first; remaining traffic uses the default route. |
| **Global** | Routes traffic through the `FJORD` group under `GLOBAL`, verified via the local controller API. |
| **Direct** | Sends traffic directly without requiring a proxy node health check. |

### Data & privacy

- Profiles, settings, and routing rules are stored locally in `%APPDATA%\FjordVPN` (with `state.json.bak` backup recovery).
- **Never attach `%APPDATA%\FjordVPN` or real subscription URLs to bug reports or pull requests.** See [SECURITY.md](SECURITY.md).

## Build from source

Run `.\build-fast.ps1` for local testing or `.\build-fast.ps1 -Release` for a verified release build. Both write the client, Setup and runtime dependencies to `builds\<version>\`. Rebuilding the same version replaces the previous output. See [docs/BUILD.md](docs/BUILD.md) for prerequisites and tests.

## Repository layout

- `crates/fjord-gui` — Windows desktop GUI application (`fjord-vpn`) built with Slint and Tokio.
- `crates/rust-vpn` — WireGuard point-to-point CLI and protocol engine library.
- `installer/` — Per-user Windows x64 installer sources (`build.ps1` + C# sources).
- `docs/` — Build and developer documentation.

## Contribute

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

Copyright (c) 2026 Masterhard1.
Licensed under the **GNU General Public License v3.0** (`GPL-3.0-only`). See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
