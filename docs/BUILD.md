# Building Fjord VPN from Source

This guide covers building the Rust workspace, running tests, assembling a portable directory, and building the per-user Windows installer (`Fjord-Setup-x64.exe`).

## Prerequisites (Windows x64)

- **Rust toolchain (stable, MSVC target):** `x86_64-pc-windows-msvc` with `rustfmt` and `clippy` components.
- **Visual Studio Build Tools / Windows SDK:** MSVC C++ build tools for linking Rust binaries on Windows.
- **For the installer only (`installer/build.ps1`):** Windows PowerShell 5.1+, `.NET Framework 4.x` (`csc.exe`), and `makecab.exe` (all included with Windows 10/11).

## 1. Build the GUI client

### GitHub Actions

Each push to `main` runs the Windows CI job. The runner builds the release client, verifies the pinned rc.4 installer before extracting its cores and Wintun, replaces the old client with the new binary and runs the full Setup build and self-tests. CI retains the versioned Setup artifact for 14 days. Keep the pinned release available until switching to a new dependency bundle.

To publish a preview, wait for CI to pass on the current main commit. Under **Actions → Publish Windows preview → Run workflow**, select `main`, enter the Cargo version without the leading `v` and provide release notes. The workflow reuses that commit's artifact, uploads only `Fjord-Setup-x64.exe` and checks its SHA-256 before making the draft public. No personal token is required.

### Local iteration

Run `.\build-fast.ps1` for a local build. The script reuses the Cargo dev cache and requires both cores and both Wintun files in the portable layout below, in the repository root or in `installer\payload`. The old `-Setup` flag is still accepted. Both modes now package Setup automatically.

Open `builds\<version>\` for `fjord-vpn.exe`, `Fjord-Setup-x64.exe`, `wintun.dll` and `cores\`. The folder name comes from the client version. Close any running programs from that folder before rebuilding. Both modes refresh the same six files for a given version. Other versions are kept. Cargo keeps its internal artifacts in `target\`.

Quick builds use unoptimized code and an uncompressed cabinet. They skip release QA and are for local testing only.

### Release build

```powershell
.\build-fast.ps1 -Release
```

This builds the optimized client, compresses Setup and runs the installer tests before publishing the pair. For a compiler-only build use `cargo build --locked --release -p fjord-gui`. Cargo alone writes to `target\release` and skips packaging.

## 2. Run formatting, lints, and tests

```powershell
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Optional integration tests in `fjord-gui` that bind local ports and exercise real core binaries in isolated temporary directories are marked `#[ignore]`:

```powershell
$env:CARGO_INCREMENTAL = "0"
cargo build --locked --release -p fjord-gui --all-targets
$test = Get-ChildItem target\release\deps\fjord_vpn-*.exe | Sort-Object LastWriteTime -Descending | Select-Object -First 1
& $test.FullName --ignored headless_lifecycle
& $test.FullName --ignored real_cores_apply_proxy_selection_and_route_mode --nocapture
```

To generate headless RGBA UI preview dumps without running the live app:

```powershell
$env:FJORD_PREVIEW_DIR = "$env:TEMP\fjord-ui-previews"
& $test.FullName --ignored headless_ui_previews
```

## 3. Portable folder layout

External core binaries and the signed Wintun driver are **not** committed to this Git repository. Obtain official releases from their upstream projects (see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)) and assemble a portable directory with the following structure:

```text
FjordVPN\
├── fjord-vpn.exe          # Built from target\release\fjord-vpn.exe
├── wintun.dll             # Signed AMD64 Wintun 0.14.1
└── cores\
    ├── mihomo.exe         # Mihomo (Clash.Meta) v1.19.35 (Windows amd64)
    ├── clash-rs.exe       # clash-rs v0.14.1 (Windows amd64)
    └── wintun.dll         # Copy of signed AMD64 Wintun 0.14.1
```

Launch `fjord-vpn.exe` directly from the portable directory. For TUN, restart as administrator from Settings. Do **not** include `%APPDATA%\FjordVPN` or `target\` in portable archives.

## 4. Building the Windows Installer (`Fjord-Setup-x64.exe`)

Place the 5 portable payload files listed above into `installer\payload\` (or another directory passed via `-PayloadDir`), then run:

```powershell
.\installer\build.ps1
```

Optional parameters:

- `-PayloadDir <path>`: Directory containing `fjord-vpn.exe`, `wintun.dll`, `cores\mihomo.exe`, `cores\clash-rs.exe`, and `cores\wintun.dll` (default: `installer\payload`).
- `-ClientExe <path>` selects a newly compiled client. The four runtime files are then taken from the project root, falling back to the payload directory for missing files.
- `-SvgPath <path>`: Path to `fjord.svg` for icon generation (default: `..\crates\fjord-gui\assets\fjord.svg`).
- `-InputsCsv <path>`: Optional CSV manifest of expected SHA-256 hashes (default: `installer\INPUTS.csv`). If the file exists, all input hashes are strictly verified against it; if omitted or absent, `build.ps1` verifies the presence of all 5 payload files and computes their SHA-256 hashes directly.

The build pipeline automatically:
1. Verifies or computes input SHA-256 hashes.
2. Stages payload files and extracts the delivery version from `fjord-vpn.exe`.
3. Builds a deterministic solid LZX:21 cabinet (`payload.cab`) and SHA-256 manifest.
4. Generates multi-resolution `.ico` resources from `fjord.svg`.
5. Compiles standalone `uninstall.exe` and Setup in a temporary directory under `target`.
6. Verifies embedded payload extraction (`--verify`) and runs isolated install/update/rollback/uninstall self-tests (`--selftest`) with zero host registry or shortcut changes.

Publish only `builds\<version>\Fjord-Setup-x64.exe` from a full release build under the matching version tag. Wait for the upload to finish and GitHub to supply its SHA-256 digest before publishing the draft. The updater reads the digest directly from the release API.
