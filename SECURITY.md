# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Fjord VPN, **do not open a public GitHub issue** with exploit details.

Instead, please report it privately using GitHub Security Advisories for `NoLimits97/fjord-vpn` (Security → Advisories → Report a vulnerability). Include:
- A clear description of the vulnerability and its potential impact.
- Minimal reproduction steps (using synthetic/redacted configs only).
- The affected version or commit hash.

We will acknowledge receipt and work on a fix and coordinated disclosure.

## Local Data & Profile Storage

- Fjord VPN stores profiles, subscription URLs, routing rules, and settings locally in `%APPDATA%\FjordVPN` (including `state.json` and `state.json.bak`).
- Treat `%APPDATA%\FjordVPN` as confidential: do not share it in bug reports, screenshots, or portable archives.

## Release Verification & Code Signing

- Official release assets are published under `NoLimits97/fjord-vpn` on GitHub Releases along with SHA-256 checksum files (`fjord-vpn.exe.sha256` and `SHA256SUMS.txt`).
- Always verify the SHA-256 hash of downloaded binaries before running them.
- **Code signing notice:** Preview builds (including `0.5.0-rc.2`) are **not** signed with an Authenticode code-signing certificate. Windows SmartScreen may show an unknown publisher warning. Furthermore, verifying a SHA-256 checksum downloaded from the same release page does not replace a cryptographic publisher signature.
- If you require full assurance, build Fjord VPN from source following [docs/BUILD.md](docs/BUILD.md) and obtain signed `wintun.dll` and upstream cores directly from their official repositories listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
