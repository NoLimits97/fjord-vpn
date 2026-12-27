# Changelog

All notable changes to Fjord VPN are documented in this file.

## [0.5.0-rc.2] - 2026

### Added
- Open-source release under `GPL-3.0-only` with `LICENSE`, `THIRD_PARTY_NOTICES.md`, bilingual documentation (`README.md`, `README.ru.md`), `docs/BUILD.md`, `CONTRIBUTING.md`, and `SECURITY.md`.
- Per-user Windows x64 installer source code in `installer/` (`build.ps1` + C# sources) with solid LZX:21 CAB packaging, SHA-256 verification, standalone uninstaller, and isolated self-tests.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) checking `cargo fmt`, `cargo clippy`, `cargo test`, and release builds on `windows-latest`.

### Notes
- Preview release: both external cores (`Mihomo v1.19.35` and `clash-rs v0.14.1`) are verified on local routes; external TUN traffic routing with live subscriptions and the full GitHub self-update cycle are undergoing final verification.
- Manual updates are recommended for `0.5.0-rc.2`.
