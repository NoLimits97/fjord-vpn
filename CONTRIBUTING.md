# Contributing to Fjord VPN

Thank you for your interest in contributing to Fjord VPN!

## Licensing

By submitting a contribution, you agree that your work will be licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**, matching the repository [LICENSE](LICENSE).

## Strict Privacy & Security Rules

**Never** commit, paste in issues, or include in pull requests:
- Real VPN subscription URLs, server addresses, UUIDs, passwords, or access tokens.
- Any contents of `%APPDATA%\FjordVPN` (such as `state.json`, `state.json.bak`, or generated core configs).
- Private keys (`*.key`), local configs (`*.local.json`), logs (`*.log`), or personal machine paths.
- Prebuilt third-party binaries (`*.exe`, `*.dll`) — keep them outside Git tracking.

When writing tests or reporting bugs, always use synthetic/placeholder domains (`example.invalid`, `demo.invalid`, `127.0.0.1`) and dummy credentials.

## Code Quality Checks

Before opening a pull request, run all checks with `--locked` so `Cargo.lock` stays reproducible:

```powershell
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

- Format all Rust code with `cargo fmt --all`.
- Fix all Clippy warnings (`-D warnings` is enforced in CI).
- Keep dependencies minimal and update `Cargo.lock` intentionally when adding or upgrading crates.
- Do not modify `LICENSE` or strip third-party license notices.

## Pull Request Guidelines

- Keep PRs focused on a single feature, fix, or refactor.
- Describe the motivation, behavior changes, and how you tested them.
- For UI changes, note the tested window sizes and scale factors (85%–130%).
