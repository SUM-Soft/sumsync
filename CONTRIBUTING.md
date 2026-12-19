# Contributing to SumSync

Thank you for your interest in contributing to **SumSync**! Because SumSync is a file synchronization and backup engine where bugs can destroy user data, we enforce strict architectural boundaries and safety invariants on every change.

## Architectural Rules

### 1. Strict Crate Dependency DAG
- `sumsync-model` MUST remain pure and zero-I/O: only `serde`, `thiserror`, `unicode-normalization`, `icu_casemap`, and `globset` (no `tokio`, no `std::fs`, no network, no SQLite).
- `sumsync-engine` MUST depend **only** on `sumsync-model` (zero I/O, deterministic pure functions only).
- Storage backends (`sumsync-storage`, `sumsync-onedrive`, `sumsync-remote`) MUST NOT depend on `sumsync-state`.

### 2. Safety Invariants Are Non-Negotiable
- Never weaken or disable any property-based invariant test (**I1–I12** in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SPEC.md](docs/SPEC.md)) to make failing code pass — fix the engine, state layer, or runner instead.
- All new diff rules or edge cases must include deterministic unit tests in `sumsync-engine` and chaos simulation tests using `MemoryEndpoint`.

### 3. Security & Secret Hygiene
- Never log OAuth tokens, refresh tokens, upload session URLs, or SMB/SFTP credentials.
- Wrap secrets in `secrecy::SecretString` and keep credentials out of job tables and plaintext config files.

## Commit Messages

SumSync follows [Conventional Commits v1.0.0](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <short imperative summary>
```

- **Allowed types:** `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`, `build`, `style`, `revert`
- **Common scopes:** `model`, `engine`, `storage`, `state`, `runner`, `onedrive`, `remote`, `cli`, `ci`, `docs`, `deps`
- **Breaking changes:** append `!` after type/scope (e.g., `feat(model)!: ...`) and/or include a `BREAKING CHANGE:` footer.

Examples:
- `feat(engine): implement 3-way diff planner for TwoWay, Mirror, and Update`
- `fix(model): prevent false CaseCollision on German ß/ss for NTFS and OneDrive`
- `test(model): add one-sided Windows NTFS $UpCase soundness test`
- `docs: document Conventional Commits policy`

## Verification Checklist

Before submitting a pull request that changes code, Cargo manifests, scripts, or CI workflows, all checks must pass cleanly with zero warnings (and preserve MSRV **1.85**). Run the full CI-parity suite with a single command:

*(PRs that touch only documentation or repository governance files — `docs/**`, top-level `*.md`, `LICENSE-*`, and `.github/` templates/Dependabot — automatically skip the Rust CI jobs and pass via `CI Gate`.)*

```bash
# Linux / macOS / Git Bash
bash scripts/verify.sh

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

Or run each step individually:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo test --workspace --locked
bash .github/scripts/check-dag.sh
```

## License

By contributing to SumSync, you agree that your contributions will be dual-licensed under the MIT License and the Apache License, Version 2.0, matching the repository licensing.
