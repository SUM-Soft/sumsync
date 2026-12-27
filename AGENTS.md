# SumSync — Agent & Contributor SDD Operating Manual

This repository (`sumsync`) follows **Spec-Driven Development (SDD)** for the MIT/Apache-2.0 SumSync core (`v0.1`–`v0.5`).

## 1. Required Context Before Writing Code

1. Read [docs/SPEC.md](docs/SPEC.md) (specification index, strict DAG, global invariants **I1–I12**, and roadmap) and **only the relevant subsystem spec(s)** under `docs/specs/` (e.g., [docs/specs/storage.md](docs/specs/storage.md) for `sumsync-storage`) for the exact contracts, decision tables, and error types covering your task.
2. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the target GitHub issue (`gh issue view <N>`) for milestone scope and acceptance criteria.
3. Work **one crate/milestone at a time** in strict dependency order ([docs/SPEC.md](docs/SPEC.md) §12.2).

## 2. Spec-First Change Rule (No Silent Drift)

- Treat [docs/SPEC.md](docs/SPEC.md) and `docs/specs/*.md` as the source of truth.
- Never silently diverge from the spec to work around an edge case or compiler issue.
- If implementation uncovers a real spec ambiguity or necessary contract change, update the relevant spec file(s) in `docs/specs/` and/or [docs/SPEC.md](docs/SPEC.md) (and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) if high-level architecture changes) **in the same PR/commit** and document the rationale clearly.

## 3. Non-Negotiable Guardrails

- **Strict Dependency DAG (enforced by CI):**
  - `sumsync-model` depends ONLY on `globset`, `icu_casemap`, `serde`, `thiserror`, and `unicode-normalization` (zero I/O, no `tokio`, no `std::fs`).
  - `sumsync-engine` depends ONLY on `sumsync-model` (zero I/O, deterministic pure Rust).
  - `sumsync-storage`, `sumsync-onedrive`, and `sumsync-remote` MUST NOT depend on `sumsync-state`.
- **Safety Invariants (`I1–I12`):** Never weaken, skip, or relax any property-based invariant test or OS soundness test to make failing code pass — fix the implementation instead.
- **MSRV & Warnings:** Preserve Rust **1.89** (`edition = "2024"`) and keep `cargo clippy` (workspace pedantic lints) and `cargo doc` at zero warnings (`-D warnings`).
- **Secret Hygiene:** Wrap tokens, passwords, and upload session URLs in `secrecy::SecretString`. Never log secrets or persist them in plaintext configs/job tables.
- **GitHub Text Hygiene (UTF-8 only — no mojibake/control chars):** Issue, PR, and comment bodies routinely contain non-ASCII characters (`§`, `–`, `—`, `≤`) copied from specs. Post them **only** via `gh api ... --input <file.json>` or `gh issue|pr ... --body-file <file>` where the file is written as **UTF-8 without BOM** (e.g., `[System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))`). Never pass multi-line or non-ASCII bodies as command-line arguments, and never pipe them through PowerShell redirection/interpolation — Windows PowerShell 5.1 decodes native-command output and console I/O with the legacy code page, silently corrupting UTF-8 into mojibake (e.g., `§` becoming `\u00C2\u00A7`, `—` becoming `\u00E2\u20AC\u201D`) or dropping characters. When a script must read `gh` output containing non-ASCII, set `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8` first and read saved files explicitly as UTF-8. Before posting, sanity-check the payload contains no mojibake (`\u00C2`, `\u00C3`, `\u00E2\u20AC` prefixes), no C0 control characters (other than `\n`/`\t`), and no stray `U+FEFF`/zero-width characters; after posting, re-fetch and verify.
- **Conventional Commits v1.0.0:** Format all commit messages as `<type>(<optional-scope>): <short imperative summary>` (e.g., `feat(engine): ...`, `fix(model): ...`, `test(storage): ...`, `docs(spec): ...`).

## 4. Branch, PR & Verification Workflow

- For feature milestones and multi-file code changes, work on a feature branch (e.g., `feat/step-2-engine`) and open a PR referencing the issue (`Closes #<N>`) so the required `CI Gate` check passes before merging into `master` (on code changes, `CI Gate` requires the 5 always-on Rust checks — `Format, Clippy, Docs & Strict DAG`, `Test (ubuntu-latest)`, `Test (windows-latest)`, `MSRV (Rust 1.89.0)`, and `Remote Docker Integration & E2E (SFTP, WebDAV, S3, SMB2/3)` — plus `Test (macos-latest)` when triggered via `workflow_dispatch`; on docs/non-code-only changes, the Rust jobs are skipped cleanly).
- Run full local CI-parity verification before committing or pushing:
  - **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File scripts/verify.ps1` (or `pwsh -File scripts/verify.ps1`)
  - **Linux / macOS / Git Bash:** `bash scripts/verify.sh`
- Every PR must complete the checklist in [.github/pull_request_template.md](.github/pull_request_template.md).
