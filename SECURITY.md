# Security Policy

## Supported Versions

SumSync is currently in early `0.x` development. Security fixes are applied to the latest minor release on `master`.

| Version | Supported |
| ------- | --------- |
| `0.4.x` | Yes |
| `< 0.4` | No |

## Reporting a Vulnerability

If you discover a security vulnerability (such as secret leakage, credential handling flaws, symlink/path traversal escaping sync roots, or privilege escalation):

- **Please do NOT open a public GitHub issue.**
- Report it privately via [GitHub Private Vulnerability Reporting](https://github.com/SUM-Soft/sumsync/security/advisories/new).

Please include:
- SumSync version (`sumsync --version`) and OS/filesystem details
- A minimal reproduction or proof-of-concept
- Expected impact

You can expect an initial acknowledgment within 72 hours.

## Data-Safety Bugs

Non-security data-safety bugs (such as unexpected overwrites, conflict-detection edge cases, or crash-recovery failures) can be reported directly through the [Bug Report form](https://github.com/SUM-Soft/sumsync/issues/new?template=bug_report.yml) so they can be triaged openly and covered by regression/invariant tests.
