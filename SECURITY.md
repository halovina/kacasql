# Security Policy

Security is a core design pillar of **KacaSQL**—especially strict read-only query enforcement, credential scrubbing, and PII masking.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (latest on `main`) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub Security Advisories:
- https://github.com/halovina/kacasql/security/advisories/new

When submitting a report, please include:
- A clear description of the vulnerability (e.g., SQL guard bypass, credential leakage, PII masking bypass, or adapter-level injection).
- Steps to reproduce or a minimal proof-of-concept query/configuration.
- Affected database engine (`postgres` or `mysql`) and Python version.

We will acknowledge receipt as soon as possible and work with you on a coordinated fix before public disclosure.
