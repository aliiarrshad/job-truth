# Security Policy

## Supported Versions

JobTruth is currently in active pre-alpha development (`0.1.x`). Security fixes will be applied to the `main` branch as development progresses.

## Reporting a Vulnerability

If you discover a security vulnerability (such as SSRF bypass, XSS, SQL injection, or accidental credential exposure), **please do not open a public GitHub issue**.

Instead, report it privately to the project maintainer (`aliiarrshad`) via GitHub Security Advisories or private contact, including:
1. A clear description of the vulnerability and affected module.
2. Steps to reproduce or a minimal proof-of-concept.
3. Potential impact assessment.

## Security Design Principles

JobTruth treats all submitted job advertisements, URLs, and emails as **untrusted external input**:
* **SSRF Prevention:** Outbound DNS/RDAP lookups validate URL schemes (`http`/`https` only) and block private, loopback, link-local, and reserved IP ranges.
* **No Secrets in Repository:** `.env` files, API tokens, and database files are excluded via `.gitignore` and verified using automated secret scanning (`gitleaks`).
* **Parameterized Queries:** All SQLite database operations use parameterized queries (`?` placeholders) to prevent SQL injection.
* **Data Minimization:** Job descriptions are processed in memory; only bounded, sanitized evidence snippets and masked contact domains are persisted.
