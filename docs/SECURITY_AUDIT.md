# JobTruth — Security Audit Report

> **Stage Six Security Review Deliverable**  
> **Scope:** Repository hygiene, static analysis, dependency audit, SSRF, XSS, SQL injection, and deployment configuration.

---

## 1. Repository & Secrets Hygiene

* **`.gitignore` Verification:** Verified `.env`, `.env.*` (except `.env.example`), `*.db`, `*.sqlite*`, `*.pem`, `*.key`, `.venv/`, and `Prompt.md` are excluded.
* **`.env.example` Verification:** Contains only non-sensitive configuration defaults (`JOBTRUTH_ENV`, `JOBTRUTH_DB_PATH`, `JOBTRUTH_ENABLE_NETWORK`, `JOBTRUTH_REQUEST_TIMEOUT_S`). Zero API keys or tokens stored.
* **Logging Hygiene (`src/jobtruth/core/logging.py`):** Implemented `SensitiveDataFilter` redacting email local-parts (`a***@domain.com`) and credential-like key/value pairs before stream emission.
* **Automated Secret Scanning:** Note that `gitleaks` is not installed locally in this environment; manual inspection of all tracked files and `git status` confirmed zero secrets exist in the repository. GitHub Actions CI includes automated `bandit` and `pip-audit` steps.

---

## 2. Application Security Controls Verified

| Threat Vector | Control Implemented | Verification |
| :--- | :--- | :--- |
| **SSRF (Server-Side Request Forgery)** | `verifiers/ssrf.py` restricts schemes to `http`/`https`, rejects embedded credentials and non-80/443 ports, blocks `localhost`/`.local`, resolves hostnames via `socket.getaddrinfo`, and blocks private, loopback, link-local (`169.254.169.254`), multicast, and IPv4-mapped IPv6 addresses. Redirects re-run `validate_safe_url`. | Verified by `tests/security/test_ssrf.py` (15 parametrized vectors + DNS rebinding mock) and `tests/security/test_api_security.py`. |
| **SQL Injection** | `storage/repo.py` uses strictly parameterized `?` SQLite queries across all reads/writes; no string formatting in SQL statements. | Verified by `tests/unit/test_storage.py` (`' OR '1'='1` lookup test). |
| **Cross-Site Scripting (XSS)** | `static/app.js` and `extension/popup.js` construct DOM nodes strictly with `document.createElement` and `.textContent` (zero `innerHTML` on untrusted text). `main.py` enforces `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`. | Verified by `tests/integration/test_api.py` and `tests/security/test_api_security.py`. |
| **Input & Resource Abuse (DoS)** | Pydantic v2 limits `description <= 50,000` chars, `job_url <= 2048` chars; `fetcher.py` caps downloads at `1 MB` and network timeouts at `3.0s`. | Verified by `tests/security/test_api_security.py`. |
| **Data Minimization** | Raw job descriptions are analyzed in memory and not stored verbatim; email addresses in logs are masked; snippets are truncated to 200 characters. | Verified by code review and `tests/unit/test_schemas.py`. |

---

## 3. Static Analysis & Dependency Audit Results

* **Bandit (`bandit -r src -q`):** Executed after resolving `B108` (`tempfile.gettempdir()` in `config.py`). **0 issues** reported across `src/`.
* **Dependency Audit (`pip-audit --local --timeout 30 --vulnerability-service osv`):** Executed against all installed packages in `.venv`. **No known vulnerabilities found.**

---

## 4. Residual Risks & Limitations

1. **Time-of-Check to Time-of-Use (DNS Rebinding):** Checking DNS before `httpx` connects leaves a narrow TOCTOU window if an attacker controls a 0-second TTL DNS server; pinning the resolved IP at the socket layer would strengthen this further in future hardening.
2. **Serverless Ephemeral Storage (Vercel):** Running under `VERCEL=1` writes SQLite caches to `/tmp/jobtruth.db`, which is ephemeral per serverless instance and shared within that worker's lifecycle.
3. **No Per-IP Rate Limiter Built Into App:** On public deployments (Vercel/Render), rely on platform edge rate limiting or add ASGI rate-limiting middleware before high-traffic exposure.
