# JobTruth — Development Roadmap

> **Stage Two Planning Deliverable**  
> **Project:** JobTruth (`jobtruth`)  
> **Approach:** Incremental, milestone-driven development with explicit security, testing, and learning checkpoints.

---

## Phase 1: MVP — Core Investigation Engine, API & Web UI

### Milestone 1: Repository & Environment Setup *(Stage Three & Four)*
* Initialize Git repository locally (`main` branch protected by workflow rules).
* Configure security exclusions (`.gitignore`, `.env.example`) and run initial secret checks.
* Create standard Python package skeleton (`pyproject.toml`, `src/jobtruth/`, `tests/`).
* Set up virtual environment and verify pinned core dependencies (`fastapi`, `pydantic`, `httpx`, `dnspython`, `pytest`, `ruff`, `bandit`, `pip-audit`).
* Connect to user-created GitHub repository (`jobtruth`) via feature-branch PR workflow.

### Milestone 2: Core Schemas, Configuration & Storage *(Stage Five)*
* Implement centralised settings (`config.py`) and strict Pydantic v2 input/output schemas (`schemas.py`).
* Implement structured logging with PII masking (`core/logging.py`).
* Build SQLite database initialization (`storage/db.py`) and parameterized CRUD repository (`storage/repo.py`).
* Write unit tests for schema validation and repository queries.

### Milestone 3: Deterministic Fraud Detectors *(Stage Seven)*
* Define clean detector interface (`detectors/base.py`) and evidence data model (`EvidenceItem`).
* Implement:
  * `FinancialScamDetector` (upfront fees, fake checks, crypto/gift cards).
  * `ChannelDetector` (Telegram/WhatsApp/Signal redirects, pre-interview PII requests).
  * `ClaimsQualityDetector` (unrealistic compensation, urgency tactics, vague templates).
  * `IdentityDetector` (free webmail detection, disposable domains, email-to-company mismatch).
* Write unit tests covering positive matches, false-positive guardrails, and edge cases.

### Milestone 4: SSRF-Safe Network, Page Fetcher & Domain Verifiers *(Stage Six & Seven)*
* Implement `ssrf.py` URL parser and IP blocklist (blocking private, loopback, link-local, and reserved ranges).
* Implement `fetcher.py` (`robots.txt` check + polite single-page HTML & JSON-LD `JobPosting` extractor + blocked/login-wall status handling).
* Implement `dns_check.py` (MX/TXT verification) and `rdap.py` (domain registration age lookup + SQLite cache).
* Write security tests for SSRF bypass attempts and mocked integration tests for network timeouts/failures/blocked pages.

### Milestone 5: Explainable Risk Engine & Orchestrator *(Stage Seven)*
* Implement `scoring/engine.py` with sufficiency gate, multi-indicator weights, corroboration guardrails, and human-readable recommendations.
* Implement `core/service.py` orchestrating detectors, verifiers, scoring, and storage.
* Evaluate detection quality on EMSCAD dataset via `scripts/evaluate_emscad.py` and document Precision, Recall, F1, and Confusion Matrix.

### Milestone 6: REST API, Website UI, Vercel Config & Full QA *(Stage Eight)*
* Implement FastAPI endpoints (`/api/v1/investigate`, `/api/v1/investigations`, `/health`) and standardized error handlers.
* Build clean, XSS-safe link-first Website UI at `/` (with paste-URL flow, walled-site fallback text box, detailed findings cards, and local browser history).
* Add `api/index.py` and `vercel.json` + Vercel read-only filesystem handling (`VERCEL=1` -> `/tmp/jobtruth.db`) for zero-config GitHub-to-Vercel deployment.
* Execute complete test suite (`unit`, `integration`, `api`, `security`).

### Milestone 7: Security Audit, Documentation, CI/CD & Deployment Prep *(Stage Six, Nine, Ten, Eleven)*
* Configure GitHub Actions CI (`ruff`, `pytest`, `bandit`, `pip-audit`, `gitleaks`).
* Create `Dockerfile` (non-root container) and verify local container build.
* Complete security audit (`docs/SECURITY_AUDIT.md`).
* Finalize `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, and `docs/FINAL_ENGINEERING_REPORT.md`.

---

## Phase 2: Browser Extension & Official Registry Connectors *(Built Right After MVP)*

* **Browser Extension (Manifest V3) (`extension/`):** User-triggered side-panel/popup that reads visible job details from the active tab on LinkedIn, Indeed, Glassdoor, or Rozee.pk and sends them to the JobTruth API on explicit user click (solving login-walled job boards cleanly without automated scraping).
* **Official Registry Connectors:** Optional plug-ins for UK Companies House API and OpenCorporates API (when user-supplied API keys are present).
* **Ghost Job & Staleness Heuristics:** Track repeated user submissions of identical vacancies over time to surface staleness patterns.
