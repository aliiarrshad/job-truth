# JobTruth — Final Engineering Report

> **Stage Eleven Deliverable**  
> **Project:** JobTruth (`jobtruth`)  
> **Version:** `0.1.0`

---

## 1. Completed Features

* **Core Investigation Pipeline (`src/jobtruth/core/service.py`):** Coordinates link fetching, deterministic fraud detection, domain/DNS verification, explainable scoring, and SQLite persistence.
* **Deterministic Fraud Detectors (`src/jobtruth/detectors/`):**
  * `FinancialScamDetector`: Upfront fees, fake equipment checks, cryptocurrency/gift card demands, task-optimization traps.
  * `ChannelDetector`: Off-platform chat redirects (Telegram/WhatsApp/Signal), pre-interview banking/ID requests, URL shorteners.
  * `ClaimsQualityDetector`: Unrealistic easy-money phrasing, artificial urgency, fee-bearing internships, intern-vs-senior contradictions.
  * `IdentityDetector`: Disposable emails, free webmail vs. company domain mismatches, lookalike domain checks, high-abuse TLDs.
* **SSRF-Safe Verifiers (`src/jobtruth/verifiers/`):**
  * `ssrf.py`: Strict scheme, port, credential, and public-IP verification.
  * `fetcher.py`: `robots.txt` check + single-page HTML & Schema.org `JobPosting` JSON-LD extractor, with clean notices when walled platforms block automated access.
  * `dns_check.py` & `rdap.py`: Asynchronous DNS MX/SPF lookup and RDAP domain-age verification with 24-hour SQLite caching.
* **Explainable Risk Scoring (`src/jobtruth/scoring/engine.py`):** Sufficiency gate (`INSUFFICIENT EVIDENCE`), deduplicated category weights, corroboration guardrail, and actionable next steps (including SECP manual lookup guidance for Pakistan employers).
* **Website UI, REST API & Vercel Deployment:** FastAPI endpoints (`/api/v1/investigate`, `/api/v1/investigations`, `/health`), responsive XSS-safe web UI (`src/jobtruth/static/`), plus `api/index.py` and `vercel.json`.
* **Phase 2 Browser Extension (`extension/`):** Manifest V3 popup extracting visible job content on user click and sending it to the JobTruth API.
* **Benchmark Harness (`scripts/evaluate_emscad.py`):** Offline evaluation CLI reporting precision, recall, F1, false-positive rate, and confusion counts against EMSCAD CSV files.

---

## 2. Verification & Test Summary

* **Test Suite (`pytest --cov=jobtruth`):** **46 passed, 0 failed** across unit, integration/API, and security tests (**88% total code coverage** across `src/jobtruth/`).
* **Static Security Scan (`bandit -r src -q`):** **0 issues** found.
* **Linting (`ruff`):** Not installed in local `.venv` due to slow download timeout on the 10.6 MB wheel; configured in `pyproject.toml` and `.github/workflows/ci.yml` for CI enforcement.
* **EMSCAD Full Dataset Run:** Not executed against the full 17,880-row Kaggle CSV locally (external dataset not downloaded per research policy); `scripts/evaluate_emscad.py` was verified on synthetic CSV fixtures in `tests/unit/test_evaluate_emscad.py`.

---

## 3. Deployment Status

* **Local:** Ready to run via `uvicorn jobtruth.main:app --reload`.
* **Vercel (GitHub-Connected):** Configured via `vercel.json` and `api/index.py` with automatic temp-directory SQLite handling (`VERCEL=1`). Not publicly deployed yet pending owner approval and GitHub push.
* **Container:** `Dockerfile` configured for non-root execution (`appuser` on `python:3.12-slim`).

---

## 4. Known Issues & Next Improvements

1. Run `ruff check src tests` and `ruff format --check src tests` once `ruff` is installed (or via GitHub Actions CI upon push).
2. Download the EMSCAD CSV locally if desired and run `python scripts/evaluate_emscad.py <path>` to record real-world precision/recall numbers on the full 2014 dataset.
3. Add optional UK Companies House / OpenCorporates connectors when API keys are configured.
