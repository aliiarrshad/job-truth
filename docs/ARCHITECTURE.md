# JobTruth — System Architecture

> **Stage Two Planning Deliverable**  
> **Project:** JobTruth (`jobtruth`)  
> **Architectural Style:** Modular Monolith (Clean Layered Python Architecture)

---

## 1. High-Level Architecture Overview

JobTruth follows a clean **modular monolith** architecture. Each concern—input validation, text/pattern detection, network verification, risk scoring, persistence, and HTTP presentation—is cleanly separated into single-purpose modules inside `src/jobtruth/`.

```mermaid
flowchart TD
    Client["Web UI / API Client"] -->|HTTPS / JSON| API["FastAPI Layer (api/)"]
    API -->|Validated Schema| Orchestrator["Investigation Service (core/service.py)"]

    subgraph Detectors["Content & Fraud Detectors (detectors/)"]
        D1["Financial & Fee Scam Detector"]
        D2["Channel & PII Detector"]
        D3["Claims & Quality Analyzer"]
        D4["Email & Identity Analyzer"]
    end

    subgraph Verifiers["Infrastructure & Page Verifiers (verifiers/)"]
        V1["SSRF Guard & URL Validator"]
        V2["DNS MX / SPF Verifier"]
        V3["RDAP Domain Age Client"]
        V4["Single-URL Page Fetcher & JSON-LD Extractor"]
    end

    Orchestrator --> V1
    V1 -->|Safe URL/Domain| V2
    V1 -->|Safe URL/Domain| V3
    V1 -->|Safe Public URL| V4
    V4 -->|Extracted Job Text & Metadata| Detectors
    Orchestrator --> Detectors

    Detectors --> Scorer["Explainable Risk Engine (scoring/)"]
    Verifiers --> Scorer

    Scorer -->|InvestigationResult| Storage["SQLite Repository (storage/)"]
    Orchestrator -->|Response DTO| API
```

---

## 2. Directory Structure & Component Responsibilities

```text
jobtruth/
├── .github/
│   └── workflows/           # CI pipelines (lint, test, bandit, pip-audit, gitleaks)
├── docs/
│   ├── RESEARCH.md          # Stage 1 research report
│   ├── SRS.md               # Software Requirements Specification
│   ├── ARCHITECTURE.md      # System design, DB, API, security, scoring
│   └── ROADMAP.md           # Milestones & phases
├── src/
│   └── jobtruth/
│       ├── __init__.py
│       ├── main.py          # FastAPI app factory & startup/lifespan wiring
│       ├── config.py        # Centralised Pydantic Settings configuration
│       ├── schemas.py       # Request/response Pydantic v2 data models
│       ├── core/
│       │   ├── service.py   # InvestigationOrchestrator coordinating pipeline
│       │   └── logging.py   # Structured logging with PII redaction filters
│       ├── detectors/
│       │   ├── base.py      # BaseDetector abstract interface & Evidence types
│       │   ├── financial.py # Upfront payment, crypto, fake check rules
│       │   ├── channel.py   # WhatsApp/Telegram redirects, upfront PII rules
│       │   ├── claims.py    # Salary/experience anomalies, urgency, vagueness
│       │   └── identity.py  # Recruiter email vs company domain, disposable email
│       ├── verifiers/
│       │   ├── ssrf.py      # URL validation & private/reserved IP blocking
│       │   ├── fetcher.py   # Polite robots.txt + JSON-LD/HTML single-page extractor
│       │   ├── dns_check.py # Asynchronous MX/TXT domain verification
│       │   └── rdap.py      # RDAP registration age & registrar lookup + caching
│       ├── scoring/
│       │   └── engine.py    # Evidence-based multi-factor risk scoring engine
│       ├── storage/
│       │   ├── db.py        # SQLite connection management & schema initialization
│       │   └── repo.py      # Parameterized CRUD operations (investigations & cache)
│       ├── api/
│       │   ├── routes.py    # /api/v1/* endpoints & /health
│       │   └── ui.py        # Serves minimal Web UI
│       └── static/          # HTML/CSS/JS frontend assets
├── scripts/
│   └── evaluate_emscad.py   # Benchmark evaluation script (Precision/Recall/F1)
├── tests/
│   ├── unit/
│   ├── integration/
│   └── security/
├── .env.example
├── .gitignore
├── Dockerfile
├── pyproject.toml
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
└── README.md
```

### Component Breakdown
* **`config.py`**: Loads environment variables (`JOBTRUTH_DB_PATH`, `JOBTRUTH_ENABLE_NETWORK`, `JOBTRUTH_REQUEST_TIMEOUT_S`, `JOBTRUTH_LOG_LEVEL`) with safe defaults.
* **`detectors/`**: Pure, deterministic functions accepting a normalized `JobPostingInput` and emitting `EvidenceItem` objects. Completely stateless and fast.
* **`verifiers/`**: Network-facing domain checks protected by `ssrf.py`. Always respects timeouts and returns structured `VerificationResult` objects (never uncaught exceptions).
* **`scoring/engine.py`**: Synthesizes all `EvidenceItem` and `VerificationResult` items into a transparent, auditable verdict.
* **`storage/repo.py`**: Persists investigation summaries and caches domain RDAP responses using parameterized SQL (`?` placeholders) to prevent SQL injection.

---

## 3. Database Design (SQLite)

SQLite is selected for zero-configuration reliability in the MVP. Personal candidate data is never collected, and recruiter email local-parts are masked before storage (`r***@domain.com`).

```mermaid
erDiagram
    INVESTIGATIONS ||--o{ EVIDENCE_ITEMS : contains
    INVESTIGATIONS {
        TEXT id PK "UUID v4"
        TEXT created_at "ISO-8601 UTC timestamp"
        TEXT title "Sanitized job title"
        TEXT company_name "Sanitized company name"
        TEXT platform "Optional platform label"
        TEXT company_domain "Extracted domain if any"
        TEXT recruiter_domain "Email domain if any"
        INTEGER risk_score "0 to 100"
        TEXT risk_level "LOW | MODERATE | HIGH | CRITICAL | INSUFFICIENT_EVIDENCE"
        TEXT confidence "LOW | MEDIUM | HIGH"
        TEXT summary_json "Serialized structured findings"
    }
    EVIDENCE_ITEMS {
        INTEGER id PK "AUTOINCREMENT"
        TEXT investigation_id FK "References INVESTIGATIONS(id)"
        TEXT category "Category (e.g., UPFRONT_PAYMENT)"
        TEXT finding_type "VERIFIED_FACT | SUSPICIOUS_INDICATOR | UNVERIFIED_CLAIM | MISSING_INFO"
        TEXT severity "INFO | LOW | MEDIUM | HIGH | CRITICAL"
        TEXT detector_name "Source module"
        TEXT description "Human-readable explanation"
        TEXT snippet "Redacted/bounded matched text"
        REAL weight "Score contribution"
    }
    DOMAIN_CACHE {
        TEXT domain PK "Normalized domain name"
        TEXT checked_at "ISO-8601 UTC timestamp"
        INTEGER has_mx "0 or 1"
        TEXT registered_at "ISO date from RDAP if known"
        INTEGER domain_age_days "Calculated age or NULL"
        TEXT registrar "Registrar name if available"
        TEXT status "VERIFIED | UNVERIFIED | ERROR"
    }
```

**Data Retention & Privacy Policy:**
* Raw job descriptions are analyzed in memory and **not** stored verbatim in the database by default (only short, sanitized evidence snippets up to 200 characters are retained).
* `DOMAIN_CACHE` entries expire after 24 hours (`checked_at` TTL) to keep RDAP/DNS lookups fresh while respecting external rate limits.

---

## 4. API Specifications

Base Path: `/api/v1` (OpenAPI documentation auto-generated at `/docs`).

### 4.1 `POST /api/v1/investigate`
Analyzes a job posting and returns a full evidence-based report.

**Request Body (`application/json`):**
```json
{
  "title": "Remote Data Entry Specialist",
  "company_name": "Acme Global Logistics",
  "description": "Earn $45/hr from home. Immediate start! Contact HR manager on Telegram @acme_hr_recruit and pay $35 refundable software setup fee.",
  "salary_text": "$45/hour",
  "location": "Remote",
  "platform": "LinkedIn",
  "job_url": "https://example-careers.com/jobs/123",
  "company_url": "https://acmelogistics.com",
  "recruiter_email": "hr.acmelogistics@gmail.com",
  "enable_network_checks": true
}
```

**Response (`200 OK`):**
```json
{
  "investigation_id": "7f3c9a12-4b8e-4e2f-9a1b-1234567890ab",
  "created_at": "2026-11-27T15:20:00Z",
  "verdict": {
    "risk_level": "CRITICAL RISK",
    "risk_score": 88,
    "confidence": "HIGH",
    "summary": "Multiple independent high-severity fraud indicators detected, including an upfront fee request, off-platform Telegram recruitment, and a free webmail recruiter address mismatching the claimed company domain."
  },
  "verified_facts": [
    {
      "category": "COMPANY_DOMAIN_DNS",
      "description": "Claimed company domain 'acmelogistics.com' has valid DNS MX mail records.",
      "source": "DNS Verifier"
    }
  ],
  "suspicious_indicators": [
    {
      "category": "UPFRONT_PAYMENT",
      "severity": "CRITICAL",
      "confidence": "HIGH",
      "title": "Upfront fee or payment demand detected",
      "why_it_matters": "Legitimate employers do not require candidates to pay refundable software, training, or processing fees.",
      "evidence": "pay $35 refundable software setup fee",
      "source": "FinancialScamDetector",
      "weight": 45
    },
    {
      "category": "OFF_PLATFORM_COMMUNICATION",
      "severity": "HIGH",
      "confidence": "HIGH",
      "title": "Immediate redirect to encrypted messaging app (Telegram)",
      "why_it_matters": "Scammers frequently move targets off job boards to Telegram or WhatsApp to evade platform moderation.",
      "evidence": "Contact HR manager on Telegram @acme_hr_recruit",
      "source": "ChannelDetector",
      "weight": 25
    },
    {
      "category": "EMAIL_DOMAIN_MISMATCH",
      "severity": "HIGH",
      "confidence": "HIGH",
      "title": "Free webmail used instead of corporate domain",
      "why_it_matters": "Recruiter email uses 'gmail.com' while claiming to represent 'acmelogistics.com'.",
      "evidence": "hr.acmelogistics@gmail.com vs acmelogistics.com",
      "source": "IdentityDetector",
      "weight": 20
    }
  ],
  "unverified_claims": [
    {
      "category": "EMPLOYER_REGISTRY",
      "description": "Corporate registration status could not be independently confirmed via public API.",
      "recommended_check": "Verify employer registration manually on SECP eZfile or official national registry."
    }
  ],
  "missing_information": [
    "No verified corporate phone number or physical office address provided in posting."
  ],
  "recommendations": [
    "Do not pay any upfront fee or purchase equipment/software before official onboarding.",
    "Do not share CNIC, passport, or banking details over Telegram.",
    "Verify the opening directly on Acme Global Logistics's official careers page."
  ]
}
```

### 4.2 `GET /api/v1/investigations/{investigation_id}`
Retrieves a previously saved investigation report (`200 OK` or `404 Not Found`).

### 4.3 `GET /api/v1/investigations?limit=20&offset=0`
Returns paginated investigation summaries (`200 OK`).

### 4.4 `GET /health`
Returns service health (`{"status": "ok", "database": "connected", "version": "0.1.0"}`).

### 4.5 Error Handling Envelope
All `4xx`/`5xx` errors return standardized JSON without stack traces:
```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid URL scheme. Only http and https are permitted.",
    "details": []
  }
}
```

---

## 5. Explainable Risk Scoring Methodology

JobTruth computes risk transparently rather than relying on opaque black-box probabilities:

### 5.1 Sufficiency Gate (First Check)
If `len(description.strip()) < 30` AND no `recruiter_email` AND no `company_url` AND no `job_url` are provided, the engine immediately returns **`INSUFFICIENT EVIDENCE`** (score `0`, confidence `LOW`) rather than guessing.

### 5.2 Indicator Severity Weights & Diminishing Returns
Each independent indicator category contributes a capped weight (preventing repetitive phrasing of the *same* red flag from inflating the score):
* **Critical Indicators (35–45 pts):** Upfront fee/deposit request, fake check/equipment reimbursement trap, crypto/gift card payment demand, pre-interview bank/ID document request.
* **High Indicators (20–30 pts):** Off-platform chat-only interview (Telegram/WhatsApp), email domain impersonation/mismatch against claimed corporate website, domain age `< 30 days` (via RDAP), known disposable email domain.
* **Medium Indicators (10–15 pts):** Free webmail recruiter without company website provided, domain age `30–90 days`, unrealistic pay-for-no-experience phrases paired with extreme urgency.
* **Low Indicators (5–8 pts):** Missing MX record on claimed company domain, extreme vagueness / generic template wording.

### 5.3 Multi-Indicator Corroboration Rule
* **Anti-False-Positive Guardrail:** A single `LOW` or `MEDIUM` indicator (e.g., using `@gmail.com` for a small local shop, or a missing salary field) **cannot** elevate a posting above `MODERATE RISK`.
* **Score Caps & Thresholds:** Total score is clamped to `[0, 100]`:
  * `0–19`: **LOW RISK** (No significant fraud indicators detected; verify standard details)
  * `20–44`: **MODERATE RISK** (Some suspicious or unverified signals; proceed with caution)
  * `45–69`: **HIGH RISK** (Multiple or severe fraud indicators present)
  * `70–100`: **CRITICAL RISK** (Strong, corroborated evidence of classic recruitment fraud)

### 5.4 Confidence Level Calculation
Confidence reflects *how much verifiable signal was available*, independent of risk level:
* **HIGH:** Sufficient text (`>= 150 chars`) AND at least one verifiable identifier (email or domain checked) OR a Tier-1 critical pattern match.
* **MEDIUM:** Moderate text length without external verification, or network check timed out (`UNVERIFIED`).
* **LOW:** Very sparse input (`< 150 chars`) with missing metadata.

---

## 6. Security Design

1. **SSRF Protection (`verifiers/ssrf.py`):**
   * Only `http://` and `https://` schemes allowed.
   * Reject URLs with embedded credentials (`user:pass@host`) or non-standard ports (only 80/443 permitted for URL checks).
   * Resolve hostname via `socket.getaddrinfo` before outbound HTTP/RDAP requests and block loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16` cloud metadata), and multicast/reserved IP ranges.
   * Disable HTTP redirects on RDAP fetches or validate redirect targets with the same IP guard.
2. **Input Validation & DoS Controls:**
   * Strict Pydantic field length limits (e.g., `description <= 50,000` chars, `title <= 300` chars).
   * Enforce strict request timeouts (`3.0s` connect/read) on all network verifiers.
   * Built-in per-IP rate limiting middleware or ASGI-level guard for public deployments.
3. **XSS & Output Safety:**
   * Frontend renders all API response fields using safe DOM text insertion (`textContent`), never raw `innerHTML`.
   * Security headers added (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`).
4. **Safe Code Execution Hygiene:**
   * Core engine is 100% deterministic with zero dynamic `eval`, `exec`, or shell execution on untrusted job content.

---

## 7. Testing & Evaluation Strategy

1. **Unit Tests (`tests/unit/`):** Test every detector pattern, edge cases (empty fields, Unicode/RTL text, extremely long descriptions), scoring thresholds, and sufficiency gates.
2. **Security Tests (`tests/security/`):** Test SSRF bypass attempts (`http://127.0.0.1`, `http://[::1]`, `http://169.254.169.254`, DNS-to-private-IP mocks), SQL injection strings in search/input fields, XSS payloads in descriptions, and oversized payloads.
3. **Integration & API Tests (`tests/integration/`):** FastAPI `TestClient` tests with mocked RDAP/DNS responses (simulating valid domains, newly registered domains, timeouts, and DNS errors) plus real SQLite persistence checks.
4. **Benchmark Accuracy Evaluation (`scripts/evaluate_emscad.py`):** Run the engine offline against the EMSCAD dataset to measure and document **Precision**, **Recall**, **F1 Score**, **False Positive Rate**, and **Confusion Matrix**, honestly reporting limitations on 2014-era text vs. modern scams.

---

## 8. Deployment Strategy

* **Local Development:** `uvicorn jobtruth.main:app --reload` with `.env` local configuration and persistent `./jobtruth.db`.
* **Vercel Website Deployment (GitHub-Connected):**
  * Exposes `api/index.py` (importing FastAPI `app` from `jobtruth.main`) and `vercel.json` routing rules so the Website UI and API deploy straight from GitHub on Vercel.
  * When `VERCEL=1` is detected, storage automatically switches to ephemeral `/tmp/jobtruth.db` (since Vercel's deployment bundle filesystem is read-only), while full report results are returned directly in HTTP responses and optionally cached in the user's browser `localStorage`.
* **Containerization:** Multi-stage `Dockerfile` running a non-root user (`appuser`) on `python:3.12-slim` with minimal runtime packages for Render, Fly.io, or Railway if persistent server-side SQLite/PostgreSQL storage is desired.
* **CI/CD (GitHub Actions):** Automated workflow running on PRs and pushes: `ruff check`, `ruff format --check`, `pytest`, `bandit -r src/`, `pip-audit`, and `gitleaks`.
