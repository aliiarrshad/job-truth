# JobTruth — Software Requirements Specification (SRS)

> **Stage Two Planning Deliverable**  
> **Project:** JobTruth (`jobtruth`)  
> **Scope:** Minimum Viable Product (MVP) and Core Investigation Platform

---

## 1. Purpose & Scope

**JobTruth** is an open-source, evidence-based job advertisement investigation system. Its purpose is to help job seekers analyze recruitment advertisements, verify employer domain/contact signals where publicly permitted, identify fraud indicators, and receive a transparent, explainable risk assessment.

### 1.1 In-Scope for MVP
* Link-first investigation flow: paste a job posting URL (with optional manual text/metadata fields) via REST API or responsive Website UI.
* SSRF-safe, `robots.txt`-respecting single-page fetcher and structured HTML/`JobPosting` (JSON-LD) extractor for open public career pages, with clean fallback prompts when walled sites (e.g., LinkedIn/Indeed) block automated access.
* Modular deterministic investigation analyzers covering major fraud vectors (upfront payments, off-platform chat redirects, PII requests, compensation/description anomalies, suspicious application methods).
* SSRF-safe domain and email verification (free webmail detection, corporate domain matching, DNS MX lookup, and RDAP domain-age lookup).
* Evidence-based, explainable risk scoring distinguishing *Verified Facts*, *Suspicious Indicators*, *Unverified Claims*, *Missing Information*, and *Insufficient Evidence*.
* Local SQLite persistence for sanitized investigation reports and RDAP lookup caching, plus stateless serverless compatibility (`VERCEL=1` mode) for direct GitHub-to-Vercel website hosting.
* Comprehensive automated test suite (`pytest`), static analysis (`ruff`, `bandit`), and evaluation against public benchmark data (EMSCAD).

### 1.2 Out-of-Scope for MVP (Planned for Phase 2)
* Automated scraping/crawling that bypasses logins, CAPTCHAs, or anti-bot walls on LinkedIn, Indeed, Glassdoor, or Rozee.pk.
* Browser Extension (Manifest V3) — scheduled for Phase 2 right after MVP backend & website stability (allows analyzing logged-in LinkedIn/Indeed tabs directly in the user's browser).
* Automated scraping of SECP portals (no public API exists; MVP provides guided manual verification links).
* User accounts / multi-tenant authentication (MVP runs as a single-user local or stateless public web tool).

---

## 2. User Stories & Acceptance Criteria

### US-1: Analyze a Pasted Job Advertisement
* **As a** job seeker,  
* **I want to** submit a job title, company name, job description, and optional recruiter email or URL,  
* **So that** I can receive a structured, explainable assessment of potential recruitment fraud indicators.
* **Acceptance Criteria:**
  1. System accepts valid JSON payloads via `POST /api/v1/investigate` and form submissions via the Web UI.
  2. Returns an overall classification (`LOW RISK`, `MODERATE RISK`, `HIGH RISK`, `CRITICAL RISK`, or `INSUFFICIENT EVIDENCE`).
  3. Every detected indicator includes a severity level, category, matched evidence snippet or technical observation, explanation of *why it matters*, and confidence level.
  4. Never labels a posting `HIGH RISK` or `CRITICAL RISK` based solely on missing optional fields (e.g., missing salary or missing URL).

### US-2: Verify Recruiter Email & Company Domain Consistency
* **As a** job seeker,  
* **I want** JobTruth to compare the recruiter's email domain against the company website domain and check domain registration age,  
* **So that** I can spot employer impersonation or newly created scam domains.
* **Acceptance Criteria:**
  1. Flags free webmail providers (e.g., `gmail.com`, `yahoo.com`, `outlook.com`) when used for corporate recruitment.
  2. Flags domain mismatches when an official company URL and recruiter email belong to unrelated domains.
  3. Performs optional RDAP/DNS checks within strict timeouts; if offline or rate-limited, marks the check as `UNVERIFIED` without crashing the investigation.
  4. Blocks private, loopback, or link-local IP addresses (SSRF protection) prior to any outbound HTTP/DNS request.

### US-3: Distinguish Insufficient Evidence from Fraud
* **As a** job seeker or reviewer,  
* **I want** the system to tell me explicitly what could not be verified or what information is missing,  
* **So that** legitimate startups or sparse postings are not falsely accused of fraud.
* **Acceptance Criteria:**
  1. Output includes distinct lists for `verified_facts`, `suspicious_indicators`, `unverified_claims`, and `missing_information`.
  2. If the job description is too short (< 30 meaningful characters) and no verifiable URL/email is supplied, the verdict defaults to `INSUFFICIENT EVIDENCE`.

### US-4: Review Past Investigations
* **As a** user,  
* **I want to** retrieve a previously executed investigation by its ID or browse recent investigation summaries,  
* **So that** I can revisit findings without re-running external lookups.
* **Acceptance Criteria:**
  1. `GET /api/v1/investigations/{id}` returns the persisted structured report.
  2. `GET /api/v1/investigations` returns paginated summaries without exposing raw sensitive user data.

---

## 3. Functional Requirements

| ID | Requirement | Priority |
| :--- | :--- | :--- |
| **FR-01** | **Link-First Input Ingestion & Validation:** Accept `job_url` (primary link input) plus optional `title`, `company_name`, `description`, `salary_text`, `location`, `platform`, `company_url`, `recruiter_email`, and `enable_network_checks` flag via Pydantic v2 schemas. | Must Have |
| **FR-01b** | **Polite Single-URL Page Fetcher & Extractor:** Respect `robots.txt`, enforce SSRF IP blocking and size/time caps, and extract JSON-LD `JobPosting`, OpenGraph/meta tags, visible body text, emails, and outbound links from open pages. Report blocked/login-walled URLs gracefully. | Must Have |
| **FR-02** | **Upfront Payment & Financial Scam Detection:** Detect fee demands, training/equipment deposits, fake check workflows, cryptocurrency payment requests, and gift card requests. | Must Have |
| **FR-03** | **Channel & PII Detection:** Detect off-platform interview redirects (Telegram, WhatsApp, Signal) and upfront requests for sensitive PII (bank details, CNIC, SSN, passport scans). | Must Have |
| **FR-04** | **Claim & Content Quality Analysis:** Analyze unrealistic compensation promises, urgency manipulation, extreme role vagueness, and inconsistent company/vacancy statements. | Must Have |
| **FR-05** | **Email & URL Verification:** Validate email syntax, classify disposable/free webmail domains, compare email domain vs. company domain, and verify URL scheme/structure safely. | Must Have |
| **FR-06** | **Live Domain Intelligence (Optional/Configurable):** Query DNS MX records and RDAP registration dates with strict timeouts and local caching. Fall back gracefully to `UNVERIFIED` on failure. | Must Have |
| **FR-07** | **Explainable Risk Scoring:** Compute an evidence-weighted risk score (0–100), confidence level (`LOW`, `MEDIUM`, `HIGH`), and risk tier (`LOW RISK`, `MODERATE RISK`, `HIGH RISK`, `CRITICAL RISK`, `INSUFFICIENT EVIDENCE`). | Must Have |
| **FR-08** | **Manual Registry Guidance:** Include jurisdiction-aware verification steps (e.g., SECP eZfile lookup link for Pakistan employers) as actionable next steps. | Should Have |
| **FR-09** | **Investigation Persistence:** Store investigation metadata, risk outputs, and evidence records in SQLite using parameterized SQL queries. | Must Have |
| **FR-10** | **Web User Interface:** Provide a clean HTML/CSS/JS interface served at `/` to submit advertisements and inspect evidence cards visually. | Must Have |
| **FR-11** | **Health Check Endpoint:** Provide `GET /health` returning service status, version, and database connectivity check. | Must Have |

---

## 4. Non-Functional Requirements

| ID | Category | Requirement |
| :--- | :--- | :--- |
| **NFR-01** | **Performance** | Offline/heuristic analysis completes in `< 100 ms`; full analysis with network checks completes in `< 5 seconds` (enforcing `<= 3s` per external network call). |
| **NFR-02** | **Reliability & Graceful Degradation** | External DNS/RDAP timeouts or failures must never raise unhandled 500 errors; failed checks are logged cleanly and recorded as `Unverified`. |
| **NFR-03** | **Security — Input & SSRF** | Maximum text payload size enforced (e.g., 50,000 chars); strict SSRF IP blocklist before outbound HTTP requests; HTML-escaped rendering in UI to prevent XSS. |
| **NFR-04** | **Security — Data Minimization** | Do not store raw recruiter emails or personal candidate data unnecessarily; store masked/domain-only summaries or sanitized descriptions where appropriate, and never log secrets. |
| **NFR-05** | **Maintainability** | Modular Python package (`src/jobtruth/`), PEP 8 compliance enforced via `ruff`, full type annotations, and clear docstrings on public classes and functions. |
| **NFR-06** | **Observability** | Structured JSON/key-value application logs with correlation/investigation IDs; zero secrets or sensitive PII written to logs. |
| **NFR-07** | **Testability** | Minimum 85% unit/integration test coverage across core detection, scoring, validation, and SSRF protection modules. |
| **NFR-08** | **Portability** | Runs cross-platform (Linux/macOS/Windows) on Python 3.11+ and within a single lightweight Docker container. |

---

## 5. MVP Feature Matrix (Summary)

| Feature | Included in MVP? | Notes |
| :--- | :---: | :--- |
| Deterministic Scam Pattern Detectors (12 core categories coverage) | Yes | Rule + heuristic evidence extractors |
| Email & Domain Consistency Checker | Yes | Free webmail, disposable email, domain match |
| SSRF-Protected RDAP & DNS MX Verifier | Yes | Toggleable (`enable_network_checks`) for offline testing |
| Explainable Risk Engine & Evidence Taxonomy | Yes | Separates facts, indicators, unverified & missing info |
| Link-First Single-URL Fetcher & JSON-LD Extractor | Yes | Polite single-page extract + walled-site notice |
| FastAPI REST API + OpenAPI Docs | Yes | `/api/v1/investigate`, `/api/v1/investigations`, `/health` |
| Responsive Website UI (Vercel-Ready) | Yes | Clean form + structured evidence dashboard |
| SQLite Persistence + Serverless Stateless Mode | Yes | Local `./jobtruth.db` or Vercel `/tmp` / stateless mode |
| EMSCAD Evaluation Script | Yes | Reports precision, recall, F1, confusion matrix |
| Browser Extension (Manifest V3) | Phase 2 | Built after MVP backend/website is verified |
