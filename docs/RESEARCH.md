# JobTruth — Research Report

> **Document Purpose:** Stage One Research Deliverable for **JobTruth**, an open-source, evidence-based job advertisement investigation tool.
> **Note on Epistemic Rigor:** Throughout this report, empirically observed facts (from documentation, academic literature, and API specifications) are explicitly separated from engineering assumptions and design hypotheses.

---

## 1. Executive Summary

Online recruitment fraud has grown significantly alongside remote work adoption and automated messaging platforms. Job seekers regularly encounter upfront-fee schemes, fake check scams, Telegram/WhatsApp "task scams," employer impersonation, and ghost jobs across major platforms such as LinkedIn, Indeed, Glassdoor, and Rozee.pk.

Existing open-source tools overwhelmingly treat fake job detection as a black-box binary text classification problem (e.g., outputting "Fake: 85%"), typically trained on a single decade-old dataset (EMSCAD, 2012–2014). These approaches lack explainability, ignore domain and company infrastructure signals, and unfairly penalize legitimate startups whose listings lack corporate polish.

**JobTruth** addresses this gap through an **evidence-based, multi-layered investigation engine** that combines:
1. Deterministic fraud-pattern heuristics (upfront fees, off-platform redirects, PII harvesting).
2. Free, standards-based infrastructure verification (RDAP domain age, DNS/MX mail validation, email-to-company domain matching).
3. Explainable multi-factor risk scoring that clearly separates *verified facts*, *suspicious indicators*, *unverified claims*, and *missing information*.

---

## 2. Problem Analysis

### Verified Findings
* **Shift in Fraud Mechanics:** Consumer protection advisories from the U.S. Federal Trade Commission (FTC) document a sharp rise in recruitment scams conducted over encrypted or informal chat applications (WhatsApp, Telegram, SMS), including gamified "task optimization" scams and fake-check equipment traps.
* **Asymmetry of Information:** Job seekers often cannot tell whether a recruiter email (e.g., `hr.company.careers@gmail.com` or `jobs@company-hr-portal.xyz`) legitimately belongs to the claimed employer.
* **Lack of Explainable Tools:** Standard job boards provide minimal automated pre-screening warnings to applicants, and existing ML demos do not explain *why* a posting is risky or what remains unverified.

### Assumptions & Scope Boundaries
* *Assumption:* Most job seekers evaluating a suspicious posting are willing to paste the job description text, recruiter email, company name, and optional posting URL into a web tool or API.
* *Boundary:* JobTruth is an **investigative decision-support assistant**, not a legal authority. It must never automatically accuse an employer of criminal fraud based on a single weak signal (e.g., an unverified company registry entry or high salary).

---

## 3. Competitor Analysis

| Category | Examples | Strengths | Weaknesses | JobTruth Differentiation |
| :--- | :--- | :--- | :--- | :--- |
| **Platform Trust & Safety** | LinkedIn Trust/Safety, Indeed Spam Filters | Access to internal account telemetry, IP logs, and billing verification | Closed-source; opaque to job seekers; scams still slip through via impersonation or off-platform links | Transparent, user-facing evidence breakdown usable across any platform |
| **Academic & ML Demos** | Kaggle notebooks, Streamlit TF-IDF apps | Fast prototyping on EMSCAD text features | Binary labels ("Fake/Real") without reasoning; blind to domain age, email mismatch, or modern chat scams | Multi-layered evidence model + infrastructure checks + structured risk classifications |
| **Commercial Fraud / OSINT Tools** | FraudLabs, email reputation APIs, background screening | High data coverage and domain threat feeds | Paid/proprietary APIs; built for enterprises rather than individual job seekers | Free, open-source, privacy-respecting, and designed specifically for recruitment evidence |

---

## 4. Existing GitHub Projects

Several open-source Python projects demonstrate baseline approaches to fake job detection:

1. **`saadparekh/ai_fake-job-detector`**
   * *Stack:* Python, Flask, Scikit-Learn (Random Forest).
   * *Approach:* Web dashboard predicting Real/Fake/Suspicious from EMSCAD features.
   * *Limitation:* Relies purely on static ML classification without domain/email verification or structured evidence tracing.
2. **`38832/Fake-Job-Posting-Prediction`**
   * *Stack:* TensorFlow/Keras (LSTM), Flask, TF Lite.
   * *Approach:* Sequence-based deep learning on job text.
   * *Limitation:* Heavyweight runtime dependencies; opaque neural predictions with low interpretability.
3. **`shayspace04/job-scam-detector`**
   * *Stack:* Python, Pandas, Scikit-Learn, Streamlit.
   * *Approach:* TF-IDF + Random Forest with basic keyword flagging (e.g., "earn money fast").
   * *Limitation:* No external metadata verification (URLs, DNS, RDAP), no API-first architecture, and minimal input security hardening.
4. **`MDVR9980/Employment-Scam-Detection`**
   * *Stack:* Python, Scikit-Learn, NLTK, SMOTE.
   * *Approach:* Focuses on mitigating EMSCAD class imbalance using SMOTE with SVM classifiers.
   * *Limitation:* Academic experimentation script rather than a production-ready investigative service.

**Key Takeaway:** There is no need to reinvent black-box TF-IDF notebooks. The genuine engineering gap is an **explainable, security-hardened, evidence-driven API and investigation pipeline** combining deterministic heuristics, network metadata checks, and optional NLP scoring.

---

## 5. Fraud Research

Based on FTC consumer advisories and academic recruitment-fraud taxonomies (Vidros et al., 2017), fraud indicators can be tiered by **evidential reliability**:

### Tier 1: High-Severity / Direct Scam Indicators
* **Upfront Payment Requests:** Demands for registration fees, background check payments, equipment deposits, visa slot fees, crypto transfers, or gift cards.
* **Fake Check / Overpayment Traps:** Sending a check to purchase "home office equipment" from an employer-designated vendor.
* **Sensitive PII Harvesting Upfront:** Requesting bank account numbers, routing numbers, CNIC/SSN copies, or credit card details before a verified interview or offer.
* **Off-Platform Messaging & Task Traps:** Redirecting candidates immediately to Telegram, WhatsApp, or Signal for "text-only interviews" or pay-to-unlock task tiers.

### Tier 2: Moderate / Contextual Indicators
* **Recruiter Contact Mismatch:** Claims to represent a major brand while using free webmail (`@gmail.com`, `@outlook.com`, `@yahoo.com`) or a newly registered lookalike domain.
* **Newly Registered Domain:** Official application or company domain created very recently (e.g., `< 30–90 days` via RDAP).
* **Compensation & Requirement Anomaly:** Disproportionately high pay promised for minimal duties ("no experience needed, $500/day data entry") paired with urgency phrases ("hire today", "limited slots").

### Tier 3: Weak Signals & Non-Scam Distinctions (Require Corroboration)
* **Missing Company Profile / Logo:** Common among small legitimate startups; must *not* alone trigger a high-risk verdict.
* **Ghost Jobs:** Stale or perpetually reposted roles intended for pipeline building or market signaling rather than active hiring. These represent wasted applicant time, not financial fraud, and should be categorized distinctly if detected.

---

## 6. Dataset Comparison

| Dataset | Source | Size | Class Balance | Last Updated | Format & Attributes | Suitability |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **EMSCAD (Employment Scam Aegean Dataset)** | Vidros et al. (Univ. of the Aegean) / Kaggle | 17,880 rows | 17,014 real (95.2%) / 866 fake (4.8%) | Collected 2012–2014 (published 2017) | CSV; `title`, `company_profile`, `description`, `requirements`, `benefits`, `salary_range`, `telecommuting`, `has_company_logo`, `has_questions`, `fraudulent` | Primary benchmark for testing precision, recall, F1, and false-positive rates |
| **`gplsi/fake_job_postings_balanced_en`** | Hugging Face (derived from EMSCAD) | 1,730 rows | 865 real (50%) / 865 fake (50%) | Community mirror | Parquet/JSON; cleaned balanced English subset of EMSCAD | Useful for balanced evaluation runs without extreme majority-class skew |
| **`Chouoftears/Fraud-R1-LLM-Defense-Fraud-Benchmark`** | Hugging Face | 8,564 instances (multi-fraud) | Mixed fraud types | Recent (2024–2025 era) | Text samples covering fake jobs, phishing, impersonation | Helpful supplementary evaluation for modern phrasing patterns |
| **`p-deepikaaa/difraud`** | Hugging Face | Multi-domain | Mixed domains | Academic release | Text across fake news, phishing, job scams | Useful for cross-domain negative/positive phrasing checks |

**Dataset Limitations & Bias:**
* EMSCAD reflects 2012–2014 Workable postings and omits modern scam mechanisms (Telegram/WhatsApp task scams, cryptocurrency wallets, templated spam postings).
* Evaluating solely on balanced subsets can misrepresent real-world false-positive rates (where ~95%+ of postings on legitimate boards are genuine). Evaluation must report metrics on both imbalanced (realistic) and balanced splits.

---

## 7. Licensing Analysis

* **EMSCAD on Kaggle:** Distributed under **CC0 1.0 Universal (Public Domain Dedication)**. Permits copying, modification, and redistribution—including commercial and open-source use—without restriction. Academic etiquette strongly recommends citing Vidros et al. (*Future Internet* 2017, DOI: `10.3390/fi9010006`).
* **Hugging Face Community Datasets:** Licensing varies per repository (`gplsi` mirrors inherit EMSCAD CC0/CC-BY lineage; third-party benchmarks like `Fraud-R1` or `difraud` must have their individual dataset cards verified before bundling).
* **Project Policy:** JobTruth will **not** commit large third-party CSV datasets directly into the Git repository; evaluation scripts will reference documented download instructions or small, synthetic/curated test fixtures under the repository's open-source license (MIT).

---

## 8. Company Verification Sources & Platform Restrictions

### A. Official Business Registries
| Source | Jurisdiction | Access Method | Cost & Rate Limits | Feasibility for MVP |
| :--- | :--- | :--- | :--- | :--- |
| **SECP (eZfile / eServices)** | Pakistan | Web portal search only (no open public REST API) | Free manual lookup; automated scraping unsupported | **Manual link generation:** Provide verified SECP lookup guidance/links rather than fragile scraping |
| **UK Companies House API** | United Kingdom | Official REST API (HTTP Basic Auth) | Free; **600 requests / 5 minutes** | **Optional Plugin (Post-MVP or configurable):** High reliability when API key is configured |
| **OpenCorporates API** | Global | REST API (API token) | Free sandbox: **~200 req/month, 50/day** | **Optional Plugin:** Too rate-limited for default always-on MVP queries |
| **RDAP (Registration Data Access Protocol) & DNS** | Global Domains | Open IANA/Registrar JSON HTTP protocol + DNS MX/TXT | Free, standardized, no API key required | **Core MVP Verifier:** Ideal for checking domain age, registrar, and email mail-server validity |

### B. Job Platform Terms of Service & Technical Restrictions
* **LinkedIn:** Prohibits automated scraping in its User Agreement; jobs APIs require approved enterprise/ATS partnerships; enforces login walls and anti-bot controls.
* **Indeed:** Discontinued its legacy public Publisher search API; ToS prohibits automated data extraction; protected by `robots.txt` and Cloudflare/WAF layers.
* **Glassdoor:** No self-serve public API; ToS prohibits scraping; gated behind authentication and WAF rules.
* **Rozee.pk:** No open public developer API; ToS restricts unauthorized mass extraction.

**Architectural Consequence:** JobTruth **must not** implement automated scrapers that bypass logins, CAPTCHAs, or platform ToS. For the MVP, users supply job content directly (text, structured fields, or optional domain/URL metadata), and in Phase 2 a user-initiated browser extension can read the currently viewed DOM locally on user action without automated crawling.

---

## 9. Technical Feasibility

| Capability | Feasibility in MVP | Approach |
| :--- | :--- | :--- |
| **Deterministic Fraud Heuristics** | **High** | Modular rule analyzers (regex + phrase patterns + structural checks) with exact matched snippets as evidence |
| **Email & Domain Authenticity** | **High** | Free webmail detection, email-domain vs. company-domain comparison, DNS MX/SPF validation, and RDAP domain-age lookup (with SSRF protections) |
| **Explainable Risk Scoring** | **High** | Weighted, transparent scoring engine mapping independent indicators and evidence reliability to `LOW`, `MODERATE`, `HIGH`, `CRITICAL`, or `INSUFFICIENT EVIDENCE` |
| **Baseline NLP / ML Benchmark** | **Medium-High** | Optional lightweight TF-IDF + Logistic Regression baseline evaluated against EMSCAD, clearly separated from deterministic evidence |
| **SECP / Registry Auto-Lookup** | **Low (API absent)** | No open SECP API; handle gracefully via `UNVERIFIED` status + manual verification guidance; optional UK Companies House / OpenCorporates adapters later |
| **Automated Job Board Scraping** | **Not Feasible / Disallowed** | Prohibited by platform ToS and anti-bot protections; replaced by direct input in MVP and user-triggered browser extension in Phase 2 |

---

## 10. Recommended Technology Stack

Designed for maintainability, security, zero-cost local development, and educational clarity:

* **Language:** Python 3.11+ (strong typing, clean syntax, rich ecosystem).
* **Web & API Framework:** **FastAPI** + **Pydantic v2** (automatic input validation, OpenAPI/Swagger documentation, clear separation of schemas and logic).
* **HTTP Client:** **httpx** (modern async/sync support, strict timeouts, clean error handling for RDAP lookups).
* **DNS Inspection:** **dnspython** (lightweight, well-maintained library for MX/TXT validation).
* **Persistence:** **SQLite** via Python standard library `sqlite3` (parameterized queries, zero external DB server required for MVP, simple schema migration path to PostgreSQL).
* **Frontend (MVP):** Server-served minimal HTML + Vanilla CSS/JS (no heavy Node/React build chain needed for MVP; keeps stack focused on core Python concepts).
* **Testing & Code Quality:** `pytest`, `pytest-cov`, `ruff` (linting + formatting), `bandit` (static security analysis), `pip-audit` (dependency vulnerability scanning).
* **Packaging & Containerization:** `pyproject.toml` + `Dockerfile` + GitHub Actions CI.

---

## 11. Proposed MVP

The MVP focuses on a **genuinely working, well-tested investigation backend and clean web UI**:

1. **Structured Investigation Input:** Accepts job title, company name, job description, salary text, application URL/email, and optional platform name.
2. **Modular Detection Analyzers:**
   * *Payment & Financial Scam Detector* (fees, wire transfers, crypto, equipment checks).
   * *Communication Channel & PII Detector* (Telegram/WhatsApp redirects, free webmail recruiters, sensitive ID/bank requests).
   * *Compensation & Description Quality Analyzer* (unrealistic salary-to-experience claims, urgency manipulation, extreme vagueness).
   * *Domain & Email Verifier* (SSRF-safe URL validation, free webmail vs. corporate domain check, optional live RDAP domain age + DNS MX check with graceful offline fallback).
3. **Explainable Risk Engine:** Produces a JSON & human-readable report distinguishing:
   * Overall Classification (`LOW RISK`, `MODERATE RISK`, `HIGH RISK`, `CRITICAL RISK`, `INSUFFICIENT EVIDENCE`)
   * Numeric Risk Score (0–100) + Confidence Level
   * Categorized findings (`Verified Facts`, `Suspicious Indicators`, `Unverified Claims`, `Missing Information`)
   * Concrete user recommendations (e.g., "Verify company registration on SECP eZfile before sharing documents").
4. **Investigation Persistence & History:** Stores sanitized investigation summaries in SQLite (avoiding unnecessary storage of sensitive user PII).
5. **REST API + Minimal Web UI:** Interactive FastAPI docs (`/docs`) and a clean browser interface at `/` for submitting and inspecting reports.

---

## 12. Risks and Limitations

* **False Positives on Legitimate Startups:** Minimalist postings or new company domains (< 6 months old) may look similar to scams. *Mitigation:* Require multiple independent indicators for `HIGH`/`CRITICAL` risk; treat single missing items as `Missing Information` or `INSUFFICIENT EVIDENCE`.
* **Network & Offline Variability:** RDAP servers or DNS queries can time out or be rate-limited. *Mitigation:* Enforce strict timeouts, cache results cleanly, and mark failed lookups as `Unverified` rather than failing the investigation or assuming fraud.
* **SSRF (Server-Side Request Forgery) Exposure:** Accepting user-submitted URLs/domains creates SSRF risks if the server fetches internal IPs (`127.0.0.1`, `169.254.169.254`, private RFC1918 ranges). *Mitigation:* Strict URL scheme allowlist (`http`/`https`), hostname resolution checks blocking private/reserved IP ranges before any outbound request.

---

## 13. Future Opportunities (Post-MVP)

1. **Browser Extension (Manifest V3):** User-triggered popup analyzing the active LinkedIn, Indeed, Glassdoor, or Rozee.pk job page directly in the browser without automated crawling.
2. **Official Registry Integrations:** Configurable connectors for UK Companies House API, US SEC EDGAR, and OpenCorporates.
3. **EMSCAD + Synthetic Evaluation Harness:** Automated precision/recall/F1 benchmarking suite tracking detector performance across commits.

---

## 14. Research References

1. Vidros, S., Kolias, C., Kambourakis, G., & Akoglu, L. (2017). *Automatic Detection of Online Recruitment Frauds: Characteristics, Methods, and a Public Dataset*. Future Internet, 9(1), 6. DOI: `10.3390/fi9010006`.
2. Kaggle — *Real / Fake Job Posting Prediction (EMSCAD mirror)*, CC0 Public Domain.
3. Hugging Face — `gplsi/fake_job_postings_balanced_en` and `victor/real-or-fake-fake-jobposting-prediction`.
4. U.S. Federal Trade Commission (FTC) — Consumer Advice on *Job Scams* and *Task Scams* (`reportfraud.ftc.gov`).
5. Securities and Exchange Commission of Pakistan (SECP) — *eZfile / eServices Public Portal*.
6. UK Companies House — *Developer Hub REST API Documentation* (600 requests / 5-minute window).
7. OpenCorporates — *API Documentation & Rate Limits*.
8. IETF RFC 7480–7484 — *Registration Data Access Protocol (RDAP)*.
9. Platform Terms of Service & Developer Documentation: LinkedIn User Agreement, Indeed Developer Portal, Glassdoor Terms of Use, Rozee.pk Terms.
