# JobTruth

JobTruth is an open-source tool I built to check job postings for common recruitment scam signals and explain *why* something looks risky.

Instead of returning an opaque "fake" or "real" label, JobTruth breaks every posting down into **verified facts**, **suspicious indicators** (with exact quoted text), **unverified claims**, and **missing information**.

## Why I built this

Most fake job detector projects online are small text classifiers trained on a decade-old dataset. They output a single percentage without telling you what triggered it, and they often flag real startups just because a listing is short or missing a company profile.

Real recruitment scams usually leave clearer, practical tracks:
* Asking for upfront registration, training, equipment, or verification fees
* Fake-check equipment purchase traps or crypto/gift-card demands
* Moving interviews straight onto Telegram, WhatsApp, or Signal
* Requesting bank account details, CNIC/SSN, or passport scans upfront
* Using `@gmail.com` or newly registered domains while claiming to be an established employer

JobTruth checks these signals explicitly, validates domain age and mail servers when possible, and lays out all evidence clearly.

## Current Features

* **Link-First Investigation Website UI (`/`):** Paste a job posting URL to automatically extract public page details (`JobPosting` JSON-LD, meta tags, visible text, emails, external links) and inspect the full breakdown.
* **Respects Site Rules:** Checks `robots.txt` and never bypasses logins, CAPTCHAs, or bot walls. When sites like LinkedIn or Indeed block automated reading, JobTruth tells you honestly and lets you paste the text manually—or use the Browser Extension.
* **Domain & Mail Server Checks:** Looks up DNS `MX`/`SPF` records and RDAP registration dates (cached in SQLite) with SSRF protections blocking private/internal IP addresses.
* **Explainable Scoring Engine:** Classifies postings into `LOW RISK`, `MODERATE RISK`, `HIGH RISK`, `CRITICAL RISK`, or `INSUFFICIENT EVIDENCE` using a multi-indicator corroboration guardrail.
* **REST API & Swagger Docs (`/docs`):** Clean FastAPI endpoints (`POST /api/v1/investigate`, `GET /api/v1/investigations`, `GET /health`).
* **Browser Extension (`extension/`):** Manifest V3 Chrome/Edge/Brave popup to investigate the job tab you already have open on one click.
* **Vercel-Ready Deployment:** Includes `api/index.py` and `vercel.json` so you can deploy the website straight from GitHub on Vercel.

## Architecture Overview

```mermaid
flowchart LR
    UI["Website UI / Browser Extension"] --> API["FastAPI Routes (api/)"]
    API --> Service["InvestigationService (core/)"]
    Service --> Fetcher["SSRF Guard & URL Fetcher (verifiers/)"]
    Service --> Detectors["Rule Detectors (detectors/)"]
    Service --> Verifiers["DNS & RDAP Verifiers (verifiers/)"]
    Detectors --> Scorer["Explainable Risk Engine (scoring/)"]
    Verifiers --> Scorer
    Scorer --> DB["SQLite Storage (storage/)"]
```

For full technical details, see [docs/SRS.md](docs/SRS.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Tech Stack

* **Backend:** Python 3.11+, FastAPI, Pydantic v2, Uvicorn
* **Network & Parsing:** `httpx`, `dnspython`, Python standard library `html.parser` & `urllib.robotparser`
* **Storage:** SQLite (`sqlite3`)
* **Frontend & Extension:** Vanilla HTML, CSS, JavaScript (Manifest V3 for extension)
* **Testing & Security:** `pytest`, `pytest-cov`, `bandit`, `pip-audit`, `ruff`

## Running Locally

```bash
# 1. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install package and dev dependencies
pip install -e ".[dev]"

# 3. Copy example env config (optional)
cp .env.example .env

# 4. Start the server
uvicorn jobtruth.main:app --reload
```

Open `http://127.0.0.1:8000` for the Website UI, or `http://127.0.0.1:8000/docs` for interactive API docs.

## Deploying the Website on Vercel (from GitHub)

1. Push this repository to your GitHub account.
2. Go to [vercel.com](https://vercel.com), click **Add New Project**, and import your `jobtruth` repository.
3. Keep the default root directory (Vercel reads `vercel.json`, `pyproject.toml`, and `api/index.py` automatically) and click **Deploy**.
4. **Important note on Vercel storage:** Because Vercel serverless functions have a read-only bundle filesystem, JobTruth automatically uses `/tmp/jobtruth.db` when `VERCEL=1`. Full investigation reports still return immediately in the UI and save to your browser's `localStorage`, while server-side SQLite history resets between cold starts. For persistent server-side history, deploy the included `Dockerfile` on a host with persistent disk (like Fly.io or Render).

## Using the Browser Extension (`extension/`)

1. Open `chrome://extensions` (or Edge/Brave extensions) and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` directory.
3. Open any job page (LinkedIn, Indeed, Glassdoor, Rozee.pk, etc.), click the JobTruth extension icon, set your API URL (`http://127.0.0.1:8000` locally or your deployed Vercel URL), and click **Investigate Current Tab**.

## API Quick Example

```bash
curl -X POST "http://127.0.0.1:8000/api/v1/investigate" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Remote Data Entry",
    "company_name": "Example Logistics",
    "company_url": "https://example.com",
    "recruiter_email": "hr@gmail.com",
    "description": "Message Telegram @fast_hr and pay $35 registration fee.",
    "enable_network_checks": false
  }'
```

## Running Tests & Security Checks

```bash
pytest --cov=jobtruth --cov-report=term-missing
bandit -r src
```

To benchmark the offline text detectors against the EMSCAD dataset CSV (not bundled in this repo):

```bash
python scripts/evaluate_emscad.py path/to/fake_job_postings.csv
```

## Security Considerations & Known Limitations

* **Not a legal verdict:** JobTruth highlights evidence and warning signs; an unverified company or missing field never equals proof of fraud.
* **No government registry auto-scraping:** Registries like Pakistan's SECP do not offer an open public REST API, so JobTruth provides manual verification guidance instead of fragile scraping.
* **Walled platforms:** Sites with login walls or bot protection block server-side URL fetching. Use the fallback text box or the `extension/` browser popup for those pages.
* **SSRF & XSS safeguards:** All submitted URLs pass public-IP validation before outbound requests, database queries are parameterized, and the UI escapes rendered text via `textContent`.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).
