# Contributing to JobTruth

Thank you for your interest in contributing to **JobTruth**!

## Development Workflow

1. **Never commit directly to `main`.** Create a descriptive feature branch:
   * `feature/<name>` (e.g., `feature/risk-engine`)
   * `fix/<name>` (e.g., `fix/ssrf-ipv6-check`)
   * `test/<name>` (e.g., `test/security-tests`)
   * `docs/<name>` (e.g., `docs/readme`)
2. **Use Conventional Commits:**
   * `feat: add upfront payment detector`
   * `fix: handle rdap timeout gracefully`
   * `security: block link-local ipv6 addresses`
   * `test: add scoring engine edge-case tests`
   * `docs: update architecture diagram`

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quality & Security Checks

Before opening a pull request, ensure all checks pass:

```bash
ruff check src tests
ruff format --check src tests
pytest
bandit -r src
```

## Responsible Development Rules

* Never include real personal data, live phishing credentials, or secrets in test fixtures or commits.
* Respect platform Terms of Service and `robots.txt`—do not contribute automated scrapers targeting gated job boards.
