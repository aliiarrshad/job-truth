"""Integration and API tests for FastAPI routes, website UI, and investigation pipeline."""

from pathlib import Path

from fastapi.testclient import TestClient

from jobtruth.config import Settings
from jobtruth.main import create_app


def _make_test_client(tmp_path: Path) -> TestClient:
    settings = Settings(
        db_path=str(tmp_path / "integration.db"),
        enable_network=False,
    )
    app = create_app(custom_settings=settings)
    return TestClient(app)


def test_health_and_homepage_ui(tmp_path: Path) -> None:
    """Health endpoint and root HTML website should respond cleanly."""
    client = _make_test_client(tmp_path)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"] == "connected"

    home = client.get("/")
    assert home.status_code == 200
    assert "JobTruth" in home.text
    assert home.headers["x-content-type-options"] == "nosniff"
    assert home.headers["x-frame-options"] == "DENY"


def test_investigate_high_risk_posting_and_retrieve(tmp_path: Path) -> None:
    """End-to-end investigation persists and returns full structured evidence."""
    client = _make_test_client(tmp_path)

    payload = {
        "title": "Remote Data Entry Clerk",
        "company_name": "Global Apex Corp",
        "company_url": "https://globalapex.com",
        "recruiter_email": "hr.globalapex@gmail.com",
        "description": (
            "Earn $500/day with no experience needed! Contact HR on Telegram @apex_fast "
            "and pay $40 refundable registration fee to receive your starter kit."
        ),
        "enable_network_checks": False,
    }
    resp = client.post("/api/v1/investigate", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["verdict"]["risk_level"] == "CRITICAL RISK"
    assert data["verdict"]["risk_score"] >= 70
    categories = {item["category"] for item in data["suspicious_indicators"]}
    assert "UPFRONT_PAYMENT" in categories
    assert "OFF_PLATFORM_COMMUNICATION" in categories
    assert "EMAIL_DOMAIN_MISMATCH" in categories

    inv_id = data["investigation_id"]
    assert data["company_profile"] is not None
    assert data["company_profile"]["verification_status"] == "DOMAIN_MISMATCH"
    assert len(data["company_profile"]["registry_links"]) == 4

    fetched = client.get(f"/api/v1/investigations/{inv_id}")
    assert fetched.status_code == 200
    assert fetched.json()["investigation_id"] == inv_id
    assert fetched.json()["company_profile"]["name"] == "Global Apex Corp"

    listed = client.get("/api/v1/investigations")
    assert listed.status_code == 200
    assert len(listed.json()) == 1


def test_investigate_legitimate_posting_is_low_risk(tmp_path: Path) -> None:
    """Clean job description with matching corporate email should score LOW RISK."""
    client = _make_test_client(tmp_path)

    payload = {
        "title": "Software Engineer",
        "company_name": "Northstar Systems",
        "company_url": "https://northstarsystems.com",
        "recruiter_email": "careers@northstarsystems.com",
        "salary_text": "$110,000 - $130,000",
        "description": (
            "We are looking for a Software Engineer with 3 years of Python and PostgreSQL "
            "experience to join our backend platform team. Interviews consist of a technical "
            "screen and team panel via corporate video call."
        ),
        "enable_network_checks": False,
    }
    resp = client.post("/api/v1/investigate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"]["risk_level"] == "LOW RISK"
    assert data["verdict"]["risk_score"] == 0
    assert data["company_profile"] is not None
    assert data["company_profile"]["canonical_domain"] == "northstarsystems.com"
    assert len(data["company_profile"]["registry_links"]) == 4


def test_vercel_path_middleware_prefix_stripping(tmp_path: Path) -> None:
    """Vercel rewrites like /api/index or /api/index.py should resolve correctly."""
    client = _make_test_client(tmp_path)

    # Calling /api/index/health should strip prefix and reach /health
    resp1 = client.get("/api/index/health")
    assert resp1.status_code == 200
    assert resp1.json()["status"] == "ok"

    # Calling /api/index.py/health should also strip prefix and reach /health
    resp2 = client.get("/api/index.py/health")
    assert resp2.status_code == 200
    assert resp2.json()["status"] == "ok"

    # Calling /api/index should resolve to root /
    resp3 = client.get("/api/index")
    assert resp3.status_code == 200
    assert "JobTruth" in resp3.text

    # Calling with Vercel x-matched-path header should correctly route to /health
    resp4 = client.get("/api/index.py", headers={"x-matched-path": "/health"})
    assert resp4.status_code == 200
    assert resp4.json()["status"] == "ok"


