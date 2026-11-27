"""API-level security and input validation tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from jobtruth.config import Settings
from jobtruth.main import create_app


def _make_client(tmp_path: Path) -> TestClient:
    settings = Settings(
        db_path=str(tmp_path / "sec.db"),
        enable_network=True,
    )
    return TestClient(create_app(custom_settings=settings))


def test_api_rejects_empty_and_oversized_payloads(tmp_path: Path) -> None:
    """Empty payloads and descriptions exceeding 50,000 chars return 422 JSON envelope."""
    client = _make_client(tmp_path)

    empty_resp = client.post("/api/v1/investigate", json={})
    assert empty_resp.status_code == 422
    assert empty_resp.json()["error"]["code"] == "VALIDATION_ERROR"

    huge_resp = client.post(
        "/api/v1/investigate",
        json={"description": "A" * 50001},
    )
    assert huge_resp.status_code == 422


def test_api_blocks_ssrf_url_without_crashing(tmp_path: Path) -> None:
    """Submitting a localhost or metadata URL must be safely blocked by SSRF guard."""
    client = _make_client(tmp_path)

    resp = client.post(
        "/api/v1/investigate",
        json={"job_url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["extracted_details"]["fetch_status"] == "BLOCKED_UNSAFE_URL"


def test_api_handles_xss_payload_safely_in_json_output(tmp_path: Path) -> None:
    """XSS script tags in job fields do not execute and return structured JSON."""
    client = _make_client(tmp_path)
    xss_desc = "<script>alert('xss')</script> Pay $50 registration fee to apply."
    resp = client.post(
        "/api/v1/investigate",
        json={
            "title": "<img src=x onerror=alert(1)>",
            "description": xss_desc,
            "enable_network_checks": False,
        },
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
