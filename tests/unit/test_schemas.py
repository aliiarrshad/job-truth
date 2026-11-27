"""Unit tests for Pydantic schemas and configuration settings."""

import pytest
from pydantic import ValidationError

from jobtruth.config import Settings
from jobtruth.core.logging import redact_sensitive_text
from jobtruth.schemas import InvestigationRequest


def test_request_requires_at_least_one_signal() -> None:
    """Empty payload should be rejected cleanly."""
    with pytest.raises(ValidationError):
        InvestigationRequest()


def test_request_accepts_job_url_only() -> None:
    """Link-only submission must be valid."""
    req = InvestigationRequest(job_url="https://example.com/careers/123")
    assert req.job_url == "https://example.com/careers/123"
    assert req.enable_network_checks is True


def test_request_rejects_invalid_email_and_crlf() -> None:
    """Emails with spaces, line breaks, or bad format must fail validation."""
    with pytest.raises(ValidationError):
        InvestigationRequest(recruiter_email="bad email@example.com")
    with pytest.raises(ValidationError):
        InvestigationRequest(recruiter_email="hr@example.com\nBcc:evil@test.com")
    with pytest.raises(ValidationError):
        InvestigationRequest(recruiter_email="not-an-email")


def test_settings_switches_relative_db_to_tmp_on_vercel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Relative db_path should adapt to /tmp when VERCEL=1."""
    monkeypatch.setenv("VERCEL", "1")
    settings = Settings(db_path="./jobtruth.db")
    assert settings.db_path == "/tmp/jobtruth.db"


def test_logging_redacts_emails_and_secrets() -> None:
    """Log redaction must mask email local-parts and token values."""
    raw = "Checking recruiter hr.recruiter@gmail.com with api_key=supersecret123"
    masked = redact_sensitive_text(raw)
    assert "hr.recruiter" not in masked
    assert "h***@gmail.com" in masked
    assert "supersecret123" not in masked
    assert "[REDACTED]" in masked
