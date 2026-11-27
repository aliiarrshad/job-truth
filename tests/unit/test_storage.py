"""Unit tests for SQLite initialization and repository operations."""

from datetime import datetime, timezone
from pathlib import Path
import uuid

from jobtruth.schemas import (
    ConfidenceLevel,
    DomainIntel,
    EvidenceItem,
    ExtractedJobDetails,
    FindingType,
    InvestigationResponse,
    RiskLevel,
    Severity,
    Verdict,
)
from jobtruth.storage.db import init_db
from jobtruth.storage.repo import InvestigationRepository


def _build_sample_report(investigation_id: str | None = None) -> InvestigationResponse:
    return InvestigationResponse(
        investigation_id=investigation_id or str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc),
        verdict=Verdict(
            risk_level=RiskLevel.HIGH_RISK,
            risk_score=65,
            confidence=ConfidenceLevel.HIGH,
            summary="Upfront fee request detected.",
        ),
        extracted_details=ExtractedJobDetails(
            job_url="https://careers.example.com/1",
            title="Software Intern",
            company_name="Example Corp",
            platform="LinkedIn",
            company_domain="example.com",
            recruiter_domain="gmail.com",
        ),
        suspicious_indicators=[
            EvidenceItem(
                category="UPFRONT_PAYMENT",
                finding_type=FindingType.SUSPICIOUS_INDICATOR,
                severity=Severity.CRITICAL,
                confidence=ConfidenceLevel.HIGH,
                title="Upfront fee request",
                why_it_matters="Employers do not charge fees.",
                evidence="pay $30 registration fee",
                source="FinancialScamDetector",
                weight=45.0,
            )
        ],
    )


def test_save_get_and_list_investigations(tmp_path: Path) -> None:
    """Repository should persist, retrieve, and list reports safely."""
    db_file = str(tmp_path / "test.db")
    init_db(db_file)
    repo = InvestigationRepository(db_file)
    assert repo.check_health() is True

    report = _build_sample_report()
    repo.save_investigation(report)

    loaded = repo.get_investigation(report.investigation_id)
    assert loaded is not None
    assert loaded.investigation_id == report.investigation_id
    assert loaded.verdict.risk_level == RiskLevel.HIGH_RISK
    assert len(loaded.suspicious_indicators) == 1

    summaries = repo.list_investigations(limit=10, offset=0)
    assert len(summaries) == 1
    assert summaries[0].title == "Software Intern"


def test_get_missing_investigation_returns_none(tmp_path: Path) -> None:
    """Missing ID or SQL injection attempt should safely return None."""
    db_file = str(tmp_path / "test.db")
    init_db(db_file)
    repo = InvestigationRepository(db_file)

    assert repo.get_investigation("nonexistent-id") is None
    assert repo.get_investigation("' OR '1'='1") is None


def test_domain_cache_roundtrip(tmp_path: Path) -> None:
    """Domain intelligence should cache and retrieve cleanly."""
    db_file = str(tmp_path / "test.db")
    init_db(db_file)
    repo = InvestigationRepository(db_file)

    intel = DomainIntel(
        domain="example.com",
        has_mx=True,
        has_spf=True,
        registered_at="1995-08-14T04:00:00Z",
        domain_age_days=10000,
        registrar="RESERVED-Internet Assigned Numbers Authority",
        status="VERIFIED",
    )
    repo.upsert_domain_cache(intel)

    cached = repo.get_cached_domain("EXAMPLE.COM", ttl_hours=24)
    assert cached is not None
    assert cached.from_cache is True
    assert cached.has_mx is True
    assert cached.domain_age_days == 10000
