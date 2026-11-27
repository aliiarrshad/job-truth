"""Unit tests for the explainable risk scoring engine and guardrails."""

from jobtruth.detectors.base import NormalizedPosting
from jobtruth.schemas import (
    ConfidenceLevel,
    DomainIntel,
    EvidenceItem,
    FindingType,
    RiskLevel,
    Severity,
)
from jobtruth.scoring.engine import (
    build_recommendations,
    domain_intel_to_evidence,
    score_investigation,
)


def test_sufficiency_gate_returns_insufficient_evidence_on_sparse_input() -> None:
    """Short input without identifiers must yield INSUFFICIENT EVIDENCE."""
    posting = NormalizedPosting(title="Job", description="Apply now")
    verdict = score_investigation(posting, [], [], [])
    assert verdict.risk_level == RiskLevel.INSUFFICIENT_EVIDENCE
    assert verdict.risk_score == 0
    assert verdict.confidence == ConfidenceLevel.LOW


def test_sufficiency_gate_for_blocked_walled_url_without_text() -> None:
    """A blocked URL with no description and no suspicious hits must not claim LOW RISK."""
    posting = NormalizedPosting(job_url="https://www.linkedin.com/jobs/view/123")
    verdict = score_investigation(
        posting,
        [],
        [],
        [],
        fetch_status="BLOCKED_BY_SITE",
    )
    assert verdict.risk_level == RiskLevel.INSUFFICIENT_EVIDENCE


def test_corroboration_guardrail_caps_single_non_severe_indicator() -> None:
    """A single LOW/MEDIUM indicator must not exceed MODERATE RISK."""
    posting = NormalizedPosting(
        title="Local Shop Cashier",
        description="Full-time cashier needed for our downtown retail store. Paid weekly.",
        recruiter_email="shop@gmail.com",
    )
    single_medium = EvidenceItem(
        category="FREE_WEBMAIL_RECRUITER",
        finding_type=FindingType.SUSPICIOUS_INDICATOR,
        severity=Severity.MEDIUM,
        confidence=ConfidenceLevel.MEDIUM,
        title="Free webmail used",
        why_it_matters="Small shops may use Gmail.",
        source="IdentityDetector",
        weight=48.0,  # Even with high synthetic weight, single non-severe caps at 44
    )
    verdict = score_investigation(posting, [single_medium], [], [])
    assert verdict.risk_level == RiskLevel.MODERATE_RISK
    assert verdict.risk_score == 44


def test_domain_intel_to_evidence_handles_new_vs_established_domains() -> None:
    """Domain age < 30 days flags suspicious; >= 365 days records verified fact."""
    new_intel = DomainIntel(
        domain="fresh-scam.com",
        has_mx=False,
        has_spf=False,
        registered_at="2026-11-20T00:00:00Z",
        domain_age_days=7,
        status="VERIFIED",
    )
    items_new = domain_intel_to_evidence([new_intel])
    assert any(i.category == "NEWLY_REGISTERED_DOMAIN" for i in items_new)
    assert any(i.category == "DOMAIN_NO_MX" for i in items_new)

    old_intel = DomainIntel(
        domain="established.com",
        has_mx=True,
        has_spf=True,
        registered_at="2015-01-01T00:00:00Z",
        domain_age_days=4000,
        registrar="Example Registrar",
        status="VERIFIED",
    )
    items_old = domain_intel_to_evidence([old_intel])
    assert all(i.finding_type == FindingType.VERIFIED_FACT for i in items_old)


def test_pakistan_recommendation_includes_secp_guidance() -> None:
    """Pakistan-related job text triggers SECP eZfile manual verification guidance."""
    posting = NormalizedPosting(
        title="Accountant",
        company_name="Karachi Trading Pvt Ltd",
        description="Monthly salary PKR 90,000 in Karachi, Pakistan.",
    )
    recs = build_recommendations(posting, RiskLevel.LOW_RISK, [], "NOT_REQUESTED")
    assert any("SECP" in rec for rec in recs)
