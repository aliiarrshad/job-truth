"""Unit tests for deterministic fraud detectors and false-positive guardrails."""

from jobtruth.detectors.base import NormalizedPosting
from jobtruth.detectors.channel import ChannelDetector
from jobtruth.detectors.claims import ClaimsQualityDetector
from jobtruth.detectors.financial import FinancialScamDetector
from jobtruth.detectors.identity import IdentityDetector


def test_financial_detector_flags_upfront_fee_and_fake_check() -> None:
    """FinancialScamDetector catches fee requests and equipment fake-check traps."""
    detector = FinancialScamDetector()
    posting = NormalizedPosting(
        title="Remote Assistant",
        description=(
            "You must pay $40 refundable registration fee to start. "
            "We will also send you a check to buy laptop equipment from our preferred vendor."
        ),
    )
    items = detector.analyze(posting)
    categories = {item.category for item in items}
    assert "UPFRONT_PAYMENT" in categories
    assert "FAKE_CHECK_TRAP" in categories


def test_financial_detector_ignores_legitimate_salary_mention() -> None:
    """Normal salaried job descriptions must not trigger financial scam rules."""
    detector = FinancialScamDetector()
    posting = NormalizedPosting(
        title="Backend Engineer",
        description=(
            "Competitive annual salary of $120,000 plus health insurance and paid time off. "
            "Company provides a MacBook Pro on day one."
        ),
    )
    assert detector.analyze(posting) == []


def test_channel_detector_flags_telegram_and_pii_requests() -> None:
    """ChannelDetector catches Telegram/WhatsApp interviews and bank/ID requests."""
    detector = ChannelDetector()
    posting = NormalizedPosting(
        title="Customer Support",
        description=(
            "Message our hiring manager on Telegram @hr_fast_apply for an instant interview. "
            "Please upload your CNIC copy and bank account IBAN to register."
        ),
    )
    items = detector.analyze(posting)
    categories = {item.category for item in items}
    assert "OFF_PLATFORM_COMMUNICATION" in categories
    assert "SENSITIVE_PII_REQUEST" in categories


def test_claims_detector_flags_unrealistic_easy_money_and_contradiction() -> None:
    """ClaimsQualityDetector flags 'no experience $500/day' and intern seniority mismatches."""
    detector = ClaimsQualityDetector()
    posting = NormalizedPosting(
        title="Summer Software Engineering Intern",
        description=(
            "No experience needed, earn $500/day with simple typing! "
            "Urgent immediate hire. Candidates must have 8+ years of experience in Python."
        ),
    )
    items = detector.analyze(posting)
    categories = {item.category for item in items}
    assert "UNREALISTIC_COMPENSATION" in categories
    assert "PRESSURE_TACTICS" in categories
    assert "INCONSISTENT_REQUIREMENTS" in categories


def test_identity_detector_flags_webmail_mismatch_and_disposable_email() -> None:
    """IdentityDetector distinguishes free webmail mismatch vs disposable emails."""
    detector = IdentityDetector()

    mismatch_posting = NormalizedPosting(
        company_url="https://acme-corp.com",
        recruiter_email="careers.acme@gmail.com",
    )
    mismatch_items = detector.analyze(mismatch_posting)
    assert any(i.category == "EMAIL_DOMAIN_MISMATCH" for i in mismatch_items)

    disposable_posting = NormalizedPosting(
        recruiter_email="recruiter@mailinator.com",
    )
    disposable_items = detector.analyze(disposable_posting)
    assert any(i.category == "DISPOSABLE_EMAIL" for i in disposable_items)

    clean_posting = NormalizedPosting(
        company_url="https://www.acme-corp.com/careers",
        recruiter_email="talent@acme-corp.com",
    )
    assert detector.analyze(clean_posting) == []
