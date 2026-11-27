"""Explainable multi-factor risk scoring engine."""

from jobtruth.detectors.base import NormalizedPosting
from jobtruth.schemas import (
    ConfidenceLevel,
    DomainIntel,
    EvidenceItem,
    FindingType,
    RiskLevel,
    Severity,
    Verdict,
)

_HIGH_OR_CRITICAL = frozenset({Severity.HIGH, Severity.CRITICAL})
_PK_HINTS = ("pakistan", "rozee", "karachi", "lahore", "islamabad", "pkr", "rs.", "cnic", ".pk")


def domain_intel_to_evidence(intel_list: list[DomainIntel]) -> list[EvidenceItem]:
    """Convert DomainIntel findings into structured EvidenceItems."""
    items: list[EvidenceItem] = []
    for intel in intel_list:
        if intel.has_mx is True:
            spf_note = " and SPF email policy" if intel.has_spf else ""
            items.append(
                EvidenceItem(
                    category="DOMAIN_DNS_MX",
                    finding_type=FindingType.VERIFIED_FACT,
                    severity=Severity.INFO,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Domain '{intel.domain}' has active mail servers (MX){spf_note}",
                    why_it_matters="Active MX records confirm the domain is configured to receive email.",
                    evidence=f"MX=True, SPF={intel.has_spf}",
                    source="DNSVerifier",
                    weight=0.0,
                )
            )
        elif intel.has_mx is False:
            items.append(
                EvidenceItem(
                    category="DOMAIN_NO_MX",
                    finding_type=FindingType.SUSPICIOUS_INDICATOR,
                    severity=Severity.LOW,
                    confidence=ConfidenceLevel.MEDIUM,
                    title=f"Domain '{intel.domain}' has no MX mail records",
                    why_it_matters=(
                        "A claimed company or email domain without MX records cannot receive replies."
                    ),
                    evidence=f"MX=False for {intel.domain}",
                    source="DNSVerifier",
                    weight=6.0,
                )
            )

        if intel.domain_age_days is not None:
            if intel.domain_age_days < 30:
                items.append(
                    EvidenceItem(
                        category="NEWLY_REGISTERED_DOMAIN",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.HIGH,
                        confidence=ConfidenceLevel.HIGH,
                        title=f"Domain '{intel.domain}' was registered very recently ({intel.domain_age_days} days ago)",
                        why_it_matters=(
                            "Scam and impersonation sites are frequently spun up days before "
                            "running recruitment campaigns."
                        ),
                        evidence=f"Registered: {intel.registered_at} ({intel.domain_age_days} days old)",
                        source="RDAPVerifier",
                        weight=25.0,
                    )
                )
            elif intel.domain_age_days < 90:
                items.append(
                    EvidenceItem(
                        category="RECENT_DOMAIN",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.MEDIUM,
                        confidence=ConfidenceLevel.MEDIUM,
                        title=f"Domain '{intel.domain}' is relatively new ({intel.domain_age_days} days old)",
                        why_it_matters=(
                            "New domains can belong to legitimate startups, so verify registration "
                            "details alongside other signals."
                        ),
                        evidence=f"Registered: {intel.registered_at} ({intel.domain_age_days} days old)",
                        source="RDAPVerifier",
                        weight=12.0,
                    )
                )
            elif intel.domain_age_days >= 365:
                years = intel.domain_age_days // 365
                items.append(
                    EvidenceItem(
                        category="ESTABLISHED_DOMAIN",
                        finding_type=FindingType.VERIFIED_FACT,
                        severity=Severity.INFO,
                        confidence=ConfidenceLevel.HIGH,
                        title=f"Domain '{intel.domain}' has been registered for ~{years}+ year(s)",
                        why_it_matters="Older domains reduce the likelihood of a throwaway scam site.",
                        evidence=f"Registered: {intel.registered_at} (Registrar: {intel.registrar or 'unknown'})",
                        source="RDAPVerifier",
                        weight=0.0,
                    )
                )
        elif intel.status == "UNVERIFIED":
            items.append(
                EvidenceItem(
                    category="DOMAIN_WHOIS_UNVERIFIED",
                    finding_type=FindingType.UNVERIFIED_CLAIM,
                    severity=Severity.INFO,
                    confidence=ConfidenceLevel.LOW,
                    title=f"Registration age for '{intel.domain}' could not be confirmed",
                    why_it_matters=(
                        "Some ccTLDs or rate-limited RDAP servers do not expose registration dates. "
                        "An unverified lookup does not prove fraud."
                    ),
                    evidence=f"Status={intel.status}",
                    source="RDAPVerifier",
                    weight=0.0,
                )
            )
    return items


def build_missing_info(posting: NormalizedPosting, fetch_status: str) -> list[str]:
    """Identify important missing details that affect investigation certainty."""
    missing: list[str] = []
    if len(posting.description.strip()) < 30:
        if fetch_status in {"BLOCKED_BY_SITE", "DISALLOWED_BY_ROBOTS", "UNREACHABLE"}:
            missing.append("Full job description text (target site blocked automated reading).")
        else:
            missing.append("Detailed job description text.")
    if not posting.company_name:
        missing.append("Company name.")
    if not posting.company_url:
        missing.append("Official company website URL.")
    if not posting.recruiter_email and not posting.extracted_emails:
        missing.append("Recruiter or HR contact email address.")
    if not posting.salary_text:
        missing.append("Explicit salary range.")
    return missing


def build_recommendations(
    posting: NormalizedPosting,
    risk_level: RiskLevel,
    suspicious: list[EvidenceItem],
    fetch_status: str,
) -> list[str]:
    """Generate practical, user-facing safety recommendations."""
    recs: list[str] = []
    categories = {item.category for item in suspicious}

    if fetch_status in {"BLOCKED_BY_SITE", "DISALLOWED_BY_ROBOTS"} and len(posting.description.strip()) < 30:
        recs.append(
            "Copy and paste the job description text manually into JobTruth to complete the content scan."
        )

    if {"UPFRONT_PAYMENT", "FAKE_CHECK_TRAP", "UNSAFE_PAYMENT_METHOD", "TASK_SCAM"} & categories:
        recs.append(
            "Do not pay any registration, training, equipment, or verification fee, and do not deposit checks to buy supplies."
        )

    if "SENSITIVE_PII_REQUEST" in categories:
        recs.append(
            "Do not share bank account numbers, CNIC/SSN copies, or passport scans prior to a verified formal offer."
        )

    if "OFF_PLATFORM_COMMUNICATION" in categories:
        recs.append(
            "Be cautious of interviews conducted exclusively over Telegram, WhatsApp, or Signal without a verified corporate email."
        )

    if posting.company_name:
        recs.append(
            f"Check '{posting.company_name}' directly via its official website careers page rather than relying on third-party links."
        )

    combined_lower = (
        f"{posting.combined_text} {posting.job_url} {posting.platform}".lower()
    )
    if any(hint in combined_lower for hint in _PK_HINTS):
        recs.append(
            "For Pakistan-registered employers, verify corporate status manually on the official SECP eZfile portal (eservices.secp.gov.pk)."
        )

    if risk_level == RiskLevel.LOW_RISK and not recs:
        recs.append(
            "No major scam indicators appeared, but always confirm recruiter identity via an official corporate email before sharing sensitive documents."
        )

    return recs


def score_investigation(
    posting: NormalizedPosting,
    evidence_items: list[EvidenceItem],
    verified_facts: list[EvidenceItem],
    unverified_claims: list[EvidenceItem],
    fetch_status: str = "NOT_REQUESTED",
) -> Verdict:
    """Compute explainable RiskLevel, numeric score (0-100), confidence, and summary."""
    suspicious = [
        item for item in evidence_items if item.finding_type == FindingType.SUSPICIOUS_INDICATOR
    ]

    # Deduplicate by category keeping highest weight so repeated phrasing doesn't stack unfairly
    category_max: dict[str, EvidenceItem] = {}
    for item in suspicious:
        existing = category_max.get(item.category)
        if existing is None or item.weight > existing.weight:
            category_max[item.category] = item

    unique_suspicious = list(category_max.values())

    # Sufficiency Gate: do not guess when there is almost nothing to inspect
    has_any_url_or_email = bool(
        posting.job_url or posting.company_url or posting.recruiter_email or posting.extracted_emails
    )
    if posting.meaningful_char_count < 30 and not has_any_url_or_email:
        return Verdict(
            risk_level=RiskLevel.INSUFFICIENT_EVIDENCE,
            risk_score=0,
            confidence=ConfidenceLevel.LOW,
            summary=(
                "Insufficient information provided to investigate fairly. "
                "Add a job description, company website, or recruiter email."
            ),
        )

    if (
        len(posting.description.strip()) < 30
        and fetch_status in {"BLOCKED_BY_SITE", "DISALLOWED_BY_ROBOTS", "UNREACHABLE"}
        and not unique_suspicious
    ):
        return Verdict(
            risk_level=RiskLevel.INSUFFICIENT_EVIDENCE,
            risk_score=0,
            confidence=ConfidenceLevel.LOW,
            summary=(
                "The target link blocked automated reading and no text description was provided. "
                "Paste the job description text to complete the investigation."
            ),
        )

    raw_score = sum(item.weight for item in unique_suspicious)
    score = int(min(100, round(raw_score)))

    # Corroboration guardrail: a single non-severe indicator cannot push past MODERATE RISK
    has_severe = any(item.severity in _HIGH_OR_CRITICAL for item in unique_suspicious)
    if len(unique_suspicious) <= 1 and not has_severe and score >= 45:
        score = 44

    if score >= 70:
        risk_level = RiskLevel.CRITICAL_RISK
    elif score >= 45:
        risk_level = RiskLevel.HIGH_RISK
    elif score >= 20:
        risk_level = RiskLevel.MODERATE_RISK
    else:
        risk_level = RiskLevel.LOW_RISK

    # Confidence reflects signal breadth rather than risk severity
    has_verified_infra = len(verified_facts) > 0
    has_tier1_match = any(item.severity == Severity.CRITICAL for item in unique_suspicious)
    if (len(posting.description.strip()) >= 120 and (has_verified_infra or has_any_url_or_email)) or has_tier1_match:
        confidence = ConfidenceLevel.HIGH
    elif len(posting.description.strip()) >= 60 or has_any_url_or_email:
        confidence = ConfidenceLevel.MEDIUM
    else:
        confidence = ConfidenceLevel.LOW

    if unique_suspicious:
        top_titles = "; ".join(item.title for item in sorted(unique_suspicious, key=lambda x: x.weight, reverse=True)[:3])
        summary = (
            f"Classified as {risk_level.value} (score {score}/100) based on "
            f"{len(unique_suspicious)} independent indicator(s): {top_titles}."
        )
    elif unverified_claims and not verified_facts:
        summary = (
            f"Classified as {risk_level.value} (score {score}/100). "
            "No direct scam patterns were found in the supplied text, though employer identity remains unverified."
        )
    else:
        summary = (
            f"Classified as {risk_level.value} (score {score}/100). "
            "No common recruitment scam indicators were detected in the provided details."
        )

    return Verdict(
        risk_level=risk_level,
        risk_score=score,
        confidence=confidence,
        summary=summary,
    )
