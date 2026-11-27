"""Detects recruiter email anomalies, disposable domains, and domain mismatches."""

from jobtruth.detectors.base import (
    BaseDetector,
    NormalizedPosting,
    extract_domain_from_email,
    extract_domain_from_url,
)
from jobtruth.schemas import ConfidenceLevel, EvidenceItem, FindingType, Severity

_FREE_WEBMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "ymail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "aol.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "zoho.com",
        "mail.com",
    }
)

_DISPOSABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "tempmail.com",
        "temp-mail.org",
        "10minutemail.com",
        "yopmail.com",
        "trashmail.com",
        "sharklasers.com",
        "getnada.com",
    }
)

_HIGH_ABUSE_TLDS: tuple[str, ...] = (".xyz", ".top", ".click", ".tk", ".ml", ".buzz", ".gq")


def _registrable_root(domain: str) -> str:
    """Return a best-effort base domain (last two labels, e.g. sub.acme.com -> acme.com)."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) <= 2:
        return domain.lower()
    return ".".join(parts[-2:])


class IdentityDetector(BaseDetector):
    """Analyzes consistency between recruiter emails, company URLs, and job URLs."""

    name = "IdentityDetector"

    def analyze(self, posting: NormalizedPosting) -> list[EvidenceItem]:
        findings: list[EvidenceItem] = []

        company_domain = extract_domain_from_url(posting.company_url)
        job_domain = extract_domain_from_url(posting.job_url)

        emails_to_check: list[str] = []
        if posting.recruiter_email:
            emails_to_check.append(posting.recruiter_email)
        for email in posting.extracted_emails:
            if email not in emails_to_check:
                emails_to_check.append(email)

        checked_domains: set[str] = set()
        for email in emails_to_check:
            email_domain = extract_domain_from_email(email)
            if not email_domain or email_domain in checked_domains:
                continue
            checked_domains.add(email_domain)

            if email_domain in _DISPOSABLE_DOMAINS:
                findings.append(
                    EvidenceItem(
                        category="DISPOSABLE_EMAIL",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.HIGH,
                        confidence=ConfidenceLevel.HIGH,
                        title="Disposable temporary email domain used for recruitment",
                        why_it_matters=(
                            "Legitimate employers do not recruit using throwaway inbox providers."
                        ),
                        evidence=f"Contact email uses disposable domain '{email_domain}'",
                        source=self.name,
                        weight=30.0,
                    )
                )
            elif email_domain in _FREE_WEBMAIL_DOMAINS:
                if company_domain:
                    findings.append(
                        EvidenceItem(
                            category="EMAIL_DOMAIN_MISMATCH",
                            finding_type=FindingType.SUSPICIOUS_INDICATOR,
                            severity=Severity.HIGH,
                            confidence=ConfidenceLevel.HIGH,
                            title="Free webmail used instead of claimed company domain",
                            why_it_matters=(
                                "Recruiting through a free personal email while claiming to represent "
                                "a company with an official website is a frequent impersonation signal."
                            ),
                            evidence=f"Email domain '{email_domain}' vs company domain '{company_domain}'",
                            source=self.name,
                            weight=20.0,
                        )
                    )
                else:
                    findings.append(
                        EvidenceItem(
                            category="FREE_WEBMAIL_RECRUITER",
                            finding_type=FindingType.SUSPICIOUS_INDICATOR,
                            severity=Severity.MEDIUM,
                            confidence=ConfidenceLevel.MEDIUM,
                            title="Recruiter uses a free webmail address",
                            why_it_matters=(
                                "Small local businesses sometimes use free webmail, but it cannot "
                                "prove corporate identity on its own."
                            ),
                            evidence=f"Email domain '{email_domain}'",
                            source=self.name,
                            weight=10.0,
                        )
                    )
            elif company_domain and _registrable_root(email_domain) != _registrable_root(
                company_domain
            ):
                findings.append(
                    EvidenceItem(
                        category="DOMAIN_IMPERSONATION",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.HIGH,
                        confidence=ConfidenceLevel.MEDIUM,
                        title="Recruiter email domain does not match claimed company website",
                        why_it_matters=(
                            "Fraudsters often register lookalike domains (such as company-careers.com) "
                            "to impersonate well-known employers."
                        ),
                        evidence=f"Email domain '{email_domain}' vs company domain '{company_domain}'",
                        source=self.name,
                        weight=22.0,
                    )
                )

        for domain in filter(None, {company_domain, job_domain}):
            if domain.endswith(_HIGH_ABUSE_TLDS):
                findings.append(
                    EvidenceItem(
                        category="HIGH_ABUSE_TLD",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.LOW,
                        confidence=ConfidenceLevel.LOW,
                        title="Domain uses a TLD commonly abused in disposable scam sites",
                        why_it_matters=(
                            "Certain low-cost TLDs see elevated phishing and disposable-site abuse, "
                            "though legitimate organizations occasionally use them too."
                        ),
                        evidence=f"Domain '{domain}'",
                        source=self.name,
                        weight=8.0,
                    )
                )
                break

        return findings
