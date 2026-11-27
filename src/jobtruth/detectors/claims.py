"""Detects unrealistic salary promises, urgency tactics, and contradictory claims."""

import re

from jobtruth.detectors.base import (
    BaseDetector,
    NormalizedPosting,
    PatternRule,
    evaluate_pattern_rules,
)
from jobtruth.schemas import ConfidenceLevel, EvidenceItem, FindingType, Severity

_CLAIMS_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        category="UNREALISTIC_COMPENSATION",
        severity=Severity.MEDIUM,
        confidence=ConfidenceLevel.MEDIUM,
        title="Unusually high pay paired with 'no experience' or 'easy money' wording",
        why_it_matters=(
            "High compensation is not suspicious on its own, but promising high daily/weekly "
            "earnings for zero experience or simple clicking/typing tasks is a common scam hook."
        ),
        weight=15.0,
        patterns=(
            re.compile(
                r"\b(?:no\s+experience\s+(?:needed|required)|earn\s+(?:money\s+)?fast|"
                r"easy\s+money|guaranteed\s+income|simple\s+(?:copy\s+paste|typing|clicking))\b"
                r".{0,60}(?:\$?\d{3,5}\s*/?\s*(?:day|week|hr|hour)|daily\s+pay(?:out)?)",
                re.IGNORECASE | re.DOTALL,
            ),
            re.compile(
                r"(?:\$\s*\d{3,5}\s*(?:per\s+|/\s*)(?:day|week)|"
                r"daily\s+(?:payout|salary|earnings)\s+of\s+\$?\d{2,4}).{0,60}"
                r"\b(?:no\s+experience|anyone\s+can\s+do|from\s+your\s+phone)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
    ),
    PatternRule(
        category="PRESSURE_TACTICS",
        severity=Severity.LOW,
        confidence=ConfidenceLevel.MEDIUM,
        title="Artificial urgency or immediate-hire pressure detected",
        why_it_matters=(
            "Scammers push candidates to act quickly before verifying the employer."
        ),
        weight=8.0,
        patterns=(
            re.compile(
                r"\b(?:urgent\s+immediate\s+hire|hire\s+today|only\s+\d+\s+slots?\s+left|"
                r"respond\s+within\s+\d+\s+hours?|no\s+interview\s+required)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    PatternRule(
        category="SUSPICIOUS_INTERNSHIP",
        severity=Severity.MEDIUM,
        confidence=ConfidenceLevel.HIGH,
        title="Internship appears to require payment or training fee",
        why_it_matters=(
            "Genuine internships may be paid or unpaid, but legitimate employers do not "
            "charge interns for onboarding, training, or completion certificates."
        ),
        weight=20.0,
        patterns=(
            re.compile(
                r"\bintern(?:ship)?\b.{0,80}\b(?:pay|fee|charges?|deposit|registration\s+cost)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
    ),
)

_ENTRY_ROLE_RE = re.compile(r"\b(?:intern|internship|junior|entry[- ]level|fresher)\b", re.I)
_HIGH_YEARS_RE = re.compile(r"\b([7-9]|[1-9]\d)\+?\s+years?\s+(?:of\s+)?experience\b", re.I)


class ClaimsQualityDetector(BaseDetector):
    """Detects compensation/experience inconsistencies and manipulation language."""

    name = "ClaimsQualityDetector"

    def analyze(self, posting: NormalizedPosting) -> list[EvidenceItem]:
        text = posting.combined_text
        findings = evaluate_pattern_rules(text=text, rules=_CLAIMS_RULES, source=self.name)

        if posting.title and _ENTRY_ROLE_RE.search(posting.title):
            years_match = _HIGH_YEARS_RE.search(posting.description)
            if years_match:
                findings.append(
                    EvidenceItem(
                        category="INCONSISTENT_REQUIREMENTS",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.LOW,
                        confidence=ConfidenceLevel.MEDIUM,
                        title="Title indicates entry-level/intern role but description demands senior years",
                        why_it_matters=(
                            "Contradictory seniority claims often point to copy-pasted or "
                            "misleading job templates."
                        ),
                        evidence=f"Title '{posting.title}' vs '{years_match.group(0)}'",
                        source=self.name,
                        weight=8.0,
                    )
                )

        return findings
