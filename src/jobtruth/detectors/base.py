"""Base classes and shared pattern-matching helpers for detectors."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import re
from urllib.parse import urlparse

from jobtruth.schemas import ConfidenceLevel, EvidenceItem, FindingType, Severity


@dataclass(frozen=True)
class PatternRule:
    """Reusable declarative regex rule for deterministic detection."""

    category: str
    severity: Severity
    confidence: ConfidenceLevel
    title: str
    why_it_matters: str
    weight: float
    patterns: tuple[re.Pattern[str], ...]


@dataclass
class NormalizedPosting:
    """Normalized view of a job advertisement passed across all detectors."""

    title: str = ""
    company_name: str = ""
    description: str = ""
    salary_text: str = ""
    location: str = ""
    platform: str = ""
    job_url: str = ""
    company_url: str = ""
    recruiter_email: str = ""
    extracted_emails: list[str] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)

    @property
    def combined_text(self) -> str:
        """Return all descriptive text fields joined for pattern analysis."""
        parts = [
            self.title,
            self.company_name,
            self.salary_text,
            self.location,
            self.description,
        ]
        return "\n".join(part for part in parts if part).strip()

    @property
    def meaningful_char_count(self) -> int:
        """Count characters in core descriptive fields."""
        return len(self.description.strip()) + len(self.title.strip())


def extract_domain_from_url(url: str | None) -> str | None:
    """Extract normalized lowercase hostname (without www.) from a URL."""
    if not url:
        return None
    parsed = urlparse(url.strip())
    host = parsed.hostname
    if not host:
        return None
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host or None


def extract_domain_from_email(email: str | None) -> str | None:
    """Extract normalized domain part from an email address."""
    if not email or "@" not in email:
        return None
    return email.rsplit("@", maxsplit=1)[1].strip().lower() or None


def extract_snippet(text: str, match: re.Match[str], context_chars: int = 35) -> str:
    """Return a bounded snippet surrounding a regex match."""
    start = max(0, match.start() - context_chars)
    end = min(len(text), match.end() + context_chars)
    snippet = " ".join(text[start:end].split())
    if start > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."
    return snippet


def evaluate_pattern_rules(
    text: str,
    rules: tuple[PatternRule, ...],
    source: str,
) -> list[EvidenceItem]:
    """Run declarative PatternRules against text, emitting at most one finding per rule."""
    if not text:
        return []

    findings: list[EvidenceItem] = []
    for rule in rules:
        for pattern in rule.patterns:
            match = pattern.search(text)
            if match:
                findings.append(
                    EvidenceItem(
                        category=rule.category,
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        title=rule.title,
                        why_it_matters=rule.why_it_matters,
                        evidence=extract_snippet(text, match),
                        source=source,
                        weight=rule.weight,
                    )
                )
                break
    return findings


class BaseDetector(ABC):
    """Abstract interface implemented by every JobTruth fraud detector."""

    name: str = "BaseDetector"

    @abstractmethod
    def analyze(self, posting: NormalizedPosting) -> list[EvidenceItem]:
        """Inspect a normalized job posting and return evidence items."""
