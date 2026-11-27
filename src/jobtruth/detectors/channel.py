"""Detects suspicious off-platform communication channels and upfront PII requests."""

import re

from jobtruth.detectors.base import (
    BaseDetector,
    NormalizedPosting,
    PatternRule,
    evaluate_pattern_rules,
)
from jobtruth.schemas import ConfidenceLevel, EvidenceItem, FindingType, Severity

_SHORTENER_DOMAINS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "rb.gy",
    "cutt.ly",
    "is.gd",
)

_CHANNEL_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        category="OFF_PLATFORM_COMMUNICATION",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.HIGH,
        title="Off-platform messaging app requested for recruitment (Telegram/WhatsApp/Signal)",
        why_it_matters=(
            "Scammers frequently move candidates off established job boards onto "
            "Telegram, WhatsApp, or Signal to avoid platform moderation and run text-only interviews."
        ),
        weight=25.0,
        patterns=(
            re.compile(
                r"\b(?:contact|message|interview|reach|apply|text|dm|add)\b.{0,45}\b"
                r"(?:telegram|whatsapp|signal)\b",
                re.IGNORECASE | re.DOTALL,
            ),
            re.compile(
                r"(?:https?://)?(?:t\.me|wa\.me)/[A-Za-z0-9_+-]+",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:telegram|whatsapp)\s*(?:id|handle|number|group)?\s*[:@-]\s*[A-Za-z0-9_+.-]{3,}",
                re.IGNORECASE,
            ),
        ),
    ),
    PatternRule(
        category="SENSITIVE_PII_REQUEST",
        severity=Severity.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title="Upfront request for sensitive banking or national ID information",
        why_it_matters=(
            "Legitimate employers collect tax IDs, bank account numbers, and passport/CNIC "
            "copies only after a verified offer—never during initial application."
        ),
        weight=40.0,
        patterns=(
            re.compile(
                r"\b(?:send|provide|submit|upload|share|enter)\b.{0,45}\b"
                r"(?:bank\s+account|iban|routing\s+number|credit\s+card|atm\s+pin|"
                r"social\s+security|ssn|cnic\s+copy|passport\s+scan)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
    ),
)


class ChannelDetector(BaseDetector):
    """Detects high-risk communication redirects, shortlinks, and PII harvesting."""

    name = "ChannelDetector"

    def analyze(self, posting: NormalizedPosting) -> list[EvidenceItem]:
        text = posting.combined_text
        findings = evaluate_pattern_rules(text=text, rules=_CHANNEL_RULES, source=self.name)

        links_to_check = [*posting.external_links]
        if posting.job_url:
            links_to_check.append(posting.job_url)

        joined_links = " ".join(links_to_check).lower()
        for shortener in _SHORTENER_DOMAINS:
            if shortener in joined_links or shortener in text.lower():
                findings.append(
                    EvidenceItem(
                        category="SUSPICIOUS_APPLICATION_LINK",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.MEDIUM,
                        confidence=ConfidenceLevel.MEDIUM,
                        title="URL shortener detected in job or application links",
                        why_it_matters=(
                            "Shortened links obscure the final destination domain, making it "
                            "harder to verify whether the application leads to a legitimate employer."
                        ),
                        evidence=f"Detected link shortener domain: {shortener}",
                        source=self.name,
                        weight=12.0,
                    )
                )
                break

        return findings
