"""Detects upfront fee requests, fake check traps, crypto demands, and task scams."""

import re

from jobtruth.detectors.base import (
    BaseDetector,
    NormalizedPosting,
    PatternRule,
    evaluate_pattern_rules,
)
from jobtruth.schemas import ConfidenceLevel, EvidenceItem, Severity

_FINANCIAL_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        category="UPFRONT_PAYMENT",
        severity=Severity.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title="Upfront fee or payment demand detected",
        why_it_matters=(
            "Legitimate employers never ask candidates to pay registration, training, "
            "background check, visa slot, or refundable software setup fees."
        ),
        weight=45.0,
        patterns=(
            re.compile(
                r"\b(?:pay|deposit|send|transfer|fee|charge)\b.{0,40}\b"
                r"(?:registration|processing|application|training|onboarding|"
                r"background\s+check|security\s+deposit|refundable|visa\s+slot|"
                r"software\s+setup|certificate)\s*(?:fee|deposit|charge|cost)?\b",
                re.IGNORECASE | re.DOTALL,
            ),
            re.compile(
                r"\b(?:refundable|mandatory|small)\s+(?:fee|deposit)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    PatternRule(
        category="FAKE_CHECK_TRAP",
        severity=Severity.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title="Potential fake check / equipment reimbursement trap",
        why_it_matters=(
            "Sending a check for candidates to buy laptops or office supplies from a "
            "designated vendor is a classic fake-check scam; the check bounces after funds are sent."
        ),
        weight=45.0,
        patterns=(
            re.compile(
                r"\b(?:send|mail|email)\s+(?:you\s+)?a\s+check\b.{0,60}\b"
                r"(?:equipment|laptop|supplies|vendor|software)\b",
                re.IGNORECASE | re.DOTALL,
            ),
            re.compile(
                r"\bpurchase\s+(?:home\s+office\s+)?equipment\s+from\s+our\s+"
                r"(?:accredited|designated|preferred)\s+vendor\b",
                re.IGNORECASE,
            ),
        ),
    ),
    PatternRule(
        category="UNSAFE_PAYMENT_METHOD",
        severity=Severity.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title="High-risk payment method requested (crypto, gift cards, or wire)",
        why_it_matters=(
            "Requests involving cryptocurrency wallets, gift cards, or wire transfers "
            "are irreversible and strongly associated with employment fraud."
        ),
        weight=40.0,
        patterns=(
            re.compile(
                r"\b(?:gift\s*card|itunes\s*card|steam\s*card|western\s*union|moneygram)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:deposit|pay|send|recharge|top\s*up)\b.{0,40}\b"
                r"(?:usdt|bitcoin|btc|crypto(?:currency)?|wallet\s+address)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
    ),
    PatternRule(
        category="TASK_SCAM",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.HIGH,
        title="Gamified 'task optimization' or pay-to-withdraw wording detected",
        why_it_matters=(
            "Scam operations lure targets into rating apps or products, then demand "
            "deposits to clear a 'negative balance' or unlock fake commissions."
        ),
        weight=35.0,
        patterns=(
            re.compile(
                r"\b(?:negative\s+balance|unlock\s+(?:higher\s+)?commissions?|"
                r"boost\s+(?:app|product|hotel)\s+ratings?)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:recharge|deposit)\s+(?:your\s+)?account\s+to\s+withdraw\b",
                re.IGNORECASE,
            ),
        ),
    ),
)


class FinancialScamDetector(BaseDetector):
    """Detects financial extraction patterns in job advertisements."""

    name = "FinancialScamDetector"

    def analyze(self, posting: NormalizedPosting) -> list[EvidenceItem]:
        return evaluate_pattern_rules(
            text=posting.combined_text,
            rules=_FINANCIAL_RULES,
            source=self.name,
        )
