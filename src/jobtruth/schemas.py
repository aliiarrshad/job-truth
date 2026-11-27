"""Pydantic v2 request, domain, and response schemas for JobTruth."""

from datetime import datetime
from enum import StrEnum
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class RiskLevel(StrEnum):
    """Explainable overall investigation classification."""

    LOW_RISK = "LOW RISK"
    MODERATE_RISK = "MODERATE RISK"
    HIGH_RISK = "HIGH RISK"
    CRITICAL_RISK = "CRITICAL RISK"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT EVIDENCE"


class ConfidenceLevel(StrEnum):
    """Confidence in the overall verdict based on available evidence."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class Severity(StrEnum):
    """Severity of an individual finding."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingType(StrEnum):
    """Evidential classification of a single observation."""

    VERIFIED_FACT = "VERIFIED_FACT"
    SUSPICIOUS_INDICATOR = "SUSPICIOUS_INDICATOR"
    UNVERIFIED_CLAIM = "UNVERIFIED_CLAIM"
    MISSING_INFO = "MISSING_INFO"


class CompanyVerificationStatus(StrEnum):
    """Automated verification state of company profile."""

    VERIFIED_ESTABLISHED = "VERIFIED_ESTABLISHED"
    REPUTABLE_DOMAIN = "REPUTABLE_DOMAIN"
    UNVERIFIED_NEW_DOMAIN = "UNVERIFIED_NEW_DOMAIN"
    DOMAIN_MISMATCH = "DOMAIN_MISMATCH"
    UNVERIFIED_NO_ONLINE_PRESENCE = "UNVERIFIED_NO_ONLINE_PRESENCE"
    NOT_AVAILABLE = "NOT_AVAILABLE"


class RegistrySearchLink(BaseModel):
    """Direct search link to an official national business registrar."""

    name: str
    jurisdiction: str
    search_url: str
    instructions: str


class CompanyProfile(BaseModel):
    """Public corporate intelligence and verification dossier."""

    name: str | None = None
    website_url: str | None = None
    canonical_domain: str | None = None
    description: str | None = None
    industry: str | None = None
    headquarters: str | None = None
    founding_year: str | None = None
    social_profiles: list[str] = Field(default_factory=list)
    contact_emails: list[str] = Field(default_factory=list)
    career_page_url: str | None = None
    is_https: bool | None = None
    verification_status: CompanyVerificationStatus = CompanyVerificationStatus.NOT_AVAILABLE
    verification_summary: str | None = None
    domain_age_days: int | None = None
    domain_registered_at: str | None = None
    has_mx_records: bool | None = None
    registry_links: list[RegistrySearchLink] = Field(default_factory=list)


class InvestigationRequest(BaseModel):
    """Validated input submitted by a user or API client."""

    model_config = ConfigDict(str_strip_whitespace=True)

    job_url: str | None = Field(default=None, max_length=2048)
    title: str | None = Field(default=None, max_length=300)
    company_name: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=50000)
    salary_text: str | None = Field(default=None, max_length=200)
    location: str | None = Field(default=None, max_length=200)
    platform: str | None = Field(default=None, max_length=100)
    company_url: str | None = Field(default=None, max_length=2048)
    recruiter_email: str | None = Field(default=None, max_length=320)
    enable_network_checks: bool = Field(default=True)

    @field_validator("job_url", "company_url", mode="before")
    @classmethod
    def _empty_url_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("recruiter_email", mode="before")
    @classmethod
    def _validate_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        if any(ch in cleaned for ch in ("\r", "\n", " ")):
            raise ValueError("Recruiter email must not contain spaces or line breaks.")
        if not _EMAIL_PATTERN.match(cleaned):
            raise ValueError("Invalid recruiter email format.")
        return cleaned

    @model_validator(mode="after")
    def _require_any_signal(self) -> "InvestigationRequest":
        has_any = any(
            [
                self.job_url,
                self.description,
                self.title,
                self.company_url,
                self.recruiter_email,
            ]
        )
        if not has_any:
            raise ValueError(
                "Provide at least a job URL, description, title, company URL, or recruiter email."
            )
        return self


class EvidenceItem(BaseModel):
    """Single atomic piece of evidence emitted by a detector or verifier."""

    category: str
    finding_type: FindingType
    severity: Severity = Severity.INFO
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    title: str
    why_it_matters: str
    evidence: str | None = None
    source: str
    weight: float = Field(default=0.0, ge=0.0, le=100.0)


class ExtractedJobDetails(BaseModel):
    """Structured fields resolved from user input and optional URL fetch."""

    job_url: str | None = None
    final_url: str | None = None
    fetch_status: str = "NOT_REQUESTED"
    fetch_note: str | None = None
    http_status: int | None = None
    is_https: bool | None = None
    platform: str | None = None
    has_json_ld: bool = False
    word_count: int = 0
    title: str | None = None
    company_name: str | None = None
    location: str | None = None
    salary_text: str | None = None
    company_domain: str | None = None
    recruiter_domain: str | None = None
    extracted_emails: list[str] = Field(default_factory=list)
    external_links: list[str] = Field(default_factory=list)


class DomainIntel(BaseModel):
    """Infrastructure metadata collected for a domain."""

    domain: str
    has_mx: bool | None = None
    has_spf: bool | None = None
    registered_at: str | None = None
    domain_age_days: int | None = None
    registrar: str | None = None
    status: str = "UNVERIFIED"
    from_cache: bool = False


class Verdict(BaseModel):
    """Overall risk verdict produced by the scoring engine."""

    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    confidence: ConfidenceLevel
    summary: str


class InvestigationResponse(BaseModel):
    """Full explainable investigation report returned by the API and UI."""

    investigation_id: str
    created_at: datetime
    verdict: Verdict
    extracted_details: ExtractedJobDetails
    company_profile: CompanyProfile | None = None
    domain_intelligence: list[DomainIntel] = Field(default_factory=list)
    verified_facts: list[EvidenceItem] = Field(default_factory=list)
    suspicious_indicators: list[EvidenceItem] = Field(default_factory=list)
    unverified_claims: list[EvidenceItem] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)


class InvestigationSummary(BaseModel):
    """Compact representation returned in list endpoints."""

    investigation_id: str
    created_at: datetime
    title: str | None = None
    company_name: str | None = None
    platform: str | None = None
    risk_level: RiskLevel
    risk_score: int
    confidence: ConfidenceLevel


class HealthResponse(BaseModel):
    """Service health status response."""

    status: str
    database: str
    version: str
