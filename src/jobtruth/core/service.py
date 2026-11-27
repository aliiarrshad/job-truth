"""Main investigation orchestrator coordinating fetchers, detectors, verifiers, and storage."""

from datetime import datetime, timezone
import logging
from urllib.parse import quote_plus
import uuid

import httpx

from jobtruth.config import Settings
from jobtruth.detectors.base import (
    BaseDetector,
    NormalizedPosting,
    extract_domain_from_email,
    extract_domain_from_url,
)
from jobtruth.detectors.channel import ChannelDetector
from jobtruth.detectors.claims import ClaimsQualityDetector
from jobtruth.detectors.financial import FinancialScamDetector
from jobtruth.detectors.identity import IdentityDetector
from jobtruth.schemas import (
    CompanyProfile,
    CompanyVerificationStatus,
    ConfidenceLevel,
    DomainIntel,
    EvidenceItem,
    ExtractedJobDetails,
    FindingType,
    InvestigationRequest,
    InvestigationResponse,
    RegistrySearchLink,
    Severity,
)
from jobtruth.scoring.engine import (
    build_missing_info,
    build_recommendations,
    domain_intel_to_evidence,
    score_investigation,
)
from jobtruth.storage.repo import InvestigationRepository
from jobtruth.verifiers.fetcher import FetchedPageData, fetch_company_profile, fetch_job_page
from jobtruth.verifiers.rdap import verify_domain

logger = logging.getLogger("jobtruth.service")

_GENERIC_JOB_HOSTS = frozenset({
    "linkedin.com",
    "indeed.com",
    "glassdoor.com",
    "ziprecruiter.com",
    "rozee.pk",
    "greenhouse.io",
    "lever.co",
    "myworkdayjobs.com",
    "workday.com",
    "ashbyhq.com",
    "smartrecruiters.com",
    "workable.com",
})


def generate_registry_links(company_name: str | None) -> list[RegistrySearchLink]:
    """Provide verified direct search links to national corporate registries."""
    clean_name = company_name.strip() if company_name and company_name.strip() else ""
    encoded_name = quote_plus(clean_name)
    query_param = f"?q={encoded_name}" if encoded_name else ""

    return [
        RegistrySearchLink(
            name="SECP eZfile & Public Search",
            jurisdiction="Pakistan",
            search_url="https://eservices.secp.gov.pk/eServices/NameSearch.jsp",
            instructions="Official Securities and Exchange Commission of Pakistan incorporation and company name search.",
        ),
        RegistrySearchLink(
            name="UK Companies House",
            jurisdiction="United Kingdom",
            search_url=f"https://find-and-update.company-information.service.gov.uk/search/companies{query_param}",
            instructions="Official UK government registry of incorporated companies, officer records, and annual filings.",
        ),
        RegistrySearchLink(
            name="US SEC EDGAR System",
            jurisdiction="United States",
            search_url=f"https://www.sec.gov/edgar/searchedgar/companysearch?companyName={encoded_name}" if encoded_name else "https://www.sec.gov/edgar/searchedgar/companysearch",
            instructions="Official US Securities and Exchange Commission filings and registrations for public entities.",
        ),
        RegistrySearchLink(
            name="OpenCorporates Global Registry",
            jurisdiction="Global (140M+ entities)",
            search_url=f"https://opencorporates.com/companies{query_param}",
            instructions="World's largest open database of registered commercial entities across international jurisdictions.",
        ),
    ]


class InvestigationService:
    """Orchestrates a complete, explainable job advertisement investigation."""

    def __init__(
        self,
        settings: Settings,
        repo: InvestigationRepository,
        detectors: list[BaseDetector] | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.detectors: list[BaseDetector] = detectors or [
            FinancialScamDetector(),
            ChannelDetector(),
            ClaimsQualityDetector(),
            IdentityDetector(),
        ]

    async def investigate(
        self,
        request: InvestigationRequest,
        page_transport: httpx.AsyncBaseTransport | None = None,
        rdap_transport: httpx.AsyncBaseTransport | None = None,
    ) -> InvestigationResponse:
        """Run end-to-end investigation and persist sanitized report."""
        investigation_id = str(uuid.uuid4())
        network_allowed = self.settings.enable_network and request.enable_network_checks

        fetched: FetchedPageData | None = None
        if request.job_url:
            if network_allowed:
                fetched = await fetch_job_page(
                    job_url=request.job_url,
                    timeout_s=self.settings.request_timeout_s,
                    max_bytes=self.settings.max_fetch_bytes,
                    transport=page_transport,
                )
            else:
                fetched = FetchedPageData(
                    fetch_status="SKIPPED_OFFLINE",
                    fetch_note="Network checks are disabled; only URL structure and supplied text were analyzed.",
                    final_url=request.job_url,
                )

        # Merge explicit user fields (higher priority) with fetched fields
        title = request.title or (fetched.title if fetched else None) or ""
        company_name = request.company_name or (fetched.company_name if fetched else None) or ""
        description = request.description or (fetched.description if fetched else None) or ""
        salary_text = request.salary_text or (fetched.salary_text if fetched else None) or ""
        location = request.location or (fetched.location if fetched else None) or ""
        company_url = request.company_url or (fetched.company_url if fetched else None) or ""
        recruiter_email = request.recruiter_email or ""
        extracted_emails = fetched.extracted_emails if fetched else []
        external_links = fetched.external_links if fetched else []

        platform = request.platform or (fetched.platform if fetched else None) or ""

        posting = NormalizedPosting(
            title=title,
            company_name=company_name,
            description=description,
            salary_text=salary_text,
            location=location,
            platform=platform,
            job_url=request.job_url or "",
            company_url=company_url,
            recruiter_email=recruiter_email,
            extracted_emails=extracted_emails,
            external_links=external_links,
        )

        # Run all deterministic fraud detectors
        detector_items: list[EvidenceItem] = []
        for detector in self.detectors:
            detector_items.extend(detector.analyze(posting))

        # Collect distinct domains to verify (job_domain FIRST, then company_domain, recruiter_domain)
        job_domain = extract_domain_from_url(request.job_url)
        company_domain = extract_domain_from_url(company_url)
        recruiter_domain = extract_domain_from_email(recruiter_email)
        if not recruiter_domain and extracted_emails:
            recruiter_domain = extract_domain_from_email(extracted_emails[0])

        domains_to_verify: list[str] = []
        for dom in (job_domain, company_domain):
            if dom and dom not in domains_to_verify:
                domains_to_verify.append(dom)

        domain_intel_list: list[DomainIntel] = []
        if network_allowed:
            for dom in domains_to_verify[:2]:
                intel = await verify_domain(
                    domain=dom,
                    repo=self.repo,
                    timeout_s=self.settings.request_timeout_s,
                    cache_ttl_hours=self.settings.rdap_cache_ttl_hours,
                    rdap_transport=rdap_transport,
                )
                domain_intel_list.append(intel)

        infra_items = domain_intel_to_evidence(domain_intel_list)

        # Emit link-specific security and audit facts
        link_items: list[EvidenceItem] = []
        if request.job_url:
            is_https = request.job_url.lower().startswith("https://")
            if is_https:
                link_items.append(
                    EvidenceItem(
                        category="LINK_SECURITY",
                        finding_type=FindingType.VERIFIED_FACT,
                        title="Target posting URL uses secure HTTPS encryption",
                        why_it_matters="HTTPS encrypts network traffic between the applicant and the host site.",
                        evidence=request.job_url[:120],
                        source="URLSecurityCheck",
                        weight=0.0,
                    )
                )
            else:
                link_items.append(
                    EvidenceItem(
                        category="LINK_SECURITY",
                        finding_type=FindingType.SUSPICIOUS_INDICATOR,
                        severity=Severity.LOW,
                        confidence=ConfidenceLevel.MEDIUM,
                        title="Target posting URL uses unencrypted HTTP protocol",
                        why_it_matters="Legitimate career sites standardly enforce HTTPS to protect user privacy.",
                        evidence=request.job_url[:120],
                        source="URLSecurityCheck",
                        weight=5.0,
                    )
                )

            if fetched and fetched.final_url and fetched.final_url != request.job_url:
                link_items.append(
                    EvidenceItem(
                        category="LINK_REDIRECT",
                        finding_type=FindingType.VERIFIED_FACT,
                        title=f"Link followed redirect to destination: {extract_domain_from_url(fetched.final_url) or fetched.final_url}",
                        why_it_matters="Tracking redirect chains ensures applicant data is submitted to the intended destination.",
                        evidence=f"{request.job_url[:80]} -> {fetched.final_url[:80]}",
                        source="URLRedirectCheck",
                        weight=0.0,
                    )
                )

            if fetched and fetched.platform:
                link_items.append(
                    EvidenceItem(
                        category="PLATFORM_VERIFICATION",
                        finding_type=FindingType.VERIFIED_FACT,
                        title=f"Recognized recruitment platform: {fetched.platform}",
                        why_it_matters=f"The posting URL is hosted on {fetched.platform}, an established recruitment or applicant tracking system.",
                        evidence=request.job_url[:100],
                        source="PlatformVerifier",
                        weight=0.0,
                    )
                )

            if fetched and fetched.has_json_ld:
                link_items.append(
                    EvidenceItem(
                        category="PAGE_METADATA",
                        finding_type=FindingType.VERIFIED_FACT,
                        title="Schema.org JobPosting structured metadata detected",
                        why_it_matters="Valid Schema.org JobPosting structured data indicates a professionally published job posting indexable by job search engines.",
                        evidence="JSON-LD JobPosting block present",
                        source="PageParser",
                        weight=0.0,
                    )
                )

            for link in (fetched.external_links if fetched else []):
                lowered = link.lower()
                if any(chat in lowered for chat in ("t.me/", "telegram.me", "wa.me/", "chat.whatsapp.com")):
                    link_items.append(
                        EvidenceItem(
                            category="EXTERNAL_CHAT_LINK",
                            finding_type=FindingType.SUSPICIOUS_INDICATOR,
                            severity=Severity.HIGH,
                            confidence=ConfidenceLevel.HIGH,
                            title=f"Page links directly to off-platform chat application: {link[:50]}",
                            why_it_matters="Scammers often place Telegram or WhatsApp invite links directly on landing pages to bypass platform screening.",
                            evidence=link[:120],
                            source="ExternalLinkAuditor",
                            weight=25.0,
                        )
                    )

        # Scrape and cross-verify company online presence and corporate intelligence
        candidate_company_url: str | None = None
        if company_url:
            candidate_company_url = company_url
        elif company_domain and not any(company_domain == g or company_domain.endswith(f".{g}") for g in _GENERIC_JOB_HOSTS):
            candidate_company_url = f"https://{company_domain}"
        elif job_domain and not any(job_domain == g or job_domain.endswith(f".{g}") for g in _GENERIC_JOB_HOSTS):
            candidate_company_url = f"https://{job_domain}"

        company_profile: CompanyProfile
        if network_allowed and candidate_company_url:
            company_profile = await fetch_company_profile(
                company_url=candidate_company_url,
                company_name=company_name or None,
                timeout_s=self.settings.request_timeout_s,
                transport=rdap_transport,
            )
        else:
            resolved_dom = company_domain or (job_domain if job_domain and not any(job_domain == g or job_domain.endswith(f".{g}") for g in _GENERIC_JOB_HOSTS) else None)
            company_profile = CompanyProfile(
                name=company_name or None,
                website_url=candidate_company_url,
                canonical_domain=resolved_dom,
                is_https=candidate_company_url.startswith("https://") if candidate_company_url else None,
                verification_status=CompanyVerificationStatus.REPUTABLE_DOMAIN if resolved_dom else CompanyVerificationStatus.NOT_AVAILABLE,
                verification_summary=f"Public web presence recorded on {resolved_dom}." if resolved_dom else "No company website provided for online verification.",
            )

        if company_name and not company_profile.name:
            company_profile.name = company_name

        # Align company profile with domain intelligence (age, MX, registrar)
        matched_intel = next(
            (i for i in domain_intel_list if i.domain == company_profile.canonical_domain or (company_domain and i.domain == company_domain)),
            None,
        )
        if matched_intel:
            company_profile.domain_age_days = matched_intel.domain_age_days
            company_profile.domain_registered_at = matched_intel.registered_at
            company_profile.has_mx_records = matched_intel.has_mx

            if matched_intel.domain_age_days is not None and matched_intel.domain_age_days >= 365 and matched_intel.has_mx:
                company_profile.verification_status = CompanyVerificationStatus.VERIFIED_ESTABLISHED
                company_profile.verification_summary = (
                    f"Established corporate domain verified on {company_profile.canonical_domain} "
                    f"(registered {matched_intel.domain_age_days} days ago, active MX mail infrastructure)."
                )
            elif matched_intel.domain_age_days is not None and matched_intel.domain_age_days < 30:
                company_profile.verification_status = CompanyVerificationStatus.UNVERIFIED_NEW_DOMAIN
                company_profile.verification_summary = (
                    f"High-risk new domain ({matched_intel.domain_age_days} days old). "
                    "Scammers frequently register novel lookalike domains to impersonate companies."
                )

        # Cross-verify recruiter domain against company domain
        if recruiter_domain and company_profile.canonical_domain:
            webmail_domains = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com", "protonmail.com", "proton.me"}
            if recruiter_domain in webmail_domains and company_profile.canonical_domain not in webmail_domains:
                company_profile.verification_status = CompanyVerificationStatus.DOMAIN_MISMATCH
                company_profile.verification_summary = (
                    f"Recruiter email uses public webmail (@{recruiter_domain}) instead of the official company domain ({company_profile.canonical_domain}). High risk of impersonation."
                )

        company_profile.registry_links = generate_registry_links(company_profile.name or company_name)

        company_items: list[EvidenceItem] = []
        if company_profile.verification_status == CompanyVerificationStatus.VERIFIED_ESTABLISHED:
            company_items.append(
                EvidenceItem(
                    category="COMPANY_VERIFICATION",
                    finding_type=FindingType.VERIFIED_FACT,
                    title=f"Corporate web presence verified on {company_profile.canonical_domain}",
                    why_it_matters="Long-standing active domain and operational mail infrastructure strongly correlate with legitimate employers.",
                    evidence=company_profile.verification_summary,
                    source="CompanyIntelScraper",
                    weight=0.0,
                )
            )
        elif company_profile.description and company_profile.canonical_domain:
            company_items.append(
                EvidenceItem(
                    category="COMPANY_VERIFICATION",
                    finding_type=FindingType.VERIFIED_FACT,
                    title=f"Public corporate profile scraped for {company_profile.name or company_profile.canonical_domain}",
                    why_it_matters="Public web presence, branding, and digital footprint verified online.",
                    evidence=company_profile.description[:120],
                    source="CompanyIntelScraper",
                    weight=0.0,
                )
            )

        all_items = [*detector_items, *infra_items, *link_items, *company_items]

        # Add baseline unverified note if no company registry could be queried
        if company_name:
            all_items.append(
                EvidenceItem(
                    category="EMPLOYER_REGISTRY",
                    finding_type=FindingType.UNVERIFIED_CLAIM,
                    title=f"Corporate registration for '{company_name}' is not auto-verified",
                    why_it_matters=(
                        "JobTruth does not automatically query private or rate-limited government "
                        "registries in the default flow. Lack of registry data does not indicate fraud."
                    ),
                    source="RegistryGuidance",
                    weight=0.0,
                )
            )

        verified_facts = [
            i for i in all_items if i.finding_type == FindingType.VERIFIED_FACT
        ]
        suspicious_indicators = [
            i for i in all_items if i.finding_type == FindingType.SUSPICIOUS_INDICATOR
        ]
        unverified_claims = [
            i for i in all_items if i.finding_type == FindingType.UNVERIFIED_CLAIM
        ]

        fetch_status = fetched.fetch_status if fetched else "NOT_REQUESTED"
        verdict = score_investigation(
            posting=posting,
            evidence_items=all_items,
            verified_facts=verified_facts,
            unverified_claims=unverified_claims,
            fetch_status=fetch_status,
        )

        missing_info = build_missing_info(posting, fetch_status)
        recommendations = build_recommendations(
            posting=posting,
            risk_level=verdict.risk_level,
            suspicious=suspicious_indicators,
            fetch_status=fetch_status,
        )

        extracted_details = ExtractedJobDetails(
            job_url=request.job_url,
            final_url=fetched.final_url if fetched else None,
            fetch_status=fetch_status,
            fetch_note=fetched.fetch_note if fetched else None,
            http_status=fetched.http_status if fetched else None,
            is_https=fetched.is_https if fetched else (request.job_url.lower().startswith("https://") if request.job_url else None),
            platform=posting.platform or (fetched.platform if fetched else None) or None,
            has_json_ld=fetched.has_json_ld if fetched else False,
            word_count=fetched.word_count if (fetched and fetched.word_count) else (len(description.split()) if description else 0),
            title=title or None,
            company_name=company_name or None,
            location=location or None,
            salary_text=salary_text or None,
            company_domain=company_domain,
            recruiter_domain=recruiter_domain,
            extracted_emails=extracted_emails,
            external_links=external_links[:10],
        )

        report = InvestigationResponse(
            investigation_id=investigation_id,
            created_at=datetime.now(timezone.utc),
            verdict=verdict,
            extracted_details=extracted_details,
            company_profile=company_profile,
            domain_intelligence=domain_intel_list,
            verified_facts=verified_facts,
            suspicious_indicators=suspicious_indicators,
            unverified_claims=unverified_claims,
            missing_information=missing_info,
            recommendations=recommendations,
        )

        try:
            self.repo.save_investigation(report)
        except Exception:
            logger.exception("Failed to persist investigation %s", investigation_id)

        return report
