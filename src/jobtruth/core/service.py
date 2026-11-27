"""Main investigation orchestrator coordinating fetchers, detectors, verifiers, and storage."""

from datetime import datetime, timezone
import logging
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
    DomainIntel,
    EvidenceItem,
    ExtractedJobDetails,
    FindingType,
    InvestigationRequest,
    InvestigationResponse,
)
from jobtruth.scoring.engine import (
    build_missing_info,
    build_recommendations,
    domain_intel_to_evidence,
    score_investigation,
)
from jobtruth.storage.repo import InvestigationRepository
from jobtruth.verifiers.fetcher import FetchedPageData, fetch_job_page
from jobtruth.verifiers.rdap import verify_domain

logger = logging.getLogger("jobtruth.service")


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

        posting = NormalizedPosting(
            title=title,
            company_name=company_name,
            description=description,
            salary_text=salary_text,
            location=location,
            platform=request.platform or "",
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

        # Collect distinct domains to verify (company_url, job_url, non-free recruiter email)
        company_domain = extract_domain_from_url(company_url)
        job_domain = extract_domain_from_url(request.job_url)
        recruiter_domain = extract_domain_from_email(recruiter_email)
        if not recruiter_domain and extracted_emails:
            recruiter_domain = extract_domain_from_email(extracted_emails[0])

        domains_to_verify: list[str] = []
        for dom in (company_domain, job_domain):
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
        all_items = [*detector_items, *infra_items]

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
            title=title or None,
            company_name=company_name or None,
            location=location or None,
            salary_text=salary_text or None,
            platform=request.platform,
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
