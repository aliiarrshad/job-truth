"""Parameterized SQLite repository for investigations and domain cache."""

from datetime import datetime, timedelta, timezone
import json
import sqlite3

from jobtruth.schemas import (
    ConfidenceLevel,
    DomainIntel,
    EvidenceItem,
    InvestigationResponse,
    InvestigationSummary,
    RiskLevel,
)
from jobtruth.storage.db import db_session


def _sanitize_snippet(text: str | None, max_len: int = 200) -> str | None:
    """Truncate stored text snippets to avoid retaining excessive content."""
    if not text:
        return None
    cleaned = " ".join(text.split())
    return cleaned[:max_len]


class InvestigationRepository:
    """Data-access layer using strictly parameterized SQL queries."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def check_health(self) -> bool:
        """Verify database read connectivity."""
        try:
            with db_session(self.db_path) as conn:
                conn.execute("SELECT 1;").fetchone()
            return True
        except sqlite3.Error:
            return False

    def save_investigation(self, report: InvestigationResponse) -> None:
        """Persist an investigation report and its evidence items."""
        all_items: list[EvidenceItem] = [
            *report.verified_facts,
            *report.suspicious_indicators,
            *report.unverified_claims,
        ]
        summary_payload = report.model_dump(mode="json")

        with db_session(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    id, created_at, title, company_name, platform,
                    company_domain, recruiter_domain, risk_score,
                    risk_level, confidence, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    report.investigation_id,
                    report.created_at.isoformat(),
                    _sanitize_snippet(report.extracted_details.title, 300),
                    _sanitize_snippet(report.extracted_details.company_name, 200),
                    _sanitize_snippet(report.extracted_details.platform, 100),
                    report.extracted_details.company_domain,
                    report.extracted_details.recruiter_domain,
                    report.verdict.risk_score,
                    report.verdict.risk_level.value,
                    report.verdict.confidence.value,
                    json.dumps(summary_payload),
                ),
            )

            for item in all_items:
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        investigation_id, category, finding_type, severity,
                        detector_name, description, snippet, weight
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        report.investigation_id,
                        item.category,
                        item.finding_type.value,
                        item.severity.value,
                        item.source,
                        item.why_it_matters,
                        _sanitize_snippet(item.evidence, 200),
                        item.weight,
                    ),
                )

    def get_investigation(self, investigation_id: str) -> InvestigationResponse | None:
        """Fetch a persisted investigation report by ID."""
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT summary_json FROM investigations WHERE id = ?;",
                (investigation_id,),
            ).fetchone()
        if row is None:
            return None
        return InvestigationResponse.model_validate_json(row["summary_json"])

    def list_investigations(
        self, limit: int = 20, offset: int = 0
    ) -> list[InvestigationSummary]:
        """List recent investigations ordered newest first."""
        safe_limit = max(1, min(limit, 100))
        safe_offset = max(0, offset)
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, title, company_name, platform,
                       risk_level, risk_score, confidence
                FROM investigations
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()

        return [
            InvestigationSummary(
                investigation_id=row["id"],
                created_at=datetime.fromisoformat(row["created_at"]),
                title=row["title"],
                company_name=row["company_name"],
                platform=row["platform"],
                risk_level=RiskLevel(row["risk_level"]),
                risk_score=int(row["risk_score"]),
                confidence=ConfidenceLevel(row["confidence"]),
            )
            for row in rows
        ]

    def get_cached_domain(self, domain: str, ttl_hours: int = 24) -> DomainIntel | None:
        """Return cached domain metadata if present and within TTL."""
        normalized = domain.strip().lower()
        with db_session(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT domain, checked_at, has_mx, has_spf,
                       registered_at, domain_age_days, registrar, status
                FROM domain_cache
                WHERE domain = ?;
                """,
                (normalized,),
            ).fetchone()

        if row is None:
            return None

        checked_at = datetime.fromisoformat(row["checked_at"])
        if checked_at.tzinfo is None:
            checked_at = checked_at.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - checked_at > timedelta(hours=ttl_hours):
            return None

        return DomainIntel(
            domain=row["domain"],
            has_mx=None if row["has_mx"] is None else bool(row["has_mx"]),
            has_spf=None if row["has_spf"] is None else bool(row["has_spf"]),
            registered_at=row["registered_at"],
            domain_age_days=row["domain_age_days"],
            registrar=row["registrar"],
            status=row["status"],
            from_cache=True,
        )

    def upsert_domain_cache(self, intel: DomainIntel) -> None:
        """Store or refresh domain intelligence in the cache table."""
        now_iso = datetime.now(timezone.utc).isoformat()
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO domain_cache (
                    domain, checked_at, has_mx, has_spf,
                    registered_at, domain_age_days, registrar, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    checked_at = excluded.checked_at,
                    has_mx = excluded.has_mx,
                    has_spf = excluded.has_spf,
                    registered_at = excluded.registered_at,
                    domain_age_days = excluded.domain_age_days,
                    registrar = excluded.registrar,
                    status = excluded.status;
                """,
                (
                    intel.domain.strip().lower(),
                    now_iso,
                    None if intel.has_mx is None else int(intel.has_mx),
                    None if intel.has_spf is None else int(intel.has_spf),
                    intel.registered_at,
                    intel.domain_age_days,
                    intel.registrar,
                    intel.status,
                ),
            )
