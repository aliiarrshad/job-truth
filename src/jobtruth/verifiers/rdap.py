"""RDAP domain age and registrar verification with SSRF checks and caching."""

from datetime import datetime, timezone
from urllib.parse import urljoin

import httpx

from jobtruth.schemas import DomainIntel
from jobtruth.storage.repo import InvestigationRepository
from jobtruth.verifiers.dns_check import check_domain_dns
from jobtruth.verifiers.ssrf import HostResolutionError, SSRFBlockedError, validate_safe_url

_RDAP_BASE = "https://rdap.org/domain/"


def _parse_rdap_payload(domain: str, payload: dict[str, object]) -> tuple[str | None, int | None, str | None]:
    """Extract registration ISO timestamp, age in days, and registrar name from RDAP JSON."""
    registered_at: str | None = None
    age_days: int | None = None
    registrar: str | None = None

    events = payload.get("events")
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            if event.get("eventAction") == "registration":
                raw_date = event.get("eventDate")
                if isinstance(raw_date, str) and raw_date.strip():
                    registered_at = raw_date.strip()
                    try:
                        normalized_dt = raw_date.strip().replace("Z", "+00:00")
                        parsed_dt = datetime.fromisoformat(normalized_dt)
                        if parsed_dt.tzinfo is None:
                            parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                        delta = datetime.now(timezone.utc) - parsed_dt
                        age_days = max(0, delta.days)
                    except ValueError:
                        pass
                break

    entities = payload.get("entities")
    if isinstance(entities, list):
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles")
            if isinstance(roles, list) and "registrar" in roles:
                vcard = entity.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                            registrar = str(prop[3]).strip() or None
                            break
                if registrar:
                    break

    return registered_at, age_days, registrar


async def _fetch_rdap_json(
    domain: str,
    timeout_s: float,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, object] | None:
    """Fetch RDAP JSON while validating redirect targets against SSRF."""
    url = f"{_RDAP_BASE}{domain}"
    try:
        current_url = validate_safe_url(url)
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout_s,
            transport=transport,
        ) as client:
            for _ in range(4):
                resp = await client.get(
                    current_url,
                    headers={"Accept": "application/rdap+json, application/json"},
                )
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("location")
                    if not location:
                        return None
                    current_url = validate_safe_url(urljoin(current_url, location))
                    continue
                if resp.status_code == 200:
                    data = resp.json()
                    return data if isinstance(data, dict) else None
                return None
    except (SSRFBlockedError, HostResolutionError, httpx.HTTPError, ValueError):
        return None
    return None


async def verify_domain(
    domain: str,
    repo: InvestigationRepository | None = None,
    timeout_s: float = 3.0,
    cache_ttl_hours: int = 24,
    rdap_transport: httpx.AsyncBaseTransport | None = None,
) -> DomainIntel:
    """Verify domain DNS (MX/SPF) and RDAP registration age with graceful fallback."""
    normalized = domain.lower().strip(".")
    if repo is not None:
        cached = repo.get_cached_domain(normalized, ttl_hours=cache_ttl_hours)
        if cached is not None:
            return cached

    has_mx, has_spf = await check_domain_dns(normalized, timeout_s=timeout_s)
    rdap_payload = await _fetch_rdap_json(
        normalized,
        timeout_s=timeout_s,
        transport=rdap_transport,
    )

    registered_at: str | None = None
    age_days: int | None = None
    registrar: str | None = None

    if rdap_payload is not None:
        registered_at, age_days, registrar = _parse_rdap_payload(normalized, rdap_payload)

    status = "VERIFIED" if (has_mx is not None or age_days is not None) else "UNVERIFIED"
    intel = DomainIntel(
        domain=normalized,
        has_mx=has_mx,
        has_spf=has_spf,
        registered_at=registered_at,
        domain_age_days=age_days,
        registrar=registrar,
        status=status,
        from_cache=False,
    )

    if repo is not None:
        repo.upsert_domain_cache(intel)

    return intel
