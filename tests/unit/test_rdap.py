"""Unit tests for RDAP parsing, caching, and graceful offline fallbacks."""

import asyncio
from pathlib import Path
import socket

import httpx
import pytest

from jobtruth.storage.db import init_db
from jobtruth.storage.repo import InvestigationRepository
from jobtruth.verifiers import rdap as rdap_mod


def test_verify_domain_caches_rdap_and_dns_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RDAP + DNS results should parse accurately and serve subsequent hits from cache."""
    db_file = str(tmp_path / "rdap_test.db")
    init_db(db_file)
    repo = InvestigationRepository(db_file)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    async def fake_dns(domain: str, timeout_s: float = 3.0) -> tuple[bool, bool]:
        return True, True

    monkeypatch.setattr(rdap_mod, "check_domain_dns", fake_dns)

    def mock_rdap_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": ["vcard", [["fn", {}, "text", "NameCheap, Inc."]]],
                    }
                ],
            },
        )

    first = asyncio.run(
        rdap_mod.verify_domain(
            "example.com",
            repo=repo,
            rdap_transport=httpx.MockTransport(mock_rdap_handler),
        )
    )
    assert first.status == "VERIFIED"
    assert first.from_cache is False
    assert first.has_mx is True
    assert first.registrar == "NameCheap, Inc."
    assert first.domain_age_days is not None and first.domain_age_days > 1000

    # Second call should come directly from SQLite cache
    second = asyncio.run(rdap_mod.verify_domain("example.com", repo=repo))
    assert second.from_cache is True
    assert second.registrar == "NameCheap, Inc."


def test_verify_domain_degrades_gracefully_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RDAP and DNS failures must return UNVERIFIED instead of crashing."""

    async def fake_dns_fail(domain: str, timeout_s: float = 3.0) -> tuple[None, None]:
        return None, None

    monkeypatch.setattr(rdap_mod, "check_domain_dns", fake_dns_fail)

    def fail_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("Timed out")

    result = asyncio.run(
        rdap_mod.verify_domain(
            "unreachable-example.invalid",
            rdap_transport=httpx.MockTransport(fail_handler),
        )
    )
    assert result.status == "UNVERIFIED"
    assert result.has_mx is None
    assert result.domain_age_days is None
