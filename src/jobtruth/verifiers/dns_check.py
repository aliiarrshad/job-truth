"""Asynchronous DNS verification for MX (mail) and SPF TXT records."""

import asyncio

import dns.exception
import dns.resolver


def _query_dns_sync(domain: str, timeout_s: float) -> tuple[bool | None, bool | None]:
    """Perform MX and SPF TXT lookups synchronously with strict timeout."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout_s
    resolver.timeout = timeout_s

    has_mx: bool | None = None
    has_spf: bool | None = None

    try:
        mx_answers = resolver.resolve(domain, "MX")
        has_mx = len(mx_answers) > 0
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        has_mx = False
    except dns.exception.DNSException:
        has_mx = None

    try:
        txt_answers = resolver.resolve(domain, "TXT")
        has_spf = any("v=spf1" in str(rdata).lower() for rdata in txt_answers)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        has_spf = False
    except dns.exception.DNSException:
        has_spf = None

    return has_mx, has_spf


async def check_domain_dns(
    domain: str,
    timeout_s: float = 3.0,
) -> tuple[bool | None, bool | None]:
    """Run MX and SPF DNS checks without blocking the event loop."""
    return await asyncio.to_thread(_query_dns_sync, domain, timeout_s)
