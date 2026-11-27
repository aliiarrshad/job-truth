"""Unit and mocked transport tests for the single-page URL fetcher and HTML extractor."""

import asyncio
import socket

import httpx
import pytest

from jobtruth.schemas import CompanyVerificationStatus
from jobtruth.verifiers.fetcher import (
    fetch_company_profile,
    fetch_job_page,
    parse_company_html,
    parse_job_html,
)


def test_parse_job_html_extracts_json_ld_job_posting() -> None:
    """Parser should extract Schema.org JobPosting fields and emails cleanly."""
    html = """
    <html>
      <head>
        <title>Careers Page</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org/",
          "@type": "JobPosting",
          "title": "Junior Python Developer",
          "description": "<p>Build backend APIs. Contact talent@acme-dev.com to apply.</p>",
          "hiringOrganization": {
            "@type": "Organization",
            "name": "Acme Dev",
            "sameAs": "https://acme-dev.com"
          },
          "jobLocation": {
            "@type": "Place",
            "address": {
              "@type": "PostalAddress",
              "addressLocality": "Lahore",
              "addressCountry": "PK"
            }
          },
          "baseSalary": {
            "@type": "MonetaryAmount",
            "currency": "PKR",
            "value": { "minValue": 120000, "maxValue": 180000, "unitText": "MONTH" }
          }
        }
        </script>
      </head>
      <body><a href="https://bit.ly/apply-now">Apply</a></body>
    </html>
    """
    parsed = parse_job_html(html, "https://boards.example.com/jobs/1")
    assert parsed.fetch_status == "FETCHED"
    assert parsed.title == "Junior Python Developer"
    assert parsed.company_name == "Acme Dev"
    assert parsed.company_url == "https://acme-dev.com"
    assert parsed.location == "Lahore, PK"
    assert parsed.salary_text == "PKR 120000-180000 MONTH"
    assert "talent@acme-dev.com" in parsed.extracted_emails
    assert "https://bit.ly/apply-now" in parsed.external_links


def test_fetch_job_page_respects_walled_linkedin_without_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Known walled platforms like LinkedIn should return BLOCKED_BY_SITE cleanly."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    result = asyncio.run(fetch_job_page("https://www.linkedin.com/jobs/view/12345"))
    assert result.fetch_status == "BLOCKED_BY_SITE"
    assert "Terms of Service" in result.fetch_note


def test_fetch_job_page_handles_robots_disallow_and_mock_html(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fetcher respects robots.txt and parses valid open pages."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    def disallow_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private-jobs/\n")
        return httpx.Response(200, text="<html><body>Hidden</body></html>")

    res_blocked = asyncio.run(
        fetch_job_page(
            "https://careers.example.com/private-jobs/99",
            transport=httpx.MockTransport(disallow_handler),
        )
    )
    assert res_blocked.fetch_status == "DISALLOWED_BY_ROBOTS"

    def allow_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404, text="Not found")
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<html><head><title>Data Analyst</title></head><body>Join us! Pay $50 registration fee.</body></html>",
        )

    res_ok = asyncio.run(
        fetch_job_page(
            "https://careers.example.com/jobs/99",
            transport=httpx.MockTransport(allow_handler),
        )
    )
    assert res_ok.fetch_status == "FETCHED"
    assert res_ok.title == "Data Analyst"
    assert "registration fee" in (res_ok.description or "")


def test_parse_company_html_extracts_dossier_fields() -> None:
    """Parser should extract Organization JSON-LD, socials, careers link, and metadata."""
    html = """
    <!DOCTYPE html>
    <html>
      <head>
        <title>Stripe | Financial Infrastructure for the Internet</title>
        <meta name="description" content="Online payment processing for internet businesses." />
        <meta name="keywords" content="payments, fintech, developer platform" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Corporation",
          "name": "Stripe, Inc.",
          "foundingDate": "2010-09-29",
          "email": "info@stripe.com",
          "address": {
            "@type": "PostalAddress",
            "addressLocality": "San Francisco",
            "addressRegion": "CA",
            "addressCountry": "US"
          },
          "sameAs": [
            "https://www.linkedin.com/company/stripe",
            "https://twitter.com/stripe"
          ]
        }
        </script>
      </head>
      <body>
        <header>
          <a href="https://stripe.com/careers">Explore Careers</a>
          <a href="https://github.com/stripe">GitHub</a>
          <a href="mailto:support@stripe.com">Support</a>
        </header>
        <main>
          <h1>Financial infrastructure for the internet</h1>
        </main>
      </body>
    </html>
    """
    profile = parse_company_html(html, "https://stripe.com")
    assert profile.name == "Stripe, Inc."
    assert profile.canonical_domain == "stripe.com"
    assert profile.founding_year == "2010"
    assert "San Francisco" in (profile.headquarters or "")
    assert profile.career_page_url == "https://stripe.com/careers"
    assert "https://www.linkedin.com/company/stripe" in profile.social_profiles
    assert "https://github.com/stripe" in profile.social_profiles
    assert "info@stripe.com" in profile.contact_emails
    assert "payments" in (profile.industry or "")
    assert profile.is_https is True


def test_fetch_company_profile_safe_network_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fetcher should safely mock company website fetch and parse."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    def mock_site(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<html><head><title>Acme Corp</title><meta property='og:description' content='Global logistics.'/></head><body><a href='/careers'>Jobs</a></body></html>",
        )

    profile = asyncio.run(
        fetch_company_profile(
            "https://acme-global.com",
            company_name="Acme Global",
            transport=httpx.MockTransport(mock_site),
        )
    )
    assert profile.name == "Acme Global"
    assert profile.canonical_domain == "acme-global.com"
    assert profile.description == "Global logistics."
    assert profile.career_page_url == "https://acme-global.com/careers"
