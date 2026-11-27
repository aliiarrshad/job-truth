"""Unit and mocked transport tests for the single-page URL fetcher and HTML extractor."""

import asyncio
import socket

import httpx
import pytest

from jobtruth.verifiers.fetcher import fetch_job_page, parse_job_html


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
