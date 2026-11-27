"""Security tests verifying SSRF protection against private, loopback, and metadata IPs."""

import socket

import pytest

from jobtruth.verifiers.ssrf import (
    SSRFBlockedError,
    is_public_ip,
    validate_safe_url,
    validate_url_syntax,
)


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "http://user:pass@example.com/careers",
        "http://127.0.0.1/admin",
        "http://127.0.0.1:8080/internal",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/secret",
        "http://192.168.1.1/",
        "http://localhost/health",
        "http://internal.local/api",
        "https://example.com:8443/jobs",
    ],
)
def test_ssrf_blocks_dangerous_urls(bad_url: str) -> None:
    """All disallowed schemes, private IPs, metadata endpoints, and non-standard ports must fail."""
    with pytest.raises(SSRFBlockedError):
        validate_safe_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hostnames resolving to private IPs must be rejected."""

    def fake_getaddrinfo(*args: object, **kwargs: object) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.10.0.5", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFBlockedError):
        validate_safe_url("https://evil-rebind.example.com/job")


def test_is_public_ip_checks() -> None:
    """Verify public vs private/mapped IP classification."""
    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("::ffff:127.0.0.1") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("invalid-ip") is False


def test_validate_url_syntax_allows_standard_https() -> None:
    """Valid standard HTTPS URL parses cleanly."""
    cleaned, host, port = validate_url_syntax("https://careers.example.com/jobs/42")
    assert host == "careers.example.com"
    assert port == 443
    assert cleaned.startswith("https://")
