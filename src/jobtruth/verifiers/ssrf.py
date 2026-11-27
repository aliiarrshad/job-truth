"""SSRF protection and strict URL validation utilities."""

import ipaddress
import socket
from urllib.parse import urlparse


class SSRFBlockedError(ValueError):
    """Raised when a URL targets a disallowed scheme, port, or non-public IP."""


class HostResolutionError(ValueError):
    """Raised when a hostname cannot be resolved via DNS."""


_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%", maxsplit=1)[0])
    except ValueError:
        return False

    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return False
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    # Explicitly guard IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_public_ip(str(addr.ipv4_mapped))
    return addr.is_global


def validate_url_syntax(url: str) -> tuple[str, str, int]:
    """Validate URL scheme, credentials, hostname, and port without network I/O."""
    cleaned = url.strip()
    if not cleaned or len(cleaned) > 2048:
        raise SSRFBlockedError("URL must be non-empty and under 2048 characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise SSRFBlockedError("Only http and https URLs are permitted.")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("URLs containing embedded credentials are not allowed.")
    if not parsed.hostname:
        raise SSRFBlockedError("URL must include a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError("URL contains an invalid port.") from exc

    if port not in _ALLOWED_PORTS:
        raise SSRFBlockedError("Only standard ports 80 and 443 are permitted.")

    hostname = parsed.hostname.lower().strip(".")
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
        raise SSRFBlockedError("Localhost and internal .local hostnames are blocked.")

    effective_port = port or (443 if parsed.scheme.lower() == "https" else 80)
    return cleaned, hostname, effective_port


def verify_public_hostname(hostname: str, port: int = 443) -> list[str]:
    """Resolve hostname and ensure every returned IP address is publicly routable."""
    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        if not is_public_ip(hostname):
            raise SSRFBlockedError(f"Blocked non-public IP address: {hostname}")
        return [hostname]
    except ValueError:
        pass

    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise HostResolutionError(f"Could not resolve hostname '{hostname}'.") from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        ip_str = str(info[4][0])
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(
                f"Hostname '{hostname}' resolved to a non-public IP ({ip_str})."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise HostResolutionError(f"No IP addresses returned for '{hostname}'.")
    return resolved_ips


def validate_safe_url(url: str) -> str:
    """Validate URL syntax and confirm the hostname resolves strictly to public IPs."""
    cleaned, hostname, port = validate_url_syntax(url)
    verify_public_hostname(hostname, port)
    return cleaned
