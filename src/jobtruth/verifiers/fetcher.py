"""Polite, SSRF-safe single-URL job page fetcher and HTML/JSON-LD extractor."""

from dataclasses import dataclass, field
from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx

from jobtruth.verifiers.ssrf import HostResolutionError, SSRFBlockedError, validate_safe_url

_USER_AGENT = "JobTruthBot/0.1 (+https://github.com/aliiarrshad/jobtruth)"
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_WALL_MARKERS = (
    "authwall",
    "sign in to view",
    "verify you are human",
    "enable javascript and cookies",
    "cf-browser-verification",
    "g-recaptcha",
    "h-captcha",
    "just a moment...",
)
_BLOCKED_STATUS_CODES = frozenset({401, 403, 429, 999})
_KNOWN_WALLED_HOSTS = ("linkedin.com", "indeed.com", "glassdoor.com")


@dataclass
class FetchedPageData:
    """Result of politely attempting to read and extract a single job URL."""

    fetch_status: str
    fetch_note: str
    final_url: str | None = None
    http_status: int | None = None
    is_https: bool | None = None
    platform: str | None = None
    has_json_ld: bool = False
    word_count: int = 0
    title: str | None = None
    company_name: str | None = None
    location: str | None = None
    salary_text: str | None = None
    description: str | None = None
    company_url: str | None = None
    extracted_emails: list[str] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)


def detect_platform(url: str | None) -> str | None:
    """Identify recruitment platform or job board from host name."""
    if not url:
        return None
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return None
    if "linkedin.com" in host:
        return "LinkedIn"
    if "indeed.com" in host:
        return "Indeed"
    if "glassdoor.com" in host:
        return "Glassdoor"
    if "greenhouse.io" in host:
        return "Greenhouse ATS"
    if "lever.co" in host:
        return "Lever ATS"
    if "workday.com" in host or "myworkdayjobs.com" in host:
        return "Workday ATS"
    if "smartrecruiters.com" in host:
        return "SmartRecruiters ATS"
    if "ashbyhq.com" in host:
        return "Ashby ATS"
    if "workable.com" in host:
        return "Workable ATS"
    if "rozee.pk" in host:
        return "Rozee.pk"
    if "ziprecruiter.com" in host:
        return "ZipRecruiter"
    return None


class _JobHTMLParser(HTMLParser):
    """Lightweight stdlib HTML parser extracting JSON-LD, meta tags, links, and visible text."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._in_json_ld = False
        self._title_parts: list[str] = []
        self._json_ld_buf: list[str] = []
        self.json_ld_blocks: list[str] = []
        self.meta_tags: dict[str, str] = {}
        self.text_parts: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_lower == "script":
            script_type = attr_map.get("type", "").lower()
            if "ld+json" in script_type:
                self._in_json_ld = True
                self._json_ld_buf = []
            self._skip_depth += 1
            return

        if tag_lower in self._SKIP_TAGS:
            self._skip_depth += 1
            return

        if tag_lower == "title":
            self._in_title = True

        if tag_lower == "meta":
            key = (attr_map.get("property") or attr_map.get("name") or "").lower()
            content = attr_map.get("content", "").strip()
            if key and content and key not in self.meta_tags:
                self.meta_tags[key] = content

        if tag_lower == "a":
            href = attr_map.get("href", "").strip()
            if href and len(self.links) < 100:
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "script":
            if self._in_json_ld:
                raw = "".join(self._json_ld_buf).strip()
                if raw:
                    self.json_ld_blocks.append(raw)
                self._in_json_ld = False
                self._json_ld_buf = []
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return

        if tag_lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_lower == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_title:
            self._title_parts.append(data)
        cleaned = " ".join(data.split())
        if cleaned:
            self.text_parts.append(cleaned)

    @property
    def page_title(self) -> str | None:
        raw = " ".join("".join(self._title_parts).split()).strip()
        return raw or None


def _strip_html_tags(raw_html: str) -> str:
    """Convert embedded HTML strings (like JSON-LD job descriptions) to plain text."""
    if "<" not in raw_html:
        return " ".join(raw_html.split())
    parser = _JobHTMLParser()
    parser.feed(raw_html)
    return " ".join(parser.text_parts)


def _find_job_posting_ld(node: object) -> dict[str, object] | None:
    """Recursively locate a Schema.org JobPosting dictionary inside parsed JSON-LD."""
    if isinstance(node, dict):
        node_type = node.get("@type")
        if node_type == "JobPosting" or (
            isinstance(node_type, list) and "JobPosting" in node_type
        ):
            return node
        for key in ("@graph", "mainEntity"):
            if key in node:
                found = _find_job_posting_ld(node[key])
                if found:
                    return found
    elif isinstance(node, list):
        for item in node:
            found = _find_job_posting_ld(item)
            if found:
                return found
    return None


def _extract_salary_from_ld(base_salary: object) -> str | None:
    """Format Schema.org MonetaryAmount / baseSalary safely into readable text."""
    if isinstance(base_salary, (str, int, float)):
        return str(base_salary)
    if not isinstance(base_salary, dict):
        return None
    currency = str(base_salary.get("currency", "")).strip()
    val = base_salary.get("value")
    if isinstance(val, dict):
        min_v = val.get("minValue")
        max_v = val.get("maxValue")
        unit = val.get("unitText", "")
        if min_v is not None and max_v is not None:
            return f"{currency} {min_v}-{max_v} {unit}".strip()
        single = val.get("value")
        if single is not None:
            return f"{currency} {single} {unit}".strip()
    elif val is not None:
        return f"{currency} {val}".strip()
    return None


def _extract_location_from_ld(job_location: object) -> str | None:
    """Format Schema.org jobLocation cleanly."""
    if isinstance(job_location, list) and job_location:
        job_location = job_location[0]
    if not isinstance(job_location, dict):
        return None
    addr = job_location.get("address")
    if isinstance(addr, dict):
        parts = [
            str(addr.get(k, "")).strip()
            for k in ("addressLocality", "addressRegion", "addressCountry")
        ]
        joined = ", ".join(p for p in parts if p)
        return joined or None
    if isinstance(addr, str):
        return addr.strip() or None
    return None


def parse_job_html(
    html_text: str,
    base_url: str,
    http_status: int | None = 200,
    is_https: bool | None = None,
    platform: str | None = None,
) -> FetchedPageData:
    """Parse raw HTML into structured job fields without network I/O."""
    if is_https is None:
        is_https = base_url.startswith("https://")
    if not platform:
        platform = detect_platform(base_url)

    lower_sample = html_text[:25000].lower()
    if any(marker in lower_sample for marker in _WALL_MARKERS) and len(html_text) < 40000:
        return FetchedPageData(
            fetch_status="BLOCKED_BY_SITE",
            fetch_note=(
                "The target site served a login wall or bot challenge. "
                "Please copy and paste the job description manually."
            ),
            final_url=base_url,
            http_status=http_status,
            is_https=is_https,
            platform=platform,
        )

    parser = _JobHTMLParser()
    parser.feed(html_text)

    title: str | None = None
    company_name: str | None = None
    company_url: str | None = None
    location: str | None = None
    salary_text: str | None = None
    description: str | None = None

    for block in parser.json_ld_blocks:
        try:
            parsed_json = json.loads(block)
        except json.JSONDecodeError:
            continue
        job_ld = _find_job_posting_ld(parsed_json)
        if not job_ld:
            continue

        raw_title = job_ld.get("title")
        if isinstance(raw_title, str) and raw_title.strip():
            title = raw_title.strip()

        raw_desc = job_ld.get("description")
        if isinstance(raw_desc, str) and raw_desc.strip():
            description = _strip_html_tags(raw_desc)

        org = job_ld.get("hiringOrganization")
        if isinstance(org, dict):
            org_name = org.get("name")
            if isinstance(org_name, str) and org_name.strip():
                company_name = org_name.strip()
            org_url = org.get("sameAs") or org.get("url")
            if isinstance(org_url, str) and org_url.startswith(("http://", "https://")):
                company_url = org_url.strip()

        location = _extract_location_from_ld(job_ld.get("jobLocation"))
        salary_text = _extract_salary_from_ld(job_ld.get("baseSalary"))
        break

    if not title:
        title = parser.meta_tags.get("og:title") or parser.page_title
    if not company_name:
        company_name = parser.meta_tags.get("og:site_name")

    visible_text = " ".join(parser.text_parts)
    if not description:
        description = visible_text[:15000] if visible_text else parser.meta_tags.get("description")

    emails: list[str] = []
    external_links: list[str] = []
    base_host = (urlparse(base_url).hostname or "").lower()

    for href in parser.links:
        if href.lower().startswith("mailto:"):
            addr = href[7:].split("?", maxsplit=1)[0].strip().lower()
            if _EMAIL_RE.fullmatch(addr) and addr not in emails:
                emails.append(addr)
        elif href.startswith(("http://", "https://")):
            link_host = (urlparse(href).hostname or "").lower()
            if link_host and link_host != base_host and href not in external_links:
                external_links.append(href)

    email_search_text = f"{visible_text}\n{description or ''}"
    for match in _EMAIL_RE.findall(email_search_text):
        lowered = match.lower()
        if lowered not in emails:
            emails.append(lowered)

    has_json_ld = bool(parser.json_ld_blocks)
    words = len((description or visible_text).split())

    return FetchedPageData(
        fetch_status="FETCHED",
        fetch_note="Page content extracted cleanly.",
        final_url=base_url,
        http_status=http_status,
        is_https=is_https,
        platform=platform,
        has_json_ld=has_json_ld,
        word_count=words,
        title=title[:300] if title else None,
        company_name=company_name[:200] if company_name else None,
        location=location[:200] if location else None,
        salary_text=salary_text[:200] if salary_text else None,
        description=description[:50000] if description else None,
        company_url=company_url[:2048] if company_url else None,
        extracted_emails=emails[:10],
        external_links=external_links[:25],
    )


async def _is_allowed_by_robots(
    client: httpx.AsyncClient,
    target_url: str,
    timeout_s: float,
) -> bool:
    """Check robots.txt politely; allow if missing or unreachable."""
    parsed = urlparse(target_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    try:
        validate_safe_url(robots_url)
        resp = await client.get(
            robots_url,
            headers={"User-Agent": _USER_AGENT},
            timeout=min(timeout_s, 2.0),
        )
        if resp.status_code != 200:
            return True
        rp = RobotFileParser()
        rp.parse(resp.text.splitlines()[:500])
        return rp.can_fetch(_USER_AGENT, target_url)
    except (SSRFBlockedError, HostResolutionError, httpx.HTTPError):
        return True


async def fetch_job_page(
    job_url: str,
    timeout_s: float = 3.0,
    max_bytes: int = 1_048_576,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FetchedPageData:
    """Safely fetch and parse a single public job advertisement page."""
    try:
        safe_url = validate_safe_url(job_url)
    except SSRFBlockedError as exc:
        return FetchedPageData(
            fetch_status="BLOCKED_UNSAFE_URL",
            fetch_note=str(exc),
            final_url=job_url,
            is_https=job_url.startswith("https://"),
            platform=detect_platform(job_url),
        )
    except HostResolutionError as exc:
        return FetchedPageData(
            fetch_status="UNREACHABLE",
            fetch_note=str(exc),
            final_url=job_url,
            is_https=job_url.startswith("https://"),
            platform=detect_platform(job_url),
        )

    host = (urlparse(safe_url).hostname or "").lower()
    platform = detect_platform(safe_url)
    if any(host == walled or host.endswith(f".{walled}") for walled in _KNOWN_WALLED_HOSTS):
        return FetchedPageData(
            fetch_status="BLOCKED_BY_SITE",
            fetch_note=(
                f"{host} ({platform or 'Job Board'}) restricts automated reading under its Terms of Service and login walls. "
                "URL, host, and domain intelligence checks completed; paste the job description below for full text analysis."
            ),
            final_url=safe_url,
            http_status=403,
            is_https=safe_url.startswith("https://"),
            platform=platform,
        )

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout_s,
            transport=transport,
        ) as client:
            allowed = await _is_allowed_by_robots(client, safe_url, timeout_s)
            if not allowed:
                return FetchedPageData(
                    fetch_status="DISALLOWED_BY_ROBOTS",
                    fetch_note=(
                        f"Target site ({host}) robots.txt disallows automated fetching of this path. "
                        "Paste the job description below for full text analysis."
                    ),
                    final_url=safe_url,
                    is_https=safe_url.startswith("https://"),
                    platform=platform,
                )

            current_url = safe_url
            response: httpx.Response | None = None
            for _ in range(3):
                resp = await client.get(
                    current_url,
                    headers={
                        "User-Agent": _USER_AGENT,
                        "Accept": "text/html,application/xhtml+xml",
                    },
                )
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("location")
                    if not location:
                        break
                    next_url = urljoin(current_url, location)
                    current_url = validate_safe_url(next_url)
                    continue
                response = resp
                break

            if response is None:
                return FetchedPageData(
                    fetch_status="UNREACHABLE",
                    fetch_note="Too many redirects while resolving the job URL.",
                    final_url=current_url,
                    is_https=current_url.startswith("https://"),
                    platform=detect_platform(current_url),
                )

            if response.status_code in _BLOCKED_STATUS_CODES:
                return FetchedPageData(
                    fetch_status="BLOCKED_BY_SITE",
                    fetch_note=(
                        f"Target site returned HTTP {response.status_code} (access restricted or "
                        "bot protection). Paste the job description below for full text analysis."
                    ),
                    final_url=current_url,
                    http_status=response.status_code,
                    is_https=current_url.startswith("https://"),
                    platform=detect_platform(current_url),
                )

            if response.status_code >= 400:
                return FetchedPageData(
                    fetch_status="UNREACHABLE",
                    fetch_note=f"Target URL returned HTTP {response.status_code}.",
                    final_url=current_url,
                    http_status=response.status_code,
                    is_https=current_url.startswith("https://"),
                    platform=detect_platform(current_url),
                )

            content_type = response.headers.get("content-type", "").lower()
            if "html" not in content_type and "text" not in content_type:
                return FetchedPageData(
                    fetch_status="UNSUPPORTED_CONTENT",
                    fetch_note=f"Unsupported content type '{content_type or 'unknown'}'.",
                    final_url=current_url,
                    http_status=response.status_code,
                    is_https=current_url.startswith("https://"),
                    platform=detect_platform(current_url),
                )

            raw_bytes = response.content[:max_bytes]
            encoding = response.encoding or "utf-8"
            html_text = raw_bytes.decode(encoding, errors="replace")
            return parse_job_html(
                html_text,
                current_url,
                http_status=response.status_code,
                is_https=current_url.startswith("https://"),
                platform=detect_platform(current_url),
            )

    except SSRFBlockedError as exc:
        return FetchedPageData(
            fetch_status="BLOCKED_UNSAFE_URL",
            fetch_note=str(exc),
            final_url=job_url,
            is_https=job_url.startswith("https://"),
            platform=detect_platform(job_url),
        )
    except (HostResolutionError, httpx.HTTPError) as exc:
        return FetchedPageData(
            fetch_status="UNREACHABLE",
            fetch_note=f"Could not fetch URL cleanly ({type(exc).__name__}).",
            final_url=safe_url,
            is_https=safe_url.startswith("https://"),
            platform=detect_platform(safe_url),
        )
