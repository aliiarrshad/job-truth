"""Polite, SSRF-safe single-URL job page fetcher and HTML/JSON-LD extractor."""

from dataclasses import dataclass, field
from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx

from jobtruth.schemas import CompanyProfile, CompanyVerificationStatus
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


def _find_organization_ld(node: object) -> dict[str, object] | None:
    """Recursively search parsed JSON-LD for an Organization or Corporation block."""
    if isinstance(node, dict):
        node_type = node.get("@type")
        org_types = {"Organization", "Corporation", "LocalBusiness", "EducationalOrganization"}
        if node_type in org_types or (
            isinstance(node_type, list) and any(t in org_types for t in node_type)
        ):
            return node
        for key in ("@graph", "mainEntity", "publisher", "hiringOrganization"):
            if key in node:
                found = _find_organization_ld(node[key])
                if found:
                    return found
    elif isinstance(node, list):
        for item in node:
            found = _find_organization_ld(item)
            if found:
                return found
    return None


def parse_company_html(
    html_text: str,
    base_url: str,
    company_name: str | None = None,
) -> CompanyProfile:
    """Extract corporate intelligence, metadata, social footprint, and career links from HTML."""
    parser = _JobHTMLParser()
    parser.feed(html_text)

    domain = (urlparse(base_url).hostname or "").lower()
    is_https = base_url.lower().startswith("https://")

    # 1. Search for Schema.org Organization in JSON-LD
    org_ld: dict[str, object] | None = None
    for block in parser.json_ld_blocks:
        try:
            parsed_json = json.loads(block)
        except json.JSONDecodeError:
            continue
        org_ld = _find_organization_ld(parsed_json)
        if org_ld:
            break

    # 2. Extract or infer company name
    resolved_name = company_name
    if not resolved_name and org_ld:
        raw_name = org_ld.get("name") or org_ld.get("legalName")
        if isinstance(raw_name, str) and raw_name.strip():
            resolved_name = raw_name.strip()
    if not resolved_name:
        resolved_name = parser.meta_tags.get("og:site_name")
    if not resolved_name and parser.page_title:
        # e.g. "Stripe | Financial Infrastructure" -> "Stripe"
        split_title = re.split(r"[-|:•—]", parser.page_title, maxsplit=1)
        if split_title and split_title[0].strip():
            candidate = split_title[0].strip()
            if len(candidate) <= 40:
                resolved_name = candidate

    # 3. Description / About
    description: str | None = None
    if org_ld:
        raw_desc = org_ld.get("description")
        if isinstance(raw_desc, str) and raw_desc.strip():
            description = _strip_html_tags(raw_desc)
    if not description:
        description = (
            parser.meta_tags.get("og:description")
            or parser.meta_tags.get("description")
            or parser.meta_tags.get("twitter:description")
        )
    if not description:
        # Fallback to first coherent paragraph of visible text
        for part in parser.text_parts:
            if len(part) > 60 and not any(skip in part.lower() for skip in ("cookie", "javascript", "privacy policy")):
                description = part[:300]
                break

    # 4. Headquarters / Location
    headquarters: str | None = None
    if org_ld:
        addr = org_ld.get("address")
        if isinstance(addr, dict):
            parts = [
                str(addr.get(k, "")).strip()
                for k in ("streetAddress", "addressLocality", "addressRegion", "addressCountry")
            ]
            headquarters = ", ".join(p for p in parts if p) or None
        elif isinstance(addr, str) and addr.strip():
            headquarters = addr.strip()

    # 5. Founding Year
    founding_year: str | None = None
    if org_ld:
        raw_founding = org_ld.get("foundingDate")
        if raw_founding:
            founding_year = str(raw_founding)[:4]

    # 6. Industry / Keywords
    industry: str | None = None
    if org_ld:
        raw_ind = org_ld.get("industry") or org_ld.get("knowsAbout")
        if isinstance(raw_ind, str) and raw_ind.strip():
            industry = raw_ind.strip()
        elif isinstance(raw_ind, list) and raw_ind:
            industry = ", ".join(str(i) for i in raw_ind[:3])
    if not industry:
        raw_kw = parser.meta_tags.get("keywords")
        if raw_kw:
            industry = ", ".join(k.strip() for k in raw_kw.split(",")[:4] if k.strip())

    # 7. Social Profiles
    social_profiles: list[str] = []
    social_patterns = (
        re.compile(r"https?://(?:www\.)?linkedin\.com/company/[A-Za-z0-9_-]+", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?github\.com/[A-Za-z0-9_-]+", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?(?:twitter\.com|x\.com)/[A-Za-z0-9_]+", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?facebook\.com/[A-Za-z0-9_.-]+", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?youtube\.com/(?:@[A-Za-z0-9_.-]+|c/[A-Za-z0-9_.-]+|channel/[A-Za-z0-9_.-]+)", re.IGNORECASE),
    )

    # Check JSON-LD sameAs
    if org_ld:
        same_as = org_ld.get("sameAs")
        if isinstance(same_as, str):
            same_as = [same_as]
        if isinstance(same_as, list):
            for s in same_as:
                if isinstance(s, str) and s.startswith(("http://", "https://")):
                    if s not in social_profiles:
                        social_profiles.append(s)

    # Check links in HTML
    ignored_paths = ("/sharer", "/share", "/intent", "/privacy", "/tos", "/login", "/signup", "/about", "/pricing")
    for href in parser.links:
        for pat in social_patterns:
            m = pat.search(href)
            if m:
                match_url = m.group(0)
                if not any(match_url.lower().endswith(p) for p in ignored_paths):
                    if match_url not in social_profiles and len(social_profiles) < 8:
                        social_profiles.append(match_url)

    # 8. Career Page URL
    career_page_url: str | None = None
    career_patterns = (
        re.compile(r"/careers\b", re.IGNORECASE),
        re.compile(r"/jobs\b", re.IGNORECASE),
        re.compile(r"/join-us\b", re.IGNORECASE),
        re.compile(r"/work-with-us\b", re.IGNORECASE),
        re.compile(r"boards\.greenhouse\.io", re.IGNORECASE),
        re.compile(r"jobs\.lever\.co", re.IGNORECASE),
        re.compile(r"myworkdayjobs\.com", re.IGNORECASE),
        re.compile(r"ashbyhq\.com", re.IGNORECASE),
    )
    for href in parser.links:
        if any(cp.search(href) for cp in career_patterns):
            career_page_url = urljoin(base_url, href)
            break

    # 9. Contact Emails
    contact_emails: list[str] = []
    if org_ld:
        raw_email = org_ld.get("email")
        if isinstance(raw_email, str) and _EMAIL_RE.fullmatch(raw_email.strip()):
            contact_emails.append(raw_email.strip().lower())

    for href in parser.links:
        if href.lower().startswith("mailto:"):
            clean = href[7:].split("?", maxsplit=1)[0].strip().lower()
            if _EMAIL_RE.fullmatch(clean) and clean not in contact_emails:
                contact_emails.append(clean)

    for em in _EMAIL_RE.findall(" ".join(parser.text_parts)):
        clean = em.lower()
        if not clean.endswith((".png", ".jpg", ".svg", "example.com")) and clean not in contact_emails:
            contact_emails.append(clean)
            if len(contact_emails) >= 5:
                break

    return CompanyProfile(
        name=resolved_name[:120] if resolved_name else None,
        website_url=base_url[:500],
        canonical_domain=domain or None,
        description=description[:600] if description else None,
        industry=industry[:120] if industry else None,
        headquarters=headquarters[:150] if headquarters else None,
        founding_year=founding_year,
        social_profiles=social_profiles[:8],
        contact_emails=contact_emails[:5],
        career_page_url=career_page_url[:500] if career_page_url else None,
        is_https=is_https,
        verification_status=CompanyVerificationStatus.REPUTABLE_DOMAIN if domain else CompanyVerificationStatus.NOT_AVAILABLE,
        verification_summary=f"Public corporate web presence identified on {domain}." if domain else None,
    )


async def fetch_company_profile(
    company_url: str,
    company_name: str | None = None,
    timeout_s: float = 3.5,
    transport: httpx.AsyncBaseTransport | None = None,
) -> CompanyProfile:
    """Politely fetch and synthesize public corporate details from an organization's website."""
    try:
        safe_url = validate_safe_url(company_url)
    except (SSRFBlockedError, HostResolutionError) as exc:
        domain = (urlparse(company_url).hostname or "").lower()
        return CompanyProfile(
            name=company_name,
            website_url=company_url,
            canonical_domain=domain or None,
            verification_status=CompanyVerificationStatus.UNVERIFIED_NO_ONLINE_PRESENCE,
            verification_summary=f"Could not reach company website ({exc}).",
        )

    domain = (urlparse(safe_url).hostname or "").lower()

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout_s,
            transport=transport,
        ) as client:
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
                    loc = resp.headers.get("location")
                    if not loc:
                        break
                    next_url = urljoin(current_url, loc)
                    current_url = validate_safe_url(next_url)
                    continue
                response = resp
                break

            if response is None or response.status_code >= 400:
                return CompanyProfile(
                    name=company_name,
                    website_url=safe_url,
                    canonical_domain=domain or None,
                    is_https=safe_url.startswith("https://"),
                    verification_status=CompanyVerificationStatus.UNVERIFIED_NO_ONLINE_PRESENCE,
                    verification_summary=f"Company website returned HTTP {response.status_code if response else 'timeout'}.",
                )

            raw_bytes = response.content[:500_000]
            encoding = response.encoding or "utf-8"
            html_text = raw_bytes.decode(encoding, errors="replace")

            return parse_company_html(
                html_text=html_text,
                base_url=current_url,
                company_name=company_name,
            )

    except (SSRFBlockedError, HostResolutionError, httpx.HTTPError) as exc:
        return CompanyProfile(
            name=company_name,
            website_url=safe_url,
            canonical_domain=domain or None,
            is_https=safe_url.startswith("https://"),
            verification_status=CompanyVerificationStatus.UNVERIFIED_NO_ONLINE_PRESENCE,
            verification_summary=f"Network error while scraping company details ({type(exc).__name__}).",
        )
