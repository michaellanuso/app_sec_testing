"""
AppSec Scanner - Core Module
=============================
Authorization gating, scope control, crawling, and the shared Finding
data model used by all vulnerability checks.

IMPORTANT: This tool performs ACTIVE testing (it sends attack-style
payloads to the target). It must only be run against systems the
operator owns or is explicitly authorized to test. The authorization
gate below is not optional and should not be bypassed or removed
in deployed builds of this tool.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from urllib3.exceptions import InsecureRequestWarning
import warnings

warnings.filterwarnings("ignore", category=InsecureRequestWarning)

logger = logging.getLogger("appsec_scanner")


# ---------------------------------------------------------------------------
# Authorization gate
# ---------------------------------------------------------------------------

class AuthorizationError(Exception):
    """Raised when a scan is attempted without confirmed authorization."""


def require_authorization(target_url: str, confirmed: bool) -> None:
    """
    Hard gate: refuses to proceed unless the caller has explicitly
    confirmed they are authorized to test the target. CLI and any
    wrapper UI must obtain this confirmation from a human before
    passing confirmed=True.
    """
    if not confirmed:
        raise AuthorizationError(
            f"Refusing to scan '{target_url}': authorization not confirmed. "
            "Re-run with explicit authorization confirmation "
            "(see --i-have-authorization in the CLI)."
        )


# ---------------------------------------------------------------------------
# Severity / Finding model
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    check: str                 # e.g. "sqli", "xss", "headers"
    severity: Severity
    title: str
    description: str
    url: str
    evidence: str = ""
    parameter: Optional[str] = None
    recommendation: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str = ""
    pages_crawled: int = 0
    forms_tested: int = 0
    findings: list = field(default_factory=list)

    def add(self, finding: Finding):
        self.findings.append(finding)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "pages_crawled": self.pages_crawled,
            "forms_tested": self.forms_tested,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def summary(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


# ---------------------------------------------------------------------------
# Rate-limited HTTP client
# ---------------------------------------------------------------------------

class HttpClient:
    """Thin wrapper around requests with rate limiting and consistent headers."""

    def __init__(self, delay: float = 0.5, timeout: int = 10, verify_tls: bool = True,
                 user_agent: str = "AppSecScanner/1.0 (+authorized-testing)",
                 session: Optional[requests.Session] = None):
        self.delay = delay
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self._last_request = 0.0

    def _throttle(self):
        elapsed = time.time() - self._last_request
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self._last_request = time.time()

    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        self._throttle()
        try:
            return self.session.get(url, timeout=self.timeout, verify=self.verify_tls, **kwargs)
        except requests.RequestException as e:
            logger.warning(f"GET failed for {url}: {e}")
            return None

    def post(self, url: str, data: dict, **kwargs) -> Optional[requests.Response]:
        self._throttle()
        try:
            return self.session.post(url, data=data, timeout=self.timeout, verify=self.verify_tls, **kwargs)
        except requests.RequestException as e:
            logger.warning(f"POST failed for {url}: {e}")
            return None


# ---------------------------------------------------------------------------
# Scope-locked crawler
# ---------------------------------------------------------------------------

class Crawler:
    """
    Crawls within a single domain (scope-locked) up to max_pages,
    collecting page URLs and any forms found on them.
    """

    def __init__(self, client: HttpClient, base_url: str, max_pages: int = 25):
        self.client = client
        self.base_url = base_url
        self.base_domain = urlparse(base_url).netloc
        self.max_pages = max_pages
        self.visited: set[str] = set()
        self.pages: dict[str, BeautifulSoup] = {}

    def _in_scope(self, url: str) -> bool:
        return urlparse(url).netloc in ("", self.base_domain)

    def crawl(self) -> dict[str, BeautifulSoup]:
        queue = [self.base_url]
        while queue and len(self.visited) < self.max_pages:
            url = queue.pop(0)
            if url in self.visited:
                continue
            self.visited.add(url)

            resp = self.client.get(url)
            if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
                continue

            soup = BeautifulSoup(resp.text, "html.parser")
            self.pages[url] = soup
            logger.info(f"Crawled: {url} [{resp.status_code}]")

            for a in soup.find_all("a", href=True):
                next_url = urljoin(url, a["href"]).split("#")[0]
                if self._in_scope(next_url) and next_url not in self.visited:
                    queue.append(next_url)

        return self.pages

    @staticmethod
    def extract_forms(soup: BeautifulSoup, page_url: str) -> list[dict]:
        """Returns a list of {action, method, inputs:[{name,type}]} dicts."""
        forms = []
        for form in soup.find_all("form"):
            action = form.get("action") or page_url
            full_action = urljoin(page_url, action)
            method = (form.get("method") or "get").lower()
            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if name:
                    inputs.append({"name": name, "type": inp.get("type", "text")})
            forms.append({"action": full_action, "method": method, "inputs": inputs, "source_page": page_url})
        return forms
