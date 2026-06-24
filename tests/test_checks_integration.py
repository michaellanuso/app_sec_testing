"""
Integration tests that spin up the intentionally-vulnerable local
Flask test target and verify the scanner's checks correctly identify
known, seeded vulnerabilities. This both validates the scanner and
serves as a regression test if checks.py is modified later.
"""
import multiprocessing
import time

import pytest
import requests

from core import HttpClient, Crawler
from checks import check_xss, check_security_headers

TEST_PORT = 8899
BASE_URL = f"http://127.0.0.1:{TEST_PORT}"


def _run_flask_app():
    import sys
    sys.path.insert(0, "test_target")
    from vulnerable_app import app
    app.run(port=TEST_PORT)


@pytest.fixture(scope="module")
def live_target():
    proc = multiprocessing.Process(target=_run_flask_app, daemon=True)
    proc.start()
    for _ in range(20):
        try:
            requests.get(BASE_URL, timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.25)
    yield BASE_URL
    proc.terminate()


def test_xss_check_detects_seeded_vulnerability(live_target):
    client = HttpClient(delay=0.05)
    crawler = Crawler(client, live_target, max_pages=5)
    pages = crawler.crawl()

    forms = []
    for url, soup in pages.items():
        forms.extend(Crawler.extract_forms(soup, url))

    assert len(forms) >= 1, "Expected the test target to expose at least one form"

    findings = check_xss(client, forms)
    assert any(f.check == "xss" for f in findings), "Expected the seeded reflected XSS to be detected"


def test_security_headers_check_flags_missing_headers(live_target):
    client = HttpClient(delay=0.05)
    findings = check_security_headers(client, live_target)
    titles = [f.title for f in findings]
    assert any("Content-Security-Policy" in t for t in titles)
