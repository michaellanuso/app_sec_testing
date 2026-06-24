#!/usr/bin/env python3
"""
AppSec Scanner - CLI
======================
Professional-grade (educational/portfolio) web application security
scanner. Performs scope-locked crawling, active SQLi/XSS testing
against discovered forms, and passive security header analysis.

USAGE
-----
    python scanner.py --url https://staging.example.com --i-have-authorization

    python scanner.py --url https://staging.example.com \\
        --i-have-authorization \\
        --max-pages 40 --delay 1.0 \\
        --output-json report.json --output-html report.html

LEGAL
-----
Only run this against systems you own or are explicitly authorized
(in writing) to test. Unauthorized scanning of third-party systems
may violate computer-crime laws (e.g. the Computer Fraud and Abuse
Act in the US, or equivalent laws elsewhere) regardless of intent.
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone

from core import HttpClient, Crawler, ScanResult, require_authorization, AuthorizationError
from checks import check_sqli, check_xss, check_security_headers
from report import write_json_report, write_html_report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Active web application security scanner (authorized testing only).",
    )
    parser.add_argument("--url", required=True, help="Target base URL, e.g. https://example.com")
    parser.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="Required flag confirming you own or are authorized to test the target.",
    )
    parser.add_argument("--max-pages", type=int, default=25, help="Max pages to crawl within scope (default: 25)")
    parser.add_argument("--delay", type=float, default=0.5, help="Delay between requests in seconds (default: 0.5)")
    parser.add_argument("--timeout", type=int, default=10, help="Per-request timeout in seconds (default: 10)")
    parser.add_argument("--no-verify-tls", action="store_true", help="Disable TLS certificate verification")
    parser.add_argument("--output-json", default="scan_report.json", help="Path to write JSON report")
    parser.add_argument("--output-html", default="scan_report.html", help="Path to write HTML report")
    parser.add_argument("--skip-sqli", action="store_true", help="Skip SQL injection checks")
    parser.add_argument("--skip-xss", action="store_true", help="Skip XSS checks")
    parser.add_argument("--skip-headers", action="store_true", help="Skip security header checks")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    return parser


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    logger = logging.getLogger("appsec_scanner")

    try:
        require_authorization(args.url, args.i_have_authorization)
    except AuthorizationError as e:
        logger.error(str(e))
        logger.error(
            "If you are authorized to test this target, re-run with --i-have-authorization."
        )
        return 1

    started_at = datetime.now(timezone.utc).isoformat()
    result = ScanResult(target=args.url, started_at=started_at)

    client = HttpClient(delay=args.delay, timeout=args.timeout, verify_tls=not args.no_verify_tls)

    logger.info(f"Starting scan of {args.url}")
    crawler = Crawler(client, args.url, max_pages=args.max_pages)
    pages = crawler.crawl()
    result.pages_crawled = len(pages)
    logger.info(f"Crawl complete: {len(pages)} page(s) in scope")

    all_forms = []
    for page_url, soup in pages.items():
        forms = Crawler.extract_forms(soup, page_url)
        all_forms.extend(forms)
    result.forms_tested = len(all_forms)
    logger.info(f"Discovered {len(all_forms)} form(s) across crawled pages")

    if all_forms:
        if not args.skip_sqli:
            logger.info("Running SQL injection checks...")
            for f in check_sqli(client, all_forms):
                result.add(f)
        if not args.skip_xss:
            logger.info("Running XSS checks...")
            for f in check_xss(client, all_forms):
                result.add(f)
    else:
        logger.info("No forms found in scope; skipping SQLi/XSS active checks.")

    if not args.skip_headers:
        logger.info("Running security header checks...")
        for f in check_security_headers(client, args.url):
            result.add(f)

    result.finished_at = datetime.now(timezone.utc).isoformat()

    write_json_report(result, args.output_json)
    write_html_report(result, args.output_html)

    summary = result.summary()
    logger.info(
        "Scan complete. Findings -> "
        f"critical={summary['critical']} high={summary['high']} "
        f"medium={summary['medium']} low={summary['low']} info={summary['info']}"
    )
    logger.info(f"Reports written: {args.output_json}, {args.output_html}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
