"""
AppSec Scanner - Vulnerability Checks
=======================================
Each check takes a list of crawled pages / forms and an HttpClient,
and returns a list of Finding objects. Checks are intentionally
modular so new ones can be added without touching the core engine.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Optional

from core import Finding, Severity, HttpClient

logger = logging.getLogger("appsec_scanner")

# ---------------------------------------------------------------------------
# SQL Injection check (error-based + boolean-based + time-based heuristics)
# ---------------------------------------------------------------------------

SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"sqlstate\[",
    r"pg_query\(\):",
    r"ora-\d{5}",
    r"sqlite3\.OperationalError",
    r"microsoft access driver",
    r"odbc sql server driver",
]

SQLI_ERROR_PAYLOADS = ["'", "\"", "' OR '1'='1", "1' AND '1'='2"]
SQLI_BOOLEAN_TRUE = "1' OR '1'='1' -- "
SQLI_BOOLEAN_FALSE = "1' AND '1'='2' -- "
SQLI_TIME_PAYLOAD = "1' OR SLEEP(3) -- "
TIME_THRESHOLD_SECONDS = 2.5


def _submit_form(client: HttpClient, form: dict, field_name: str, payload: str,
                  baseline_values: Optional[dict] = None):
    data = baseline_values.copy() if baseline_values else {}
    for inp in form["inputs"]:
        data.setdefault(inp["name"], "test")
    data[field_name] = payload

    if form["method"] == "post":
        return client.post(form["action"], data=data)
    else:
        return client.get(form["action"], params=data)


def check_sqli(client: HttpClient, forms: list[dict]) -> list[Finding]:
    findings = []
    for form in forms:
        for inp in form["inputs"]:
            field_name = inp["name"]
            if inp["type"] in ("submit", "hidden", "button", "checkbox", "radio"):
                continue

            # 1. Error-based
            for payload in SQLI_ERROR_PAYLOADS:
                resp = _submit_form(client, form, field_name, payload)
                if resp is None:
                    continue
                body_lower = resp.text.lower()
                for pattern in SQL_ERROR_PATTERNS:
                    if re.search(pattern, body_lower):
                        findings.append(Finding(
                            check="sqli",
                            severity=Severity.CRITICAL,
                            title="SQL Injection (error-based)",
                            description=(
                                f"Submitting payload to parameter '{field_name}' triggered a "
                                f"database error message, indicating unsanitized input is "
                                f"reaching a SQL query."
                            ),
                            url=form["action"],
                            evidence=f"Payload: {payload!r} | Matched pattern: {pattern}",
                            parameter=field_name,
                            recommendation="Use parameterized queries / prepared statements; never concatenate user input into SQL.",
                        ))
                        break
                else:
                    continue
                break  # stop testing more error payloads on this field once confirmed

            # 2. Boolean-based (compare TRUE vs FALSE condition responses)
            resp_true = _submit_form(client, form, field_name, SQLI_BOOLEAN_TRUE)
            resp_false = _submit_form(client, form, field_name, SQLI_BOOLEAN_FALSE)
            if resp_true is not None and resp_false is not None:
                if (resp_true.status_code == 200 and resp_false.status_code == 200
                        and len(resp_true.text) != len(resp_false.text)
                        and abs(len(resp_true.text) - len(resp_false.text)) > 20):
                    findings.append(Finding(
                        check="sqli",
                        severity=Severity.HIGH,
                        title="Possible SQL Injection (boolean-based)",
                        description=(
                            f"Parameter '{field_name}' produced different response sizes for "
                            f"a TRUE vs FALSE SQL condition payload, suggesting the input "
                            f"influences query logic."
                        ),
                        url=form["action"],
                        evidence=(
                            f"TRUE payload len={len(resp_true.text)}, "
                            f"FALSE payload len={len(resp_false.text)}"
                        ),
                        parameter=field_name,
                        recommendation="Manually verify with a tool like sqlmap; if confirmed, switch to parameterized queries.",
                    ))

            # 3. Time-based
            start = time.time()
            resp_time = _submit_form(client, form, field_name, SQLI_TIME_PAYLOAD)
            elapsed = time.time() - start
            if resp_time is not None and elapsed > TIME_THRESHOLD_SECONDS:
                findings.append(Finding(
                    check="sqli",
                    severity=Severity.HIGH,
                    title="Possible SQL Injection (time-based)",
                    description=(
                        f"Submitting a SLEEP() payload to parameter '{field_name}' caused a "
                        f"response delay of {elapsed:.2f}s, suggesting the payload executed "
                        f"inside a SQL query."
                    ),
                    url=form["action"],
                    evidence=f"Payload: {SQLI_TIME_PAYLOAD!r} | Response time: {elapsed:.2f}s",
                    parameter=field_name,
                    recommendation="Manually verify; if confirmed, switch to parameterized queries immediately (CRITICAL).",
                ))
    return findings


# ---------------------------------------------------------------------------
# Reflected XSS check
# ---------------------------------------------------------------------------

XSS_MARKER = "xsschk9912"
XSS_PAYLOADS = [
    f"<script>/*{XSS_MARKER}*/alert(1)</script>",
    f"\"><img src=x onerror=alert('{XSS_MARKER}')>",
    f"'><svg onload=alert('{XSS_MARKER}')>",
]


def check_xss(client: HttpClient, forms: list[dict]) -> list[Finding]:
    findings = []
    for form in forms:
        for inp in form["inputs"]:
            field_name = inp["name"]
            if inp["type"] in ("submit", "hidden", "button", "checkbox", "radio"):
                continue

            for payload in XSS_PAYLOADS:
                resp = _submit_form(client, form, field_name, payload)
                if resp is None:
                    continue
                # Reflected *unescaped* means the raw payload string appears verbatim.
                if payload in resp.text:
                    findings.append(Finding(
                        check="xss",
                        severity=Severity.HIGH,
                        title="Reflected Cross-Site Scripting (XSS)",
                        description=(
                            f"Parameter '{field_name}' reflects attacker-controlled input "
                            f"back into the page without HTML-encoding, allowing script "
                            f"injection."
                        ),
                        url=form["action"],
                        evidence=f"Payload reflected verbatim: {payload!r}",
                        parameter=field_name,
                        recommendation="Context-aware output encoding (HTML entity encode); set a strict Content-Security-Policy.",
                    ))
                    break  # one confirmed payload per field is enough
    return findings


# ---------------------------------------------------------------------------
# Security headers check (passive - single request)
# ---------------------------------------------------------------------------

HEADER_CHECKS = {
    "Content-Security-Policy": (Severity.MEDIUM, "Mitigates XSS and data injection by restricting allowed content sources."),
    "X-Frame-Options": (Severity.MEDIUM, "Prevents clickjacking via iframe embedding."),
    "X-Content-Type-Options": (Severity.LOW, "Prevents MIME-sniffing attacks."),
    "Strict-Transport-Security": (Severity.MEDIUM, "Enforces HTTPS, mitigating downgrade/MITM attacks."),
    "Referrer-Policy": (Severity.LOW, "Controls how much referrer data leaks to other origins."),
    "Permissions-Policy": (Severity.LOW, "Restricts access to powerful browser features (camera, geolocation, etc.)."),
}


def check_security_headers(client: HttpClient, url: str) -> list[Finding]:
    findings = []
    resp = client.get(url)
    if resp is None:
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}

    for header, (severity, rationale) in HEADER_CHECKS.items():
        if header.lower() not in headers:
            findings.append(Finding(
                check="headers",
                severity=severity,
                title=f"Missing security header: {header}",
                description=f"The response does not set the '{header}' header. {rationale}",
                url=url,
                evidence=f"Response headers: {list(resp.headers.keys())}",
                recommendation=f"Add the '{header}' header with an appropriate restrictive policy.",
            ))

    # Cookie flags
    set_cookie = resp.headers.get("Set-Cookie", "")
    if set_cookie:
        if "secure" not in set_cookie.lower():
            findings.append(Finding(
                check="headers",
                severity=Severity.MEDIUM,
                title="Cookie missing Secure flag",
                description="A cookie was set without the Secure flag, allowing transmission over unencrypted HTTP.",
                url=url,
                evidence=set_cookie,
                recommendation="Set the Secure flag on all cookies (and HttpOnly, SameSite=Strict/Lax where applicable).",
            ))
        if "httponly" not in set_cookie.lower():
            findings.append(Finding(
                check="headers",
                severity=Severity.MEDIUM,
                title="Cookie missing HttpOnly flag",
                description="A cookie was set without HttpOnly, making it accessible to client-side JavaScript (and thus to XSS-based theft).",
                url=url,
                evidence=set_cookie,
                recommendation="Set the HttpOnly flag on session/auth cookies.",
            ))

    # Server banner disclosure
    server_header = resp.headers.get("Server")
    if server_header and any(char.isdigit() for char in server_header):
        findings.append(Finding(
            check="headers",
            severity=Severity.LOW,
            title="Server version disclosure",
            description=f"The 'Server' header discloses version information: '{server_header}'.",
            url=url,
            evidence=f"Server: {server_header}",
            recommendation="Suppress or genericize the Server header at the web server / reverse proxy level.",
        ))

    return findings
