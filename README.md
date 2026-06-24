# app_sec_testing

Active web application security scanner with scope-locked crawling,
SQL injection / XSS testing, security header analysis, and
client-ready HTML + JSON reporting.

Built as a portfolio / freelance offering by a cybersecurity
practitioner targeting SOC analyst and security engineering work.

> ⚠️ **Authorized testing only.** This tool sends active attack-style
> payloads to the target application. Only run it against systems you
> own or have explicit written authorization to test. Unauthorized
> scanning of third-party systems may violate computer-crime laws
> (e.g. the U.S. Computer Fraud and Abuse Act, or local equivalents)
> regardless of intent. The tool will refuse to run without an
> explicit `--i-have-authorization` flag.

## Features

| Check | Type | Description |
|---|---|---|
| SQL Injection | Active | Error-based, boolean-based, and time-based detection against discovered forms |
| Reflected XSS | Active | Submits payloads and verifies unescaped reflection in the response |
| Security Headers | Passive | CSP, X-Frame-Options, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookie Flags | Passive | Secure / HttpOnly flag presence |
| Server Disclosure | Passive | Flags version-revealing `Server` headers |
| Crawler | — | Scope-locked (single domain), configurable page limit and request delay |
| Reporting | — | JSON (automation/integration) + styled HTML (client deliverable) |

## Architecture

```
core.py      Authorization gate, rate-limited HTTP client, crawler, Finding/ScanResult model
checks.py    SQLi / XSS / header vulnerability checks (each returns list[Finding])
report.py    JSON + HTML report generation
scanner.py   CLI entry point
test_target/ Intentionally vulnerable Flask app, for local testing only
tests/       Unit tests
```

Checks are modular — each takes an `HttpClient` plus crawled forms/pages
and returns `Finding` objects, so new checks (CSRF, auth testing, open
redirect, etc.) can be added without touching the core engine.

## Installation

```bash
git clone https://github.com/michaellanuso/app_sec_testing.git
cd app_sec_testing
pip install -r requirements.txt
```

Requires Python 3.10+.

## Usage

```bash
python scanner.py --url https://staging.example.com --i-have-authorization
```

Common options:

```bash
python scanner.py \
  --url https://staging.example.com \
  --i-have-authorization \
  --max-pages 40 \
  --delay 1.0 \
  --output-json report.json \
  --output-html report.html \
  -v
```

| Flag | Default | Description |
|---|---|---|
| `--url` | required | Target base URL |
| `--i-have-authorization` | required | Confirms you are authorized to test the target |
| `--max-pages` | 25 | Max pages crawled within scope |
| `--delay` | 0.5 | Seconds between requests (rate limiting) |
| `--timeout` | 10 | Per-request timeout (seconds) |
| `--no-verify-tls` | off | Disable TLS certificate verification |
| `--skip-sqli` / `--skip-xss` / `--skip-headers` | off | Skip individual check categories |
| `--output-json` / `--output-html` | `scan_report.json` / `.html` | Report output paths |
| `-v` | off | Verbose logging |

## Testing it locally (safe sandbox)

An intentionally vulnerable Flask app is included so you can see the
scanner detect real issues without touching a live target:

```bash
pip install flask
python test_target/vulnerable_app.py &
python scanner.py --url http://127.0.0.1:8899 --i-have-authorization
```

## Sample output

The HTML report groups findings by severity (Critical/High/Medium/Low/Info)
with evidence and remediation guidance for each finding — designed to be
handed directly to a client.

## Roadmap

- [ ] Authenticated / session-based scanning (login flow support)
- [ ] CSRF token detection and handling
- [ ] Broader SQL error-fingerprint coverage across DB engines
- [ ] PDF report export
- [ ] Open redirect / SSRF checks

## Legal & Ethical Use

This tool is provided for educational purposes and authorized security
testing only. The author assumes no liability for misuse. See [LICENSE](LICENSE).

## License

MIT — see [LICENSE](LICENSE).
