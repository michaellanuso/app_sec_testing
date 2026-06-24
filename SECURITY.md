# Security Policy

## Scope

`app_sec_testing` is itself a security testing tool. This policy covers
vulnerabilities *in the tool* (e.g. a bug that breaks the authorization
gate, or a code-execution issue in report generation) — not vulnerabilities
that the tool is designed to find in third-party targets.

## Reporting a vulnerability

If you find a security issue in this project (for example, a way to
bypass the `--i-have-authorization` gate, or an injection issue in the
HTML report generator), please open a private security advisory via
GitHub's "Security" tab rather than a public issue, or contact the
maintainer directly.

## Responsible use reminder

This tool performs active testing (SQL injection and XSS payload
submission) against target applications. Only use it against systems
you own or are explicitly authorized in writing to test.
