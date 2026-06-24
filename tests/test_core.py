import pytest
from core import require_authorization, AuthorizationError, Finding, Severity, ScanResult


def test_authorization_gate_blocks_unconfirmed():
    with pytest.raises(AuthorizationError):
        require_authorization("https://example.com", confirmed=False)


def test_authorization_gate_allows_confirmed():
    # Should not raise
    require_authorization("https://example.com", confirmed=True)


def test_finding_to_dict_serializes_severity_as_string():
    f = Finding(
        check="xss",
        severity=Severity.HIGH,
        title="Test finding",
        description="desc",
        url="https://example.com/page",
    )
    d = f.to_dict()
    assert d["severity"] == "high"
    assert d["title"] == "Test finding"


def test_scan_result_summary_counts_by_severity():
    result = ScanResult(target="https://example.com", started_at="2026-01-01T00:00:00")
    result.add(Finding(check="xss", severity=Severity.HIGH, title="a", description="d", url="u"))
    result.add(Finding(check="sqli", severity=Severity.CRITICAL, title="b", description="d", url="u"))
    result.add(Finding(check="headers", severity=Severity.LOW, title="c", description="d", url="u"))

    summary = result.summary()
    assert summary["high"] == 1
    assert summary["critical"] == 1
    assert summary["low"] == 1
    assert summary["medium"] == 0


def test_scan_result_to_dict_includes_findings():
    result = ScanResult(target="https://example.com", started_at="2026-01-01T00:00:00")
    result.add(Finding(check="xss", severity=Severity.HIGH, title="a", description="d", url="u"))
    d = result.to_dict()
    assert len(d["findings"]) == 1
    assert d["target"] == "https://example.com"
