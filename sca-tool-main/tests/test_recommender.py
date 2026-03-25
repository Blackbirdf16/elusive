"""Tests for recommendation generation and alternative library suggestions."""

from __future__ import annotations

from core.models import Dependency, ScanResult, Vulnerability
from core.recommender import recommend_for_result, suggest_alternative_libraries


def _result(name: str, ecosystem: str, score: float, fixed_versions: list[str] | None = None) -> ScanResult:
    dep = Dependency(name=name, version="1.0.0", ecosystem=ecosystem, source="requirements.txt")
    vuln = Vulnerability(
        cve_id="CVE-TEST-ALT-1",
        description="test",
        cvss_score=score,
        severity="HIGH" if score >= 7.0 else "MEDIUM",
        cvss_version="3.1",
        fixed_versions=fixed_versions or [],
    )
    return ScanResult(dependency=dep, vulnerabilities=[vuln], risk_score=score)


def test_suggest_alternative_libraries_returns_known_python_matches() -> None:
    alts = suggest_alternative_libraries("python", "requests")
    assert "httpx" in alts


def test_recommendation_adds_alternatives_when_no_fixed_version() -> None:
    result = _result("requests", "python", 8.0, fixed_versions=[])
    rec = recommend_for_result(result)

    assert "Upgrade immediately" in rec
    assert "Consider migrating to:" in rec
    assert "httpx" in rec


def test_recommendation_prefers_fixed_versions_over_alternatives() -> None:
    result = _result("requests", "python", 8.0, fixed_versions=["2.32.0"])
    rec = recommend_for_result(result)

    assert "Suggested fix version(s): 2.32.0" in rec
    assert "Consider migrating to:" not in rec


def test_recommendation_no_known_alternative_still_returns_base_guidance() -> None:
    result = _result("some-unknown-lib", "python", 5.5, fixed_versions=[])
    rec = recommend_for_result(result)

    assert "Patch soon and monitor advisories." in rec
    assert "Consider migrating to:" not in rec
