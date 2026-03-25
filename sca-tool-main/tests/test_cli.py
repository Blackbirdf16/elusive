"""Pytest skeletons for cli.py exit code behavior."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import cli
from core.models import Dependency, ScanResult, Vulnerability
from outputs.console_reporter import supports_color


def _scan_result_with_severity(severity: str, score: float) -> ScanResult:
    dep = Dependency(name="requests", version="2.31.0", ecosystem="python", source="requirements.txt")
    vuln = Vulnerability(
        cve_id="CVE-TEST-0001",
        description="test",
        cvss_score=score,
        severity=severity,
        cvss_version="3.1",
    )
    return ScanResult(dependency=dep, vulnerabilities=[vuln], risk_score=score)


def _scan_result_with_confidence(severity: str, score: float, confidence: str) -> ScanResult:
    dep = Dependency(
        name="requests",
        version="2.31.0",
        ecosystem="python",
        source="requirements.txt",
        confidence=confidence,
    )
    vuln = Vulnerability(
        cve_id="CVE-TEST-0002",
        description="test",
        cvss_score=score,
        severity=severity,
        cvss_version="3.1",
    )
    return ScanResult(
        dependency=dep,
        vulnerabilities=[vuln],
        risk_score=score,
        confidence=confidence,
    )


def test_cli_exit_code_zero_when_below_threshold(monkeypatch) -> None:
    class FakeScanner:
        def __init__(self, config):
            self.config = config

        def scan(self, project_root: str, business_impact: int = 3):
            return [_scan_result_with_severity("LOW", 2.0)]

    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", ".", "--format", "json", "--output", "outputs/test_cli_0.json", "--fail-on-severity", "HIGH"],
    )

    exit_code = cli.main()
    assert exit_code == 0


def test_cli_exit_code_one_when_meets_or_exceeds_threshold(monkeypatch) -> None:
    class FakeScanner:
        def __init__(self, config):
            self.config = config

        def scan(self, project_root: str, business_impact: int = 3):
            return [_scan_result_with_severity("HIGH", 8.0)]

    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", ".", "--format", "json", "--output", "outputs/test_cli_1.json", "--fail-on-severity", "HIGH"],
    )

    exit_code = cli.main()
    assert exit_code == 1


def test_cli_scans_multiple_projects(monkeypatch) -> None:
    called_projects: list[str] = []

    class FakeScanner:
        def __init__(self, config):
            self.config = config

        def scan(self, project_root: str, business_impact: int = 3):
            called_projects.append(project_root)
            if project_root.endswith("proj-b"):
                return [_scan_result_with_severity("HIGH", 8.0)]
            return [_scan_result_with_severity("LOW", 2.0)]

    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            "proj-a",
            "proj-b",
            "--format",
            "json",
            "--output",
            "outputs/test_cli_multi.json",
            "--fail-on-severity",
            "HIGH",
        ],
    )

    exit_code = cli.main()
    assert exit_code == 1
    assert called_projects == ["proj-a", "proj-b"]


def test_cli_fail_policy_ignores_low_confidence_by_default(monkeypatch) -> None:
    class FakeScanner:
        def __init__(self, config):
            self.config = config

        def scan(self, project_root: str, business_impact: int = 3):
            return [_scan_result_with_confidence("CRITICAL", 9.8, "low")]

    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            ".",
            "--format",
            "json",
            "--output",
            "outputs/test_cli_conf_default.json",
            "--fail-on-severity",
            "HIGH",
        ],
    )

    exit_code = cli.main()
    assert exit_code == 0


def test_cli_fail_policy_can_include_low_confidence(monkeypatch) -> None:
    class FakeScanner:
        def __init__(self, config):
            self.config = config

        def scan(self, project_root: str, business_impact: int = 3):
            return [_scan_result_with_confidence("CRITICAL", 9.8, "low")]

    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            ".",
            "--format",
            "json",
            "--output",
            "outputs/test_cli_conf_include_low.json",
            "--fail-on-severity",
            "HIGH",
            "--include-low-confidence-in-fail",
        ],
    )

    exit_code = cli.main()
    assert exit_code == 1


def test_scan_projects_prints_progress_when_enabled(capsys) -> None:
    class FakeScanner:
        def scan(self, project_root: str, business_impact: int = 3):
            return []

    cli._scan_projects(FakeScanner(), ["proj-a", "proj-b"], business_impact=3, show_progress=True)
    out = capsys.readouterr().out
    assert "[1/2] Scanning proj-a" in out
    assert "[2/2] Scanning proj-b" in out


def test_supports_color_honors_no_color_env(monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    stream = SimpleNamespace(isatty=lambda: True)
    assert supports_color(stream) is False
