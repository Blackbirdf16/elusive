"""Pytest skeletons for outputs.sarif_reporter."""

from __future__ import annotations

import json
from pathlib import Path

from core.models import Dependency, ScanResult, Vulnerability
from outputs.sarif_reporter import write_sarif


def _scan_result_with_vulns(cve_ids: list[str]) -> ScanResult:
    dep = Dependency(
        name="requests",
        version="2.31.0",
        ecosystem="python",
        source="requirements.txt",
        scope="production",
    )
    vulns = [
        Vulnerability(
            cve_id=cve_id,
            description="test vulnerability",
            cvss_score=7.5,
            severity="HIGH",
            cvss_version="3.1",
        )
        for cve_id in cve_ids
    ]
    return ScanResult(dependency=dep, vulnerabilities=vulns, risk_score=8.0)


def test_write_sarif_creates_file_and_valid_structure(tmp_path: Path) -> None:
    output = tmp_path / "report.sarif"
    results = [_scan_result_with_vulns(["CVE-TEST-0001", "CVE-TEST-0002"])]

    write_sarif(results, str(output))

    assert output.exists()
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "sca_tool"
    assert len(data["runs"][0]["results"]) == 2


def test_write_sarif_empty_results_document(tmp_path: Path) -> None:
    output = tmp_path / "empty.sarif"
    dep = Dependency(name="flask", version="3.0.0", ecosystem="python", source="requirements.txt")
    results = [ScanResult(dependency=dep, vulnerabilities=[], risk_score=0.0)]

    write_sarif(results, str(output))

    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "sca_tool"
    assert data["runs"][0]["results"] == []
