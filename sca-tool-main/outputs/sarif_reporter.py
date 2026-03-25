"""SARIF report writer for scan results."""

from __future__ import annotations

import json
from pathlib import Path

from core.models import Dependency, ScanResult, Vulnerability


def _level_from_severity(severity: str) -> str:
    """Map vulnerability severity into SARIF level values."""

    sev = (severity or "").upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def _artifact_uri_for_dependency(dep: Dependency) -> str:
    """Return a safe SARIF artifact URI for a dependency source."""

    source = (dep.source or "").strip()
    if not source:
        return "unknown"

    unusable_tokens = {"python_source", "<unknown>", "none", "null"}
    if source.lower() in unusable_tokens:
        return "unknown"

    looks_like_path = any(sep in source for sep in ("/", "\\")) or "." in Path(source).name
    if looks_like_path:
        try:
            return Path(source).as_posix()
        except Exception:
            return "unknown"

    return source


def _rule_for_vulnerability(vuln: Vulnerability) -> dict:
    """Build minimal SARIF rule metadata for a vulnerability."""

    description = vuln.description or "No description provided."
    return {
        "id": vuln.cve_id,
        "name": vuln.cve_id,
        "shortDescription": {"text": f"{vuln.cve_id} vulnerability"},
        "fullDescription": {"text": description},
        "properties": {
            "security-severity": str(vuln.cvss_score),
            "severity": vuln.severity,
            "cvssVersion": vuln.cvss_version,
        },
    }


def _result_for_vulnerability(scan_result: ScanResult, vuln: Vulnerability) -> dict:
    """Build one SARIF result entry for one vulnerability."""

    dep = scan_result.dependency
    artifact_uri = _artifact_uri_for_dependency(dep)
    dep_version = dep.version or "unknown"

    return {
        "ruleId": vuln.cve_id,
        "level": _level_from_severity(vuln.severity),
        "message": {
            "text": (
                f"{dep.name} {dep_version} is affected by {vuln.cve_id} "
                f"(CVSS {vuln.cvss_score}, {vuln.severity})."
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                }
            }
        ],
        "properties": {
            "dependency": dep.name,
            "version": dep_version,
            "ecosystem": dep.ecosystem,
            "scope": dep.scope,
            "cvss_score": vuln.cvss_score,
            "cvss_version": vuln.cvss_version,
            "severity": vuln.severity,
            "risk_score": scan_result.risk_score,
        },
    }


def write_sarif(results: list[ScanResult], path: str) -> None:
    """Write minimal valid SARIF 2.1.0 report for discovered vulnerabilities."""

    rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for scan_result in results:
        for vuln in scan_result.vulnerabilities:
            if vuln.cve_id not in rules:
                rules[vuln.cve_id] = _rule_for_vulnerability(vuln)
            sarif_results.append(_result_for_vulnerability(scan_result, vuln))

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sca_tool",
                        "informationUri": "https://nvd.nist.gov/developers/vulnerabilities",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

