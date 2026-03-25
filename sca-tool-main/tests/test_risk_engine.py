"""Pytest skeletons for core.risk_engine."""

from __future__ import annotations

from core.models import Vulnerability
from core.risk_engine import RiskEngine


def _vuln(score: float, severity: str = "HIGH", exploit: bool = False) -> Vulnerability:
	return Vulnerability(
		cve_id="CVE-TEST-0001",
		description="test",
		cvss_score=score,
		severity=severity,
		cvss_version="3.1",
		exploit_available=exploit,
	)


def test_compute_risk_no_vulnerabilities_is_zero() -> None:
	engine = RiskEngine()
	assert engine.compute_risk([]) == 0.0


def test_compute_risk_production_higher_than_development() -> None:
	engine = RiskEngine()
	vulns = [_vuln(8.0)]
	prod = engine.compute_risk(vulns, scope="production", business_impact=3)
	dev = engine.compute_risk(vulns, scope="development", business_impact=3)
	assert prod > dev


def test_compute_risk_exploit_bonus_applies() -> None:
	engine = RiskEngine()
	no_exploit = engine.compute_risk([_vuln(7.0, exploit=False)])
	with_exploit = engine.compute_risk([_vuln(7.0, exploit=True)])
	assert with_exploit > no_exploit


def test_compute_risk_popularity_increases_score_for_high_usage_packages() -> None:
	engine = RiskEngine()
	vulns = [_vuln(7.0)]
	common_pkg_score = engine.compute_risk(
		vulns,
		scope="production",
		business_impact=3,
		dependency_name="requests",
		ecosystem="python",
	)
	unknown_pkg_score = engine.compute_risk(
		vulns,
		scope="production",
		business_impact=3,
		dependency_name="totally-unknown-lib",
		ecosystem="python",
	)
	assert common_pkg_score > unknown_pkg_score


def test_compute_risk_popularity_defaults_to_neutral_when_missing_identity() -> None:
	engine = RiskEngine()
	vulns = [_vuln(7.0)]
	neutral_from_missing = engine.compute_risk(vulns)
	neutral_from_unknown = engine.compute_risk(
		vulns,
		dependency_name="unknown",
		ecosystem="python",
	)
	assert neutral_from_missing == neutral_from_unknown


def test_popularity_weight_can_be_disabled() -> None:
	vulns = [_vuln(7.0)]
	weighted = RiskEngine(popularity_weight=0.15).compute_risk(
		vulns,
		dependency_name="requests",
		ecosystem="python",
	)
	unweighted = RiskEngine(popularity_weight=0.0).compute_risk(
		vulns,
		dependency_name="requests",
		ecosystem="python",
	)
	assert weighted > unweighted


def test_severity_bucket_thresholds() -> None:
	engine = RiskEngine()
	assert engine.severity_bucket(0.0) == "NONE"
	assert engine.severity_bucket(3.5) == "LOW"
	assert engine.severity_bucket(5.0) == "MEDIUM"
	assert engine.severity_bucket(7.2) == "HIGH"
	assert engine.severity_bucket(9.1) == "CRITICAL"

