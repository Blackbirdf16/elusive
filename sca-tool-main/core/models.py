"""Core datamodels used across analyzers, scanner, and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field




@dataclass(slots=True)
class Dependency:
	"""
	A discovered software dependency from any supported ecosystem.
	If the same dependency is found from multiple sources, provenance records all sources.
	"""

	name: str
	version: str | None
	ecosystem: str
	source: str
	scope: str = "production"
	group: str | None = None
	artifact: str | None = None
	raw_spec: str | None = None
	provenance: list[str] = field(default_factory=list)  # List of sources where found
	confidence: str = "high"  # 'high' (manifest), 'low' (source-only)


@dataclass(slots=True)
class Vulnerability:
	"""A normalized vulnerability associated with a dependency."""

	cve_id: str
	description: str
	cvss_score: float
	severity: str
	cvss_version: str
	affected: bool = True
	references: list[str] = field(default_factory=list)
	fixed_versions: list[str] = field(default_factory=list)
	exploit_available: bool = False



@dataclass(slots=True)
class ScanResult:
	"""Aggregated result for one dependency after vulnerability analysis."""

	dependency: Dependency
	vulnerabilities: list[Vulnerability]
	risk_score: float = 0.0
	recommendation: str | None = None
	confidence: str = "high"  # Propagated from dependency

