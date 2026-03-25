"""Console output utilities for scan results."""

from __future__ import annotations

import os
from core.dependency_graph import DependencyGraph
from core.models import ScanResult, Vulnerability

_RESET = "\033[0m"
_BOLD = "\033[1m"
_SEVERITY_COLORS = {
	"LOW": "\033[32m",
	"MEDIUM": "\033[33m",
	"HIGH": "\033[31m",
	"CRITICAL": "\033[35m",
	"UNKNOWN": "\033[36m",
}


def supports_color(stream) -> bool:
	"""Return True when ANSI colors should be used for console output."""

	if os.getenv("NO_COLOR"):
		return False
	if os.getenv("FORCE_COLOR"):
		return True
	return bool(getattr(stream, "isatty", lambda: False)())


def _colorize(text: str, color: str, use_color: bool) -> str:
	if not use_color:
		return text
	return f"{color}{text}{_RESET}"


def print_summary(results: list[ScanResult], use_color: bool = False) -> None:
	"""Print an aggregate summary of scan results to stdout."""

	total_dependencies = len(results)
	vulnerable_dependencies = sum(1 for r in results if r.vulnerabilities)
	total_vulns = sum(len(r.vulnerabilities) for r in results)
	highest_risk = max((r.risk_score for r in results), default=0.0)

	print("=" * 72)
	print(_colorize("SCA Scan Summary", _BOLD, use_color))
	print("=" * 72)
	print(f"Dependencies analyzed     : {total_dependencies}")
	print(f"Dependencies vulnerable   : {vulnerable_dependencies}")
	print(f"Total vulnerabilities     : {total_vulns}")
	print(f"Highest risk score        : {highest_risk}")
	print("=" * 72)


def print_top_vulnerabilities(results: list[ScanResult], limit: int = 10, use_color: bool = False) -> None:
	"""Print top vulnerabilities sorted by CVSS score descending."""

	rows: list[tuple[str, str | None, Vulnerability]] = []
	for result in results:
		for vuln in result.vulnerabilities:
			rows.append((result.dependency.name, result.dependency.version, vuln))

	if not rows:
		print("No vulnerabilities found.")
		return

	rows.sort(key=lambda row: row[2].cvss_score, reverse=True)
	print("Top Vulnerabilities")
	print("-" * 72)
	for idx, (dep_name, dep_version, vuln) in enumerate(rows[:limit], start=1):
		severity = vuln.severity.upper()
		severity_text = _colorize(
			f"{severity:8}",
			_SEVERITY_COLORS.get(severity, "\033[37m"),
			use_color,
		)
		print(
			f"{idx:>2}. {vuln.cve_id} | {severity_text} | CVSS {vuln.cvss_score:<4} "
			f"| {dep_name}=={dep_version or 'unknown'}"
		)


def print_dependency_tree(graph: DependencyGraph, use_color: bool = False) -> None:
	"""Print a compact transitive dependency tree when edge data is available.

	Only shown when graph edges exist (i.e. a lockfile or dependency-tree source
	was found).  No full transitive resolution is claimed.
	"""

	data = graph.as_dict()
	edges: dict[str, list[str]] = data["edges"]
	nodes: dict[str, dict] = data["nodes"]

	if not edges:
		return

	print()
	print(_colorize("Transitive Dependency Relationships", _BOLD, use_color))
	print("-" * 72)
	print("(Based on lockfile / dependency-tree sources — partial coverage)")
	for parent_key in sorted(edges.keys()):
		children = edges[parent_key]
		if not children:
			continue
		parent_node = nodes.get(parent_key, {})
		parent_label = f"{parent_node.get('name', parent_key)} ({parent_node.get('version') or 'unknown'})"
		print(f"  {parent_label}")
		for child_key in sorted(children):
			child_node = nodes.get(child_key, {})
			child_label = f"{child_node.get('name', child_key)} ({child_node.get('version') or 'unknown'})"
			print(f"    -> {child_label}")

