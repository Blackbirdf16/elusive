"""HTML report writer for scan results."""

from __future__ import annotations

from html import escape
from pathlib import Path

from core.dependency_graph import DependencyGraph
from core.models import ScanResult


def _severity_class(severity: str) -> str:
	sev = (severity or "").upper()
	if sev == "CRITICAL":
		return "sev-critical"
	if sev == "HIGH":
		return "sev-high"
	if sev == "MEDIUM":
		return "sev-medium"
	if sev == "LOW":
		return "sev-low"
	return "sev-unknown"


def _summary(results: list[ScanResult]) -> tuple[int, int, int, float]:
	total_dependencies = len(results)
	vulnerable_dependencies = sum(1 for result in results if result.vulnerabilities)
	total_vulnerabilities = sum(len(result.vulnerabilities) for result in results)
	highest_risk_score = max((result.risk_score for result in results), default=0.0)
	return total_dependencies, vulnerable_dependencies, total_vulnerabilities, highest_risk_score


def _confidence_badge(confidence: str) -> str:
	color = "#2563eb" if confidence == "high" else "#b45309"
	label = "High" if confidence == "high" else "Low"
	return f"<span class='confidence-badge' style='background:{color};color:#fff;padding:2px 8px;border-radius:8px;font-size:12px;margin-left:8px;'>{label} confidence</span>"

def _version_badge(version: str | None) -> str:
	if version:
		return ""
	return "<span class='version-badge' style='background:#9ca3af;color:#fff;padding:2px 8px;border-radius:8px;font-size:12px;margin-left:8px;'>Version unknown</span>"

def _provenance_list(provenance: list[str]) -> str:
	if not provenance:
		return "<span class='provenance-list'>Source: unknown</span>"
	# Remove duplicates and empty
	prov_clean = [src for src in dict.fromkeys(provenance) if src]
	if not prov_clean:
		return "<span class='provenance-list'>Source: unknown</span>"
	return f"<span class='provenance-list'>Sources: {', '.join(escape(src) for src in prov_clean)}</span>"

def _render_dependency_section(result: ScanResult) -> str:
	dep = result.dependency
	vuln_count = len(result.vulnerabilities)
	confidence = getattr(result, "confidence", getattr(dep, "confidence", "high"))
	provenance = getattr(dep, "provenance", [dep.source] if dep.source else [])

	header = (
		f"<div class='dep-meta'>"
		f"<div><strong>Name:</strong> {escape(dep.name)}{_confidence_badge(confidence)}{_version_badge(dep.version)}</div>"
		f"<div><strong>Ecosystem:</strong> {escape(dep.ecosystem)}</div>"
		f"<div><strong>Scope:</strong> {escape(dep.scope)}</div>"
		f"<div>{_provenance_list(provenance)}</div>"
		f"<div><strong>Risk Score:</strong> {result.risk_score}</div>"
		f"<div><strong>Recommendation:</strong> {escape(result.recommendation or 'N/A')}</div>"
		f"</div>"
	)

	note = ""
	if confidence == "low":
		note = "<div class='uncertainty-note' style='color:#b45309;font-size:13px;margin-top:6px;'>Heuristic: This dependency was detected only from source code, not from a manifest. Results may be incomplete or less reliable.</div>"
	elif not dep.version:
		note = "<div class='uncertainty-note' style='color:#b45309;font-size:13px;margin-top:6px;'>Best-effort: Version is unknown, so vulnerability matching is less certain.</div>"

	if vuln_count == 0:
		return (
			f"<section class='dependency-card'>"
			f"<h3>{escape(dep.name)} ({escape(dep.version or 'unknown')})</h3>"
			f"{header}"
			f"<p class='no-vulns'>No vulnerabilities found for this dependency.</p>"
			f"{note}"
			f"</section>"
		)

	rows: list[str] = []
	for vuln in result.vulnerabilities:
		badge_class = _severity_class(vuln.severity)
		fixed_versions = ", ".join(vuln.fixed_versions) if vuln.fixed_versions else "N/A"
		rows.append(
			"<tr>"
			f"<td>{escape(vuln.cve_id)}</td>"
			f"<td><span class='badge {badge_class}'>{escape(vuln.severity)}</span></td>"
			f"<td>{vuln.cvss_score}</td>"
			f"<td>{escape(vuln.cvss_version)}</td>"
			f"<td>{escape((vuln.description or '')[:220])}</td>"
			f"<td>{escape(fixed_versions)}</td>"
			"</tr>"
		)

	table = (
		"<table>"
		"<thead><tr>"
		"<th>CVE ID</th><th>Severity</th><th>CVSS</th><th>CVSS Version</th>"
		"<th>Description</th><th>Fixed Versions</th>"
		"</tr></thead>"
		f"<tbody>{''.join(rows)}</tbody>"
		"</table>"
	)

	return (
		f"<section class='dependency-card'>"
		f"<h3>{escape(dep.name)} ({escape(dep.version or 'unknown')})</h3>"
		f"{header}"
		f"{table}"
		f"{note}"
		f"</section>"
	)


def _render_graph_section(graph: DependencyGraph) -> str:
	"""Render a transitive dependency relationships section if edges exist."""

	data = graph.as_dict()
	nodes: dict[str, dict] = data["nodes"]
	edges: dict[str, list] = data["edges"]

	# Only show the section when at least one edge was resolved from a lockfile source.
	if not edges:
		return ""

	rows: list[str] = []
	for parent_key in sorted(edges.keys()):
		children = edges[parent_key]
		if not children:
			continue
		parent_node = nodes.get(parent_key, {})
		parent_label = escape(
			f"{parent_node.get('name', parent_key)} ({parent_node.get('version') or 'unknown'})"
		)
		child_items = ""
		for child_key in sorted(children):
			child_node = nodes.get(child_key, {})
			child_label = escape(
				f"{child_node.get('name', child_key)} ({child_node.get('version') or 'unknown'})"
			)
			child_items += f"<li class='graph-child'>{child_label}</li>"
		rows.append(
			f"<li class='graph-parent'><span class='graph-pkg'>{parent_label}</span>"
			f"<ul>{child_items}</ul></li>"
		)

	return (
		"<section class='graph-section'>"
		"<h2>Transitive Dependency Relationships</h2>"
		"<p class='graph-note'>Derived from available lockfile or dependency-tree sources "
		"(Pipfile.lock, pip-compile annotations, or Maven dependency-tree.txt). "
		"Full transitive resolution is <strong>not</strong> performed by this tool.</p>"
		f"<ul class='graph-list'>{''.join(rows)}</ul>"
		"</section>"
	)


def write_html(results: list[ScanResult], path: str, graph: DependencyGraph | None = None) -> None:
	"""Write scan results to a self-contained, human-readable HTML file."""

	total_deps, vulnerable_deps, total_vulns, highest_risk = _summary(results)
	sections = "".join(_render_dependency_section(result) for result in results)
	graph_section = _render_graph_section(graph) if graph is not None else ""

	html = f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>SCA Scan Report</title>
  <style>
	body {{ font-family: Arial, sans-serif; margin: 24px; background: #f7f7f9; color: #1f2937; }}
	h1 {{ margin-bottom: 6px; }}
	.summary {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; margin-bottom: 16px; }}
	.summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; }}
	.dependency-card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; margin-bottom: 14px; }}
	.dep-meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 6px; margin-bottom: 10px; }}
	table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
	th, td {{ border: 1px solid #e5e7eb; padding: 8px; text-align: left; vertical-align: top; }}
	th {{ background: #f3f4f6; }}
	.badge {{ font-weight: 700; padding: 3px 8px; border-radius: 999px; display: inline-block; }}
	.sev-critical {{ background: #7f1d1d; color: #fff; }}
	.sev-high {{ background: #b91c1c; color: #fff; }}
	.sev-medium {{ background: #b45309; color: #fff; }}
	.sev-low {{ background: #065f46; color: #fff; }}
	.sev-unknown {{ background: #374151; color: #fff; }}
	.no-vulns {{ color: #065f46; font-weight: 700; }}
	.graph-section {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; margin-bottom: 14px; }}
	.graph-note {{ color: #6b7280; font-size: 13px; margin-bottom: 10px; }}
	.graph-list {{ list-style: none; padding: 0; margin: 0; }}
	.graph-parent {{ margin-bottom: 8px; }}
	.graph-pkg {{ font-weight: 700; }}
	.graph-parent > ul {{ list-style: none; margin: 4px 0 0 20px; padding: 0; }}
	.graph-child::before {{ content: '→ '; color: #6b7280; }}
  </style>
</head>
<body>
  <h1>SCA Scan Report</h1>
  <p>Human-readable dependency and vulnerability report.</p>

  <section class=\"summary\">
	<h2>Scan Summary</h2>
	<div class=\"summary-grid\">
	  <div><strong>Total dependencies:</strong> {total_deps}</div>
	  <div><strong>Vulnerable dependencies:</strong> {vulnerable_deps}</div>
	  <div><strong>Total vulnerabilities:</strong> {total_vulns}</div>
	  <div><strong>Highest risk score:</strong> {highest_risk}</div>
	</div>
  </section>

  {graph_section}
  {sections}
</body>
</html>
"""

	output_path = Path(path)
	output_path.parent.mkdir(parents=True, exist_ok=True)
	output_path.write_text(html, encoding="utf-8")

