"""Minimal Flask web UI for running SCA scans interactively."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, render_template_string, request

from config import load_config
from core.scanner import Scanner

app = Flask(__name__)

PAGE_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>SCA Tool UI</title>
	<style>
		body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; background: #f6f8fa; color: #1f2328; }
		h1 { margin-bottom: 8px; }
		.muted { color: #57606a; }
		.card { background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 16px; margin: 14px 0; }
		.row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
		input[type=text], input[type=number] { padding: 8px; border: 1px solid #d0d7de; border-radius: 6px; }
		button { background: #0969da; color: #fff; border: 0; border-radius: 6px; padding: 8px 12px; cursor: pointer; }
		table { width: 100%; border-collapse: collapse; margin-top: 8px; }
		th, td { border-top: 1px solid #d8dee4; text-align: left; padding: 8px 6px; }
		th { font-size: 13px; color: #57606a; }
		.sev-CRITICAL { color: #a40e26; font-weight: 600; }
		.sev-HIGH { color: #cf222e; font-weight: 600; }
		.sev-MEDIUM { color: #9a6700; font-weight: 600; }
		.sev-LOW { color: #1a7f37; font-weight: 600; }
		.tree { white-space: pre-wrap; font-family: Consolas, Menlo, monospace; margin: 0; }
	</style>
</head>
<body>
	<h1>SCA Tool Web UI</h1>
	<p class="muted">Runs the current scanner capabilities (including lockfile/dependency-tree based transitive graph support).</p>

	<div class="card">
		<form method="post" class="row">
			<label>Project path</label>
			<input type="text" name="project_path" value="{{ project_path }}" size="52">
			<label>Business impact (1..5)</label>
			<input type="number" min="1" max="5" name="business_impact" value="{{ business_impact }}">
			<button type="submit">Scan</button>
		</form>
		{% if message %}
			<p class="muted">{{ message }}</p>
		{% endif %}
	</div>

	{% if summary %}
		<div class="card">
			<h3>Summary</h3>
			<p><strong>Dependencies:</strong> {{ summary.total_dependencies }} | <strong>Vulnerable:</strong> {{ summary.vulnerable_dependencies }} | <strong>Total vulnerabilities:</strong> {{ summary.total_vulnerabilities }} | <strong>Highest risk:</strong> {{ summary.highest_risk }}</p>
		</div>

		<div class="card">
			<h3>Top Findings</h3>
			{% if findings %}
			<table>
				<thead>
					<tr><th>#</th><th>CVE</th><th>Severity</th><th>CVSS</th><th>Dependency</th></tr>
				</thead>
				<tbody>
					{% for row in findings %}
					<tr>
						<td>{{ loop.index }}</td>
						<td>{{ row.cve_id }}</td>
						<td class="sev-{{ row.severity }}">{{ row.severity }}</td>
						<td>{{ row.cvss_score }}</td>
						<td>{{ row.dependency }}</td>
					</tr>
					{% endfor %}
				</tbody>
			</table>
			{% else %}
				<p>No vulnerabilities found.</p>
			{% endif %}
		</div>

		{% if graph_lines %}
		<div class="card">
			<h3>Transitive Dependency Tree (Best Effort)</h3>
			<p class="muted">Derived from currently supported lockfile/dependency-tree sources in scanner.</p>
			<pre class="tree">{{ graph_lines|join('\n') }}</pre>
		</div>
		{% endif %}
	{% endif %}
</body>
</html>
"""


def _build_summary(results: list) -> dict[str, object]:
	total_dependencies = len(results)
	vulnerable_dependencies = sum(1 for r in results if r.vulnerabilities)
	total_vulnerabilities = sum(len(r.vulnerabilities) for r in results)
	highest_risk = round(max((r.risk_score for r in results), default=0.0), 2)
	return {
		"total_dependencies": total_dependencies,
		"vulnerable_dependencies": vulnerable_dependencies,
		"total_vulnerabilities": total_vulnerabilities,
		"highest_risk": highest_risk,
	}


def _top_findings(results: list, limit: int = 20) -> list[dict[str, object]]:
	rows: list[dict[str, object]] = []
	for result in results:
		for vuln in result.vulnerabilities:
			rows.append(
				{
					"cve_id": vuln.cve_id,
					"severity": vuln.severity.upper(),
					"cvss_score": vuln.cvss_score,
					"dependency": f"{result.dependency.name}=={result.dependency.version or 'unknown'}",
				}
			)
	rows.sort(key=lambda row: row["cvss_score"], reverse=True)
	return rows[:limit]


@app.route("/", methods=["GET", "POST"])
def index() -> str:
	project_path = "."
	business_impact = 3
	message = ""
	summary = None
	findings: list[dict[str, object]] = []
	graph_lines: list[str] = []

	if request.method == "POST":
		project_path = (request.form.get("project_path") or ".").strip() or "."
		raw_impact = request.form.get("business_impact") or "3"
		try:
			business_impact = max(1, min(5, int(raw_impact)))
		except ValueError:
			business_impact = 3

		root = Path(project_path)
		if not root.exists():
			message = f"Project path does not exist: {project_path}"
		else:
			scanner = Scanner(load_config())
			results = scanner.scan(str(root), business_impact=business_impact)
			summary = _build_summary(results)
			findings = _top_findings(results)
			graph_lines = scanner.last_dependency_graph.to_tree_lines()
			message = f"Scan completed for {project_path}."

	return render_template_string(
		PAGE_TEMPLATE,
		project_path=project_path,
		business_impact=business_impact,
		message=message,
		summary=summary,
		findings=findings,
		graph_lines=graph_lines,
	)


if __name__ == "__main__":
	app.run(host="127.0.0.1", port=5000, debug=False)
