"""CSV report writer for vulnerability scan results."""

from __future__ import annotations

import csv
from pathlib import Path

from core.models import ScanResult


def write_csv(results: list[ScanResult], path: str) -> None:
	"""Write one CSV row per vulnerability with dependency context."""

	output_path = Path(path)
	output_path.parent.mkdir(parents=True, exist_ok=True)

	with output_path.open("w", encoding="utf-8", newline="") as handle:
		writer = csv.writer(handle)
		writer.writerow(
			[
				"dependency",
				"version",
				"ecosystem",
				"source",
				"scope",
				"risk_score",
				"cve_id",
				"severity",
				"cvss_score",
				"cvss_version",
				"description",
				"fixed_versions",
				"recommendation",
			]
		)

		for result in results:
			dep = result.dependency
			if result.vulnerabilities:
				for vuln in result.vulnerabilities:
					writer.writerow(
						[
							dep.name,
							dep.version or "",
							dep.ecosystem,
							dep.source,
							dep.scope,
							result.risk_score,
							vuln.cve_id,
							vuln.severity,
							vuln.cvss_score,
							vuln.cvss_version,
							vuln.description,
							",".join(vuln.fixed_versions),
							result.recommendation or "",
						]
					)
			else:
				writer.writerow(
					[
						dep.name,
						dep.version or "",
						dep.ecosystem,
						dep.source,
						dep.scope,
						result.risk_score,
						"",
						"NONE",
						"",
						"",
						"No vulnerabilities found",
						"",
						result.recommendation or "",
					]
				)

