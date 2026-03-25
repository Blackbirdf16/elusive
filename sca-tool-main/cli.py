"""Command-line interface for the modular SCA tool."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import sys

from config import load_config
from core.scanner import Scanner
from outputs.console_reporter import print_dependency_tree, print_summary, print_top_vulnerabilities, supports_color
from outputs.csv_reporter import write_csv
from outputs.html_reporter import write_html
from outputs.json_reporter import write_json
from outputs.sarif_reporter import write_sarif

_SEVERITY_RANK = {
	"NONE": 0,
	"LOW": 1,
	"MEDIUM": 2,
	"HIGH": 3,
	"CRITICAL": 4,
}


def _parse_args() -> argparse.Namespace:
	parser = argparse.ArgumentParser(description="Python/Maven SCA base scanner")
	parser.add_argument("projects", nargs="*", default=["."], help="One or more project paths to scan")
	parser.add_argument(
		"--format",
		choices=["console", "json", "csv", "sarif", "html"],
		default=None,
		help="Output report format",
	)
	parser.add_argument("--output", default=None, help="Output file path for file-based reports")
	parser.add_argument(
		"--fail-on-severity",
		choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
		default=None,
		help="Exit 1 if any vulnerability matches or exceeds this severity",
	)
	parser.add_argument(
		"--include-low-confidence-in-fail",
		action="store_true",
		help="Include low-confidence findings when evaluating fail-on-severity",
	)
	parser.add_argument(
		"--business-impact",
		type=int,
		default=3,
		help="Business impact factor from 1..5 used in risk scoring",
	)
	parser.add_argument(
		"--top",
		type=int,
		default=10,
		help="How many top vulnerabilities to print in console mode",
	)
	parser.add_argument(
		"--log-level",
		choices=["DEBUG", "INFO", "WARNING", "ERROR"],
		default="INFO",
		help="Logging level",
	)
	parser.add_argument(
		"--no-color",
		action="store_true",
		help="Disable ANSI colors in console output",
	)
	parser.add_argument(
		"--no-progress",
		action="store_true",
		help="Disable per-project progress messages in console mode",
	)
	return parser.parse_args()


def _highest_severity(results, include_low_confidence: bool = False) -> str:
	highest = "NONE"
	for result in results:
		result_confidence = str(getattr(result, "confidence", "high") or "high").lower()
		if not include_low_confidence and result_confidence != "high":
			continue
		for vuln in result.vulnerabilities:
			sev = vuln.severity.upper()
			if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(highest, 0):
				highest = sev
	return highest


def _write_report(fmt: str, output_path: str | None, results, top: int, use_color: bool, graph=None) -> None:
	if fmt == "console":
		print_summary(results, use_color=use_color)
		print_top_vulnerabilities(results, limit=top, use_color=use_color)
		if graph is not None:
			print_dependency_tree(graph, use_color=use_color)
		return

	if not output_path:
		output_path = {
			"json": "outputs/report.json",
			"csv": "outputs/report.csv",
			"sarif": "outputs/report.sarif",
			"html": "outputs/report.html",
		}[fmt]

	if fmt == "json":
		write_json(results, output_path, graph=graph)
	elif fmt == "csv":
		write_csv(results, output_path)
	elif fmt == "sarif":
		write_sarif(results, output_path)
	elif fmt == "html":
		write_html(results, output_path, graph=graph)


def _scan_projects(
	scanner: Scanner,
	projects: list[str],
	business_impact: int,
	show_progress: bool = False,
) -> list:
	results = []
	total = len(projects)
	for idx, project in enumerate(projects, start=1):
		if show_progress:
			print(f"[{idx}/{total}] Scanning {project}")
		results.extend(scanner.scan(str(Path(project)), business_impact=business_impact))
	return results


def main() -> int:
	"""CLI entrypoint returning process exit code."""

	args = _parse_args()
	logging.basicConfig(
		level=getattr(logging, args.log_level),
		format="%(asctime)s %(levelname)s %(name)s: %(message)s",
	)

	if not 1 <= args.business_impact <= 5:
		raise SystemExit("--business-impact must be between 1 and 5")

	config = load_config()
	output_format = (args.format or config.default_output_format).lower()
	fail_threshold = (args.fail_on_severity or config.default_fail_on_severity).upper()
	use_color = output_format == "console" and not args.no_color and supports_color(sys.stdout)
	show_progress = output_format == "console" and not args.no_progress and len(args.projects) > 1

	scanner = Scanner(config)
	results = _scan_projects(
		scanner,
		args.projects,
		business_impact=args.business_impact,
		show_progress=show_progress,
	)

	_write_report(
		output_format,
		args.output,
		results,
		top=args.top,
		use_color=use_color,
		graph=getattr(scanner, "last_dependency_graph", None),
	)

	highest = _highest_severity(
		results,
		include_low_confidence=args.include_low_confidence_in_fail,
	)
	# Future improvement: add CI/CD fail modes with per-scope and per-ecosystem thresholds.
	should_fail = _SEVERITY_RANK.get(highest, 0) >= _SEVERITY_RANK.get(fail_threshold, 0)
	return 1 if should_fail and highest != "NONE" else 0


if __name__ == "__main__":
	raise SystemExit(main())

