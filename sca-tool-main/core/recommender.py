"""Recommendation helpers based on scan result severity."""

from __future__ import annotations

from core.models import ScanResult

# Curated, ecosystem-aware alternatives for common vulnerable libraries.
_ALTERNATIVE_LIBRARIES: dict[tuple[str, str], list[str]] = {
	("python", "requests"): ["httpx", "aiohttp"],
	("python", "flask"): ["fastapi", "django"],
	("python", "jinja2"): ["mako", "chameleon"],
	("python", "pyyaml"): ["ruamel.yaml"],
	("python", "pillow"): ["opencv-python", "imageio"],
	("maven", "log4j:log4j"): ["org.apache.logging.log4j:log4j-core", "ch.qos.logback:logback-classic"],
	("maven", "commons-collections:commons-collections"): ["org.apache.commons:commons-collections4"],
}


def suggest_alternative_libraries(ecosystem: str, package_name: str) -> list[str]:
	"""Return curated alternatives for a dependency name, if known."""

	key = (ecosystem.lower(), package_name.lower())
	return _ALTERNATIVE_LIBRARIES.get(key, [])


def recommend_for_result(scan_result: ScanResult) -> str:
	"""Return a practical remediation recommendation for a scan result."""

	vulns = scan_result.vulnerabilities
	if not vulns:
		return "No action needed."

	highest = max(v.cvss_score for v in vulns)
	fixed_versions = [fv for v in vulns for fv in v.fixed_versions if fv]
	alternatives = suggest_alternative_libraries(
		scan_result.dependency.ecosystem,
		scan_result.dependency.name,
	)
	# Future improvement: enrich patch recommendations using ecosystem-specific release metadata.
	fixed_note = f" Suggested fix version(s): {', '.join(sorted(set(fixed_versions)))}." if fixed_versions else ""
	alt_note = ""
	if alternatives and not fixed_versions:
		alt_note = f" Consider migrating to: {', '.join(alternatives)}."

	if highest >= 7.0:
		return f"Upgrade immediately and review production exposure.{fixed_note}{alt_note}"
	if highest >= 4.0:
		return f"Patch soon and monitor advisories.{fixed_note}{alt_note}"
	return f"Monitor and review during normal maintenance.{fixed_note}{alt_note}"

