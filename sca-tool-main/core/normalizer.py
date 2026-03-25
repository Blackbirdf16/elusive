"""Normalization utilities for dependencies and version specs."""

from __future__ import annotations

import re

from core.models import Dependency

_SPEC_RE = re.compile(r"^\s*(==|~=|>=|<=|>|<|!=)?\s*([^,;\s]+)?")


def normalize_version_text(version: str | None) -> str | None:
	"""Normalize a raw version token and drop wildcard markers."""

	if version is None:
		return None
	cleaned = version.strip()
	if not cleaned or cleaned == "*":
		return None
	return cleaned


def normalize_package_name(name: str) -> str:
	"""Normalize Python package names to canonical lower/hyphen style."""

	normalized = re.sub(r"[-_.]+", "-", name.strip().lower())
	return normalized


def parse_version_spec(spec: str) -> tuple[str | None, str | None]:
	"""Extract a simple operator and version from a version constraint string."""

	match = _SPEC_RE.match(spec or "")
	if not match:
		return None, None
	operator, version = match.group(1), match.group(2)
	return operator, version


def is_pinned_requirement(spec: str) -> bool:
	"""Return True when a requirement spec represents an exact pin (==)."""

	operator, _ = parse_version_spec(spec)
	return operator == "=="


def infer_scope_from_name_or_path(path_or_name: str) -> str:
	"""Infer likely dependency scope from path or identifier text."""

	lower = (path_or_name or "").lower()
	dev_indicators = {
		"test",
		"tests",
		"dev",
		"development",
		"docs",
		"lint",
		"typing",
		"mock",
		"debug",
	}
	return "development" if any(token in lower for token in dev_indicators) else "production"


def normalize_dependency(dep: Dependency) -> Dependency:
	"""Return a normalized dependency copy suitable for matching and dedupe."""

	ecosystem = dep.ecosystem.strip().lower()
	scope = dep.scope.strip().lower() if dep.scope else "production"

	if ecosystem == "python":
		normalized_name = normalize_package_name(dep.name)
	else:
		normalized_name = dep.name.strip().lower()

	version = normalize_version_text(dep.version)

	return Dependency(
		name=normalized_name,
		version=version,
		ecosystem=ecosystem,
		source=dep.source,
		scope=scope,
		group=dep.group.strip() if dep.group else None,
		artifact=dep.artifact.strip() if dep.artifact else None,
		raw_spec=dep.raw_spec.strip() if dep.raw_spec else None,
	)

