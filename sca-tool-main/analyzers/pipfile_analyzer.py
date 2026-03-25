"""Dependency analyzer for Pipfile manifests."""

from __future__ import annotations

import logging
from pathlib import Path

from core.models import Dependency
from core.normalizer import normalize_dependency, parse_version_spec

logger = logging.getLogger(__name__)

try:
	import tomllib  # type: ignore[attr-defined]
except ModuleNotFoundError:  # pragma: no cover
	import toml as tomllib  # type: ignore[no-redef]


def _parse_pipfile_dep(name: str, value: object, source: str, scope: str) -> Dependency:
	raw_spec = None
	version = None

	if isinstance(value, str):
		raw_spec = value
	elif isinstance(value, dict):
		raw_spec = str(value.get("version") or "")
	else:
		raw_spec = str(value)

	op, parsed_version = parse_version_spec(raw_spec)
	if op == "==":
		version = parsed_version

	return normalize_dependency(
		Dependency(
			name=name,
			version=version,
			ecosystem="python",
			source=source,
			scope=scope,
			raw_spec=raw_spec,
		)
	)


def analyze_pipfile(path: str) -> list[Dependency]:
	"""Parse Pipfile sections [packages] and [dev-packages]."""

	pipfile_path = Path(path)
	if not pipfile_path.exists():
		return []

	try:
		data = tomllib.loads(pipfile_path.read_text(encoding="utf-8", errors="ignore"))
	except Exception as exc:
		logger.warning("Failed to parse %s: %s", pipfile_path, exc)
		return []

	dependencies: list[Dependency] = []
	seen: set[tuple[str, str | None, str, str]] = set()
	source = str(pipfile_path)

	for name, value in (data.get("packages") or {}).items():
		dep = _parse_pipfile_dep(name, value, source, "production")
		key = (dep.name, dep.version, dep.ecosystem, dep.source)
		if key not in seen:
			seen.add(key)
			dependencies.append(dep)

	for name, value in (data.get("dev-packages") or {}).items():
		dep = _parse_pipfile_dep(name, value, source, "development")
		key = (dep.name, dep.version, dep.ecosystem, dep.source)
		if key not in seen:
			seen.add(key)
			dependencies.append(dep)

	return dependencies

