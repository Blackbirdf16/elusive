"""Dependency analyzer for pyproject.toml files."""

from __future__ import annotations

import logging
from pathlib import Path

from packaging.requirements import Requirement

from core.models import Dependency
from core.normalizer import infer_scope_from_name_or_path, normalize_dependency, parse_version_spec

logger = logging.getLogger(__name__)

try:
	import tomllib  # type: ignore[attr-defined]
except ModuleNotFoundError:  # pragma: no cover
	import toml as tomllib  # type: ignore[no-redef]


def _from_requirement_string(req: str, source: str, scope: str) -> Dependency | None:
	req = req.strip()
	if not req:
		return None
	try:
		parsed = Requirement(req)
	except Exception:
		logger.debug("Could not parse requirement string: %s", req)
		return None

	version = None
	raw_spec = str(parsed.specifier) if parsed.specifier else None
	if parsed.specifier:
		first = str(next(iter(parsed.specifier), ""))
		op, v = parse_version_spec(first)
		if op == "==":
			version = v

	return normalize_dependency(
		Dependency(
			name=parsed.name,
			version=version,
			ecosystem="python",
			source=source,
			scope=scope,
			raw_spec=raw_spec or req,
		)
	)


def _from_poetry_entry(name: str, value: object, source: str, scope: str) -> Dependency | None:
	if name.lower() == "python":
		return None

	raw_spec = None
	version = None
	if isinstance(value, str):
		raw_spec = value
		op, parsed_version = parse_version_spec(value)
		if op == "==":
			version = parsed_version
	elif isinstance(value, dict):
		raw_spec = str(value.get("version") or "")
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


def _add_unique(
	deps: list[Dependency],
	seen: set[tuple[str, str | None, str, str]],
	dep: Dependency | None,
) -> None:
	if not dep:
		return
	key = (dep.name, dep.version, dep.ecosystem, dep.source)
	if key in seen:
		return
	seen.add(key)
	deps.append(dep)


def _collect_project_deps(data: dict, source: str) -> list[tuple[Dependency | None, str]]:
	entries: list[tuple[Dependency | None, str]] = []
	project_table = data.get("project", {})

	for req in project_table.get("dependencies", []) or []:
		entries.append((_from_requirement_string(req, source, "production"), ""))

	optional_deps = project_table.get("optional-dependencies", {}) or {}
	for group_name, group_reqs in optional_deps.items():
		scope = infer_scope_from_name_or_path(group_name)
		for req in group_reqs or []:
			entries.append((_from_requirement_string(req, source, scope), group_name))

	return entries


def _collect_poetry_deps(data: dict, source: str) -> list[Dependency | None]:
	entries: list[Dependency | None] = []
	poetry_root = ((data.get("tool") or {}).get("poetry") or {})

	for name, value in (poetry_root.get("dependencies") or {}).items():
		entries.append(_from_poetry_entry(name, value, source, "production"))

	for name, value in (poetry_root.get("dev-dependencies") or {}).items():
		entries.append(_from_poetry_entry(name, value, source, "development"))

	for group_name, group_data in (poetry_root.get("group") or {}).items():
		scope = infer_scope_from_name_or_path(group_name)
		for name, value in ((group_data or {}).get("dependencies") or {}).items():
			entries.append(_from_poetry_entry(name, value, source, scope))

	return entries


def analyze_pyproject(path: str) -> list[Dependency]:
	"""Parse pyproject.toml and return declared dependencies."""

	pyproject_path = Path(path)
	if not pyproject_path.exists():
		return []

	try:
		data = tomllib.loads(pyproject_path.read_text(encoding="utf-8", errors="ignore"))
	except Exception as exc:
		logger.warning("Failed to parse %s: %s", pyproject_path, exc)
		return []

	deps: list[Dependency] = []
	seen: set[tuple[str, str | None, str, str]] = set()
	source = str(pyproject_path)

	for dep, _ in _collect_project_deps(data, source):
		_add_unique(deps, seen, dep)

	for dep in _collect_poetry_deps(data, source):
		_add_unique(deps, seen, dep)

	return deps

