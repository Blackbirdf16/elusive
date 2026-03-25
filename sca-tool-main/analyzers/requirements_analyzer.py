"""Dependency analyzer for requirements.txt files."""

from __future__ import annotations

import logging
import re
from pathlib import Path

from core.models import Dependency
from core.normalizer import is_pinned_requirement, normalize_dependency, parse_version_spec

logger = logging.getLogger(__name__)

_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(==|~=|>=|<=|>|<|!=)?\s*([^;\s]+)?")


def clean_requirement_line(raw_line: str) -> str:
	"""Normalize a requirement line by trimming comments and whitespace."""

	line = raw_line.strip()
	if not line:
		return ""
	if line.startswith("#"):
		return ""
	if line.startswith(("-r", "--requirement", "-e", "--editable")):
		return ""
	return line.split("#", 1)[0].strip()


def parse_requirement_line(line: str, source: str) -> Dependency | None:
	"""Parse a single requirements.txt line into a normalized dependency."""

	match = _REQ_RE.match(line)
	if not match:
		return None

	name, operator, version_part = match.groups()
	operator = operator or ""
	version_part = version_part or ""
	spec = f"{operator}{version_part}"
	op, parsed_version = parse_version_spec(spec)
	pinned_version = parsed_version if is_pinned_requirement(spec) and op == "==" else None

	return normalize_dependency(
		Dependency(
			name=name,
			version=pinned_version,
			ecosystem="python",
			source=source,
			raw_spec=line,
		)
	)


def analyze_requirements(path: str) -> list[Dependency]:
	"""Parse requirements.txt into normalized dependency objects."""

	requirements_path = Path(path)
	if not requirements_path.exists():
		return []

	dependencies: list[Dependency] = []
	seen: set[tuple[str, str | None, str, str]] = set()
	source = str(requirements_path)

	for raw_line in requirements_path.read_text(encoding="utf-8", errors="ignore").splitlines():
		line = clean_requirement_line(raw_line)
		if not line:
			continue

		dep = parse_requirement_line(line, source)
		if dep is None:
			logger.debug("Skipping unsupported requirement line: %s", line)
			continue

		key = (dep.name, dep.version, dep.ecosystem, dep.source)
		if key not in seen:
			seen.add(key)
			dependencies.append(dep)

	return dependencies

