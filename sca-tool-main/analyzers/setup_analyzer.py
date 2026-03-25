"""Dependency analyzer for setup.py files (basic static extraction)."""

from __future__ import annotations

import logging
import re
from pathlib import Path

from core.models import Dependency
from core.normalizer import normalize_dependency, parse_version_spec

logger = logging.getLogger(__name__)

_INSTALL_REQUIRES_RE = re.compile(r"install_requires\s*=\s*\[(?P<body>.*?)\]", re.DOTALL)
_QUOTED_REQ_RE = re.compile(r"['\"]([^'\"]+)['\"]")
_REQ_SPLIT_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*([<>=!~]{1,2})?\s*([^,;\s]+)?")


def analyze_setup_py(path: str) -> list[Dependency]:
	"""Extract install_requires dependencies using regex-based parsing."""

	setup_path = Path(path)
	if not setup_path.exists():
		return []

	try:
		content = setup_path.read_text(encoding="utf-8", errors="ignore")
	except OSError as exc:
		logger.warning("Could not read %s: %s", setup_path, exc)
		return []

	match = _INSTALL_REQUIRES_RE.search(content)
	if not match:
		return []

	dependencies: list[Dependency] = []
	seen: set[tuple[str, str | None, str, str]] = set()
	for req in _QUOTED_REQ_RE.findall(match.group("body")):
		parsed = _REQ_SPLIT_RE.match(req.strip())
		if not parsed:
			continue
		name, operator, version_part = parsed.groups()
		op, parsed_version = parse_version_spec(f"{operator or ''}{version_part or ''}")
		pinned = parsed_version if op == "==" else None
		dep = normalize_dependency(
			Dependency(
				name=name,
				version=pinned,
				ecosystem="python",
				source=str(setup_path),
				raw_spec=req,
			)
		)
		key = (dep.name, dep.version, dep.ecosystem, dep.source)
		if key not in seen:
			seen.add(key)
			dependencies.append(dep)

	return dependencies

