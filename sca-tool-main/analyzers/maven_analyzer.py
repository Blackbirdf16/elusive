"""Dependency analyzer for Maven pom.xml files."""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from pathlib import Path

from core.models import Dependency
from core.normalizer import normalize_dependency

logger = logging.getLogger(__name__)


def _local_name(tag: str) -> str:
	return tag.rsplit("}", 1)[-1]


def _parse_dependency_element(dep_elem: ET.Element, source: str) -> Dependency | None:
	group_id = None
	artifact_id = None
	version = None
	scope = "production"

	for child in dep_elem:
		child_name = _local_name(child.tag)
		value = (child.text or "").strip() or None
		if child_name == "groupId":
			group_id = value
		elif child_name == "artifactId":
			artifact_id = value
		elif child_name == "version":
			version = value
		elif child_name == "scope" and value in {"test", "provided"}:
			scope = "development"

	if not artifact_id:
		return None

	name = f"{group_id}:{artifact_id}" if group_id else artifact_id
	return normalize_dependency(
		Dependency(
			name=name,
			version=version,
			ecosystem="maven",
			source=source,
			scope=scope,
			group=group_id,
			artifact=artifact_id,
		)
	)


def analyze_maven_pom(path: str) -> list[Dependency]:
	"""Parse pom.xml dependencies for groupId/artifactId/version."""

	pom_path = Path(path)
	if not pom_path.exists():
		return []

	try:
		tree = ET.parse(pom_path)
	except ET.ParseError as exc:
		logger.warning("Failed to parse %s: %s", pom_path, exc)
		return []

	root = tree.getroot()
	dependencies: list[Dependency] = []
	seen: set[tuple[str, str | None, str, str]] = set()
	source = str(pom_path)

	for dep_elem in root.iter():
		if _local_name(dep_elem.tag) != "dependency":
			continue
		dep = _parse_dependency_element(dep_elem, source)
		if not dep:
			continue
		key = (dep.name, dep.version, dep.ecosystem, dep.source)
		if key not in seen:
			seen.add(key)
			dependencies.append(dep)

	return dependencies

