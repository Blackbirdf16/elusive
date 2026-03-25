"""Scanner orchestration for dependency discovery and vulnerability analysis."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Callable

from analyzers.maven_analyzer import analyze_maven_pom
from analyzers.pipfile_analyzer import analyze_pipfile
from analyzers.pyproject_analyzer import analyze_pyproject
from analyzers.python_source_analyzer import analyze_python_sources
from analyzers.requirements_analyzer import analyze_requirements
from analyzers.setup_analyzer import analyze_setup_py
from config import Config
from core.dependency_graph import DependencyGraph
from core.models import Dependency, ScanResult
from core.normalizer import normalize_dependency, parse_version_spec
from core.recommender import recommend_for_result
from core.risk_engine import RiskEngine
from core.vulnerability_service import NVDVulnerabilityService

logger = logging.getLogger(__name__)

AnalyzerFunc = Callable[[str], list[Dependency]]

# Matches one artifact line from `mvn dependency:tree` text output.
# Format after stripping tree decoration: groupId:artifactId:type:version[:scope]
_MVN_ARTIFACT_RE = re.compile(
	r'([A-Za-z0-9._-]+):([A-Za-z0-9._-]+)'  # groupId:artifactId
	r':[^:]+:([^:\s]+)'                      # :type:version
	r'(?::([A-Za-z]+))?'                      # optional :scope
)

REQUIREMENTS_FILE = "requirements.txt"
PYPROJECT_FILE = "pyproject.toml"
PIPFILE_FILE = "Pipfile"
PIPFILE_LOCK_FILE = "Pipfile.lock"
SETUP_FILE = "setup.py"
MVN_DEP_TREE_FILE = "dependency-tree.txt"
POM_FILE = "pom.xml"
PYTHON_SOURCE_KEY = "python_source"
MANIFEST_SCAN_ORDER = [
	REQUIREMENTS_FILE,
	PYPROJECT_FILE,
	PIPFILE_FILE,
	SETUP_FILE,
	POM_FILE,
]
MANIFEST_KEYS = set(MANIFEST_SCAN_ORDER)


class Scanner:
	"""High-level scanner that discovers dependencies and enriches with risk data."""

	def __init__(
		self,
		config: Config,
		analyzers: dict[str, AnalyzerFunc] | None = None,
		vulnerability_service: NVDVulnerabilityService | None = None,
		risk_engine: RiskEngine | None = None,
	) -> None:
		self.config = config
		self._custom_analyzers = analyzers is not None
		self.analyzers = analyzers or {
			REQUIREMENTS_FILE: analyze_requirements,
			PYPROJECT_FILE: analyze_pyproject,
			PIPFILE_FILE: analyze_pipfile,
			SETUP_FILE: analyze_setup_py,
			POM_FILE: analyze_maven_pom,
			PYTHON_SOURCE_KEY: analyze_python_sources,
		}
		self.vulnerability_service = vulnerability_service or NVDVulnerabilityService(config)
		self.risk_engine = risk_engine or RiskEngine()
		self.last_dependency_graph = DependencyGraph()

	def discover_dependencies(self, project_root: str) -> list[Dependency]:
		"""Discover dependencies from supported manifests and source analysis.
		Merges dependencies by (ecosystem, name, version), prefers manifest-based and known-version,
		always merges provenance, and updates unknown-version entries if a known version is found later.
		"""
		root = Path(project_root)
		if not root.exists():
			logger.warning("Project root does not exist: %s", root)
			self.last_dependency_graph = DependencyGraph()
			return []
		discovered = self._collect_dependencies(root)
		transitive_deps, transitive_edges = self._collect_transitive_dependencies(root)
		discovered.extend(transitive_deps)
		merged = self._merge_dependencies(discovered)
		self.last_dependency_graph = self._build_dependency_graph(merged, transitive_edges)
		return merged

	def _collect_dependencies(self, root: Path) -> list[Dependency]:
		discovered: list[Dependency] = []
		if self._custom_analyzers:
			self._collect_with_custom_analyzers(root, discovered)
		else:
			self._collect_with_default_order(root, discovered)
		return discovered

	def _collect_with_custom_analyzers(self, root: Path, discovered: list[Dependency]) -> None:
		for key, analyzer in self.analyzers.items():
			target = root if key == PYTHON_SOURCE_KEY else root / key
			try:
				discovered.extend(analyzer(str(target)))
			except Exception as exc:
				logger.exception("Analyzer %s failed: %s", key, exc)

	def _collect_with_default_order(self, root: Path, discovered: list[Dependency]) -> None:
		for key in MANIFEST_SCAN_ORDER:
			if key not in self.analyzers:
				continue
			target = root / key
			if not target.exists():
				continue
			try:
				discovered.extend(self.analyzers[key](str(target)))
			except Exception as exc:
				logger.exception("Analyzer %s failed: %s", key, exc)

		if PYTHON_SOURCE_KEY in self.analyzers:
			try:
				discovered.extend(self.analyzers[PYTHON_SOURCE_KEY](str(root)))
			except Exception as exc:
				logger.exception("Analyzer python_source failed: %s", exc)

	def _merge_dependencies(self, discovered: list[Dependency]) -> list[Dependency]:
		dep_map: dict[tuple[str, str, str|None], Dependency] = {}
		for dep in discovered:
			key = (dep.ecosystem, dep.name, dep.version)
			is_manifest = dep.source in MANIFEST_KEYS
			conf = "high" if is_manifest else "low"
			prov = [dep.source] if dep.source else []

			# If this is a known version, check if an unknown-version entry exists to merge/upgrade
			if dep.version:
				unknown_key = (dep.ecosystem, dep.name, None)
				if unknown_key in dep_map:
					existing = dep_map.pop(unknown_key)
					# Merge provenance
					prov = list(set(prov + getattr(existing, "provenance", [])))
					# Prefer manifest-based source
					src = dep.source if is_manifest or existing.source not in MANIFEST_KEYS else existing.source
					dep = Dependency(
						name=dep.name,
						version=dep.version,
						ecosystem=dep.ecosystem,
						source=src,
						scope=dep.scope or existing.scope,
						group=dep.group or existing.group,
						artifact=dep.artifact or existing.artifact,
						raw_spec=dep.raw_spec or existing.raw_spec,
						provenance=prov,
						confidence=conf if is_manifest else getattr(existing, "confidence", conf),
					)

			if key not in dep_map:
				dep.provenance = list(set(prov + getattr(dep, "provenance", [])))
				dep.confidence = conf
				dep_map[key] = dep
			else:
				existing = dep_map[key]
				# Prefer manifest-based source
				if is_manifest and existing.source not in MANIFEST_KEYS:
					existing.source = dep.source
					existing.confidence = "high"
				# Merge provenance
				for src in prov:
					if src not in existing.provenance:
						existing.provenance.append(src)

		return list(dep_map.values())

	def _collect_transitive_dependencies(self, root: Path) -> tuple[list[Dependency], list[tuple[str, str]]]:
		"""Collect best-effort transitive dependencies and edges from all supported lockfiles."""
		deps: list[Dependency] = []
		edges: list[tuple[str, str]] = []

		for source_fn in (
			self._collect_transitive_from_pipfile_lock,
			self._collect_transitive_from_requirements_lockfile,
			self._collect_transitive_from_maven_deptree,
		):
			source_deps, source_edges = source_fn(root)
			deps.extend(source_deps)
			edges.extend(source_edges)

		return deps, edges

	def _collect_transitive_from_pipfile_lock(
		self, root: Path
	) -> tuple[list[Dependency], list[tuple[str, str]]]:
		"""Extract transitive deps and edges from Pipfile.lock."""
		pipfile_lock = root / PIPFILE_LOCK_FILE
		if not pipfile_lock.exists():
			return [], []

		try:
			lock_data = json.loads(pipfile_lock.read_text(encoding="utf-8", errors="ignore"))
		except Exception as exc:
			logger.warning("Failed to parse %s: %s", pipfile_lock, exc)
			return [], []

		if not isinstance(lock_data, dict):
			return [], []

		deps: list[Dependency] = []
		edges: list[tuple[str, str]] = []
		seen: set[tuple[str, str | None, str, str]] = set()
		source = str(pipfile_lock)

		for section, scope in (("default", "production"), ("develop", "development")):
			section_data = lock_data.get(section, {})
			if not isinstance(section_data, dict):
				continue

			for pkg_name, pkg_meta in section_data.items():
				if not isinstance(pkg_meta, dict):
					pkg_meta = {}
				raw_version = str(pkg_meta.get("version") or "")
				op, parsed_version = parse_version_spec(raw_version)
				version = parsed_version if op == "==" else None

				dep = normalize_dependency(
					Dependency(
						name=str(pkg_name),
						version=version,
						ecosystem="python",
						source=source,
						scope=scope,
						raw_spec=raw_version or None,
					)
				)
				key = (dep.name, dep.version, dep.ecosystem, dep.source)
				if key not in seen:
					seen.add(key)
					deps.append(dep)

				child_map = pkg_meta.get("dependencies", {})
				if isinstance(child_map, dict):
					for child_name in child_map:
						edges.append((str(pkg_name), str(child_name)))

		return deps, edges

	def _collect_transitive_from_requirements_lockfile(
		self, root: Path
	) -> tuple[list[Dependency], list[tuple[str, str]]]:
		"""Extract transitive edges from pip-compile annotated requirements files.

		pip-compile adds ``# via PackageName`` comments that record which package
		introduced each transitive dependency.  Only files that contain at least one
		``# via`` annotation are processed so plain requirements files are skipped.
		"""
		candidates = [
			root / "requirements.txt",
			root / "requirements-lock.txt",
			root / "requirements.lock",
		]
		req_dir = root / "requirements"
		if req_dir.is_dir():
			candidates.extend(sorted(req_dir.glob("*.txt")))

		deps: list[Dependency] = []
		edges: list[tuple[str, str]] = []
		for lockfile in candidates:
			if not lockfile.exists():
				continue
			file_deps, file_edges = self._parse_pip_compile_lockfile(lockfile)
			deps.extend(file_deps)
			edges.extend(file_edges)
		return deps, edges

	def _parse_pip_compile_lockfile(
		self, lockfile: Path
	) -> tuple[list[Dependency], list[tuple[str, str]]]:
		"""Parse a single pip-compile generated requirements file for packages and edges.

		Returns an empty result when the file has no ``# via`` annotations (i.e. it
		is not a pip-compile lockfile).
		"""
		try:
			text = lockfile.read_text(encoding="utf-8", errors="ignore")
		except OSError as exc:
			logger.warning("Cannot read %s: %s", lockfile, exc)
			return [], []

		if "# via" not in text:
			return [], []

		deps: list[Dependency] = []
		edges: list[tuple[str, str]] = []
		source = str(lockfile)
		seen: set[tuple[str, str | None, str, str]] = set()

		current_pkg: str | None = None
		in_via_block = False

		for raw_line in text.splitlines():
			stripped = raw_line.strip()

			# Package line: name==version (no leading spaces, not a comment)
			if not raw_line.startswith((" ", "\t", "#")) and "==" in stripped:
				in_via_block = False
				# Strip environment markers: flask==2.3.3 ; python_version >= "3.8"
				spec_part = stripped.split(";")[0].strip()
				if "==" in spec_part:
					name, _, version = spec_part.partition("==")
					current_pkg = name.strip()
					dep = normalize_dependency(
						Dependency(
							name=current_pkg,
							version=version.strip(),
							ecosystem="python",
							source=source,
							scope="production",
						)
					)
					key = (dep.name, dep.version, dep.ecosystem, dep.source)
					if key not in seen:
						seen.add(key)
						deps.append(dep)
				continue

			if not current_pkg:
				continue

			# Inline via: '    # via flask' or '    # via flask, jinja2'
			if stripped.startswith("# via"):
				via_payload = stripped[len("# via"):].strip()
				if via_payload:
					for parent in via_payload.split(","):
						parent = parent.strip()
						if parent and not parent.startswith("-") and not parent.startswith("<"):
							edges.append((parent.lower(), current_pkg.lower()))
					in_via_block = False
				else:
					# Multi-line via block follows
					in_via_block = True
				continue

			# Continuation lines in a multi-line via block: '    #   flask'
			if in_via_block and stripped.startswith("#"):
				parent = stripped.lstrip("# ").strip()
				if parent and not parent.startswith("-") and not parent.startswith("<"):
					edges.append((parent.lower(), current_pkg.lower()))
				# An otherwise empty comment line keeps the block open; a non-comment closes it
				continue

			# Any non-indented, non-comment line that is not a package spec ends via block
			if not raw_line.startswith((" ", "\t")):
				in_via_block = False

		return deps, edges

	def _collect_transitive_from_maven_deptree(
		self, root: Path
	) -> tuple[list[Dependency], list[tuple[str, str]]]:
		"""Extract transitive deps and edges from a Maven dependency tree text file.

		Looks for ``dependency-tree.txt`` in the project root or ``target/`` folder.
		The file is typically generated with::

		    mvn dependency:tree -DoutputFile=dependency-tree.txt
		"""
		candidates = [
			root / MVN_DEP_TREE_FILE,
			root / "target" / MVN_DEP_TREE_FILE,
		]
		for candidate in candidates:
			if candidate.exists():
				return self._parse_maven_deptree(candidate)
		return [], []

	def _parse_maven_deptree(
		self, deptree: Path
	) -> tuple[list[Dependency], list[tuple[str, str]]]:
		"""Parse a Maven dependency tree text file into dependencies and parent-child edges.

		Handles both the plain text format (``-DoutputFile``) and the ``[INFO]``
		prefixed format produced when capturing Maven stdout.
		"""
		try:
			lines = deptree.read_text(encoding="utf-8", errors="ignore").splitlines()
		except OSError as exc:
			logger.warning("Cannot read %s: %s", deptree, exc)
			return [], []

		deps: list[Dependency] = []
		edges: list[tuple[str, str]] = []
		source = str(deptree)
		seen: set[tuple[str, str | None, str, str]] = set()

		# depth_stack[i] holds the artifact name at tree depth i.
		depth_stack: list[str] = []

		for raw_line in lines:
			line = raw_line
			# Strip [INFO] prefix produced when capturing Maven stdout
			if "[INFO]" in line:
				line = line[line.index("[INFO]") + 6:]
			line = line.rstrip()
			if not line:
				continue

			# Determine tree depth from the connector position (+- or \-)
			connector = re.search(r"[+\\]- ", line)
			depth = (connector.start() // 3 + 1) if connector else 0
			artifact_str = line[connector.end():] if connector else line

			m = _MVN_ARTIFACT_RE.match(artifact_str.strip())
			if not m:
				continue

			group_id, artifact_id, version, maven_scope = m.groups()
			maven_scope = maven_scope or "compile"
			scope = "development" if maven_scope in ("test", "provided") else "production"
			name = f"{group_id}:{artifact_id}"

			# Trim the stack to the current depth and record the parent edge
			depth_stack = depth_stack[:depth]
			if depth_stack:
				edges.append((depth_stack[-1].lower(), name.lower()))
			depth_stack.append(name)

			dep = normalize_dependency(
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
			key = (dep.name, dep.version, dep.ecosystem, dep.source)
			if key not in seen:
				seen.add(key)
				deps.append(dep)

		return deps, edges

	def _build_dependency_graph(
		self,
		dependencies: list[Dependency],
		edges_by_name: list[tuple[str, str]],
	) -> DependencyGraph:
		"""Build dependency graph from discovered dependencies and name-based edges."""

		graph = DependencyGraph()
		for dep in dependencies:
			graph.add_dependency(dep)

		deps_by_name: dict[str, list[Dependency]] = {}
		for dep in dependencies:
			deps_by_name.setdefault(dep.name.lower(), []).append(dep)

		def _pick_dep(name: str) -> Dependency | None:
			candidates = deps_by_name.get(name.lower(), [])
			if not candidates:
				return None
			manifest_candidates = [d for d in candidates if d.source in MANIFEST_KEYS or d.source.endswith(PIPFILE_LOCK_FILE)]
			prioritized = manifest_candidates or candidates
			return next((d for d in prioritized if d.version), prioritized[0])

		for parent_name, child_name in edges_by_name:
			parent_dep = _pick_dep(parent_name)
			child_dep = _pick_dep(child_name)
			if not parent_dep or not child_dep:
				continue
			graph.add_edge(graph.node_key_for(parent_dep), graph.node_key_for(child_dep))

		return graph

	def scan(self, project_root: str, business_impact: int = 3) -> list[ScanResult]:
		"""Scan discovered dependencies and return enriched scan results.
		Propagates confidence and provenance to results.
		"""
		dependencies = self.discover_dependencies(project_root)
		results: list[ScanResult] = []

		for dependency in dependencies:
			payload = self.vulnerability_service.query_nvd(
				package=dependency.name,
				version=dependency.version,
				ecosystem=dependency.ecosystem,
			)
			vulnerabilities = (
				self.vulnerability_service.filter_vulnerabilities(payload, dependency)
				if payload
				else []
			)
			risk_score = self.risk_engine.compute_risk(
				vulnerabilities,
				scope=dependency.scope,
				business_impact=business_impact,
				dependency_name=dependency.name,
				ecosystem=dependency.ecosystem,
			)
			result = ScanResult(
				dependency=dependency,
				vulnerabilities=vulnerabilities,
				risk_score=risk_score,
				confidence=dependency.confidence,
			)
			result.recommendation = recommend_for_result(result)
			results.append(result)

		return results

