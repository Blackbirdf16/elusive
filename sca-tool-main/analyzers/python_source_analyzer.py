"""Dependency analyzer for Python source imports."""

from __future__ import annotations

import ast
import logging
import sys
from pathlib import Path

from core.models import Dependency
from core.normalizer import infer_scope_from_name_or_path, normalize_dependency

logger = logging.getLogger(__name__)

_COMMON_STDLIB = {
	"typing",
	"pathlib",
	"json",
	"csv",
	"sqlite3",
	"logging",
	"argparse",
	"collections",
	"itertools",
	"re",
	"math",
	"os",
	"sys",
	"subprocess",
	"datetime",
	"functools",
	"dataclasses",
}

_INTERNAL_MODULES = {
	"core",
	"analyzers",
	"outputs",
	"ui",
	"tests",
	"docs",
	"reference",
	"__pycache__",
	"config",
	"cli",
	"main",
}


def is_local_module(module_name: str, project_root: Path) -> bool:
	"""Return True when an import resolves to local project code."""

	top_level = module_name.split(".", 1)[0].strip()
	if not top_level:
		return True
	if top_level in _INTERNAL_MODULES:
		return True

	module_file = project_root / f"{top_level}.py"
	module_package = project_root / top_level
	return module_file.exists() or module_package.exists()


def _iter_python_files(project_root: Path):
	for py_file in project_root.rglob("*.py"):
		if any(part.startswith(".") for part in py_file.parts):
			continue
		yield py_file


def _extract_imports(py_file: Path) -> set[str]:
	imports: set[str] = set()
	try:
		source = py_file.read_text(encoding="utf-8", errors="ignore")
		tree = ast.parse(source, filename=str(py_file))
	except SyntaxError:
		logger.debug("Skipping unparsable Python file: %s", py_file)
		return imports
	except OSError as exc:
		logger.warning("Could not read %s: %s", py_file, exc)
		return imports

	for node in ast.walk(tree):
		if isinstance(node, ast.Import):
			imports.update(alias.name.split(".", 1)[0] for alias in node.names)
			continue
		if isinstance(node, ast.ImportFrom):
			if node.level and node.level > 0:
				# Ignore explicit relative imports from local package paths.
				continue
			if not node.module:
				continue
			imports.add(node.module.split(".", 1)[0])
	return imports


def _to_dependency(module: str) -> Dependency:
	return normalize_dependency(
		Dependency(
			name=module,
			version=None,
			ecosystem="python",
			source="python_source",
			scope=infer_scope_from_name_or_path(module),
		)
	)


def analyze_python_sources(root: str) -> list[Dependency]:
	"""Extract top-level imported modules from Python files."""

	project_root = Path(root)
	if not project_root.exists():
		return []

	stdlib_modules = set(getattr(sys, "stdlib_module_names", set())) | _COMMON_STDLIB
	discovered: set[str] = set()

	for py_file in _iter_python_files(project_root):
		discovered.update(_extract_imports(py_file))

	dependencies: list[Dependency] = []
	for module in sorted(discovered):
		if module in stdlib_modules:
			continue
		if is_local_module(module, project_root):
			continue
		dependencies.append(_to_dependency(module))

	return dependencies

