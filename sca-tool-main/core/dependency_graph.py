"""Simple adjacency-list dependency graph representation."""

from __future__ import annotations

from collections import defaultdict

from core.models import Dependency


class DependencyGraph:
	"""Store dependencies and parent-child relationships."""

	def __init__(self) -> None:
		self._nodes: dict[str, Dependency] = {}
		self._edges: dict[str, set[str]] = defaultdict(set)

	@staticmethod
	def _node_key(dep: Dependency) -> str:
		version = dep.version or "unknown"
		return f"{dep.ecosystem}:{dep.name}:{version}"

	def node_key_for(self, dep: Dependency) -> str:
		"""Return the canonical node key for a dependency."""

		return self._node_key(dep)

	def add_dependency(self, dep: Dependency) -> None:
		"""Insert or update a dependency node."""

		self._nodes[self._node_key(dep)] = dep

	def add_edge(self, parent: str, child: str) -> None:
		"""Add a directed edge from parent node key to child node key."""

		self._edges[parent].add(child)

	def as_dict(self) -> dict[str, object]:
		"""Return graph data as a plain dictionary for serialization."""

		return {
			"nodes": {
				node_key: {
					"name": dep.name,
					"version": dep.version,
					"ecosystem": dep.ecosystem,
					"source": dep.source,
					"scope": dep.scope,
				}
				for node_key, dep in self._nodes.items()
			},
			"edges": {key: sorted(children) for key, children in self._edges.items()},
		}

	def to_tree_lines(self) -> list[str]:
		"""Render a simple textual tree-like listing of dependencies."""

		lines: list[str] = []
		parents = sorted(self._nodes.keys())
		for parent in parents:
			dep = self._nodes[parent]
			lines.append(f"- {dep.name} ({dep.version or 'unknown'}) [{dep.ecosystem}]")
			for child in sorted(self._edges.get(parent, set())):
				lines.append(f"  - {child}")
		return lines

