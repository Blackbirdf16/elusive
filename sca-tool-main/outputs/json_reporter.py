"""JSON report writer for scan results."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from core.dependency_graph import DependencyGraph
from core.models import ScanResult


def write_json(results: list[ScanResult], path: str, graph: DependencyGraph | None = None) -> None:
	"""Write scan results to a JSON file, optionally including the dependency graph."""

	output_path = Path(path)
	output_path.parent.mkdir(parents=True, exist_ok=True)
	payload: dict = {"results": [asdict(result) for result in results]}
	if graph is not None:
		graph_data = graph.as_dict()
		if graph_data["edges"]:
			payload["dependency_graph"] = {
				"note": (
					"Derived from available lockfile or dependency-tree sources "
					"(Pipfile.lock, pip-compile annotations, Maven dependency-tree.txt). "
					"Full transitive resolution is not performed by this tool."
				),
				"nodes": graph_data["nodes"],
				"edges": graph_data["edges"],
			}
	output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

