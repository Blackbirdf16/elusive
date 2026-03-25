"""Tests for transitive dependency graph exposure in HTML, JSON, and console reporters."""

from __future__ import annotations

import json
import io
from pathlib import Path

import pytest

from core.dependency_graph import DependencyGraph
from core.models import Dependency


def _make_graph_with_edges() -> DependencyGraph:
	"""Return a small graph with two nodes and one edge."""
	graph = DependencyGraph()
	parent = Dependency(name="requests", version="2.31.0", ecosystem="pypi", source="Pipfile.lock")
	child = Dependency(name="urllib3", version="2.0.7", ecosystem="pypi", source="Pipfile.lock")
	graph.add_dependency(parent)
	graph.add_dependency(child)
	parent_key = graph.node_key_for(parent)
	child_key = graph.node_key_for(child)
	graph.add_edge(parent_key, child_key)
	return graph


def _make_empty_graph() -> DependencyGraph:
	"""Return a graph with one node but no edges."""
	graph = DependencyGraph()
	dep = Dependency(name="flask", version="3.0.0", ecosystem="pypi", source="requirements.txt")
	graph.add_dependency(dep)
	return graph


# ---------------------------------------------------------------------------
# HTML reporter
# ---------------------------------------------------------------------------

class TestHtmlReporterGraph:
	def test_graph_section_present_when_edges_exist(self, tmp_path: Path) -> None:
		from outputs.html_reporter import write_html

		out = tmp_path / "report.html"
		graph = _make_graph_with_edges()
		write_html([], str(out), graph=graph)
		html = out.read_text(encoding="utf-8")
		assert "Transitive Dependency Relationships" in html
		assert "requests" in html
		assert "urllib3" in html

	def test_graph_section_absent_when_no_edges(self, tmp_path: Path) -> None:
		from outputs.html_reporter import write_html

		out = tmp_path / "report.html"
		write_html([], str(out), graph=_make_empty_graph())
		html = out.read_text(encoding="utf-8")
		assert "Transitive Dependency Relationships" not in html

	def test_graph_section_absent_when_no_graph(self, tmp_path: Path) -> None:
		from outputs.html_reporter import write_html

		out = tmp_path / "report.html"
		write_html([], str(out))
		html = out.read_text(encoding="utf-8")
		assert "Transitive Dependency Relationships" not in html


# ---------------------------------------------------------------------------
# JSON reporter
# ---------------------------------------------------------------------------

class TestJsonReporterGraph:
	def test_dependency_graph_field_present_when_edges_exist(self, tmp_path: Path) -> None:
		from outputs.json_reporter import write_json

		out = tmp_path / "report.json"
		graph = _make_graph_with_edges()
		write_json([], str(out), graph=graph)
		data = json.loads(out.read_text(encoding="utf-8"))
		assert "dependency_graph" in data
		assert "edges" in data["dependency_graph"]
		assert data["dependency_graph"]["edges"]  # non-empty

	def test_dependency_graph_field_absent_when_no_edges(self, tmp_path: Path) -> None:
		from outputs.json_reporter import write_json

		out = tmp_path / "report.json"
		write_json([], str(out), graph=_make_empty_graph())
		data = json.loads(out.read_text(encoding="utf-8"))
		assert "dependency_graph" not in data

	def test_backward_compat_no_graph_arg(self, tmp_path: Path) -> None:
		"""write_json without graph arg still emits a bare results dict."""
		from outputs.json_reporter import write_json

		out = tmp_path / "report.json"
		write_json([], str(out))
		data = json.loads(out.read_text(encoding="utf-8"))
		assert "results" in data
		assert "dependency_graph" not in data


# ---------------------------------------------------------------------------
# Console reporter
# ---------------------------------------------------------------------------

class TestConsoleReporterGraph:
	def test_tree_printed_when_edges_exist(self, capsys: pytest.CaptureFixture) -> None:
		from outputs.console_reporter import print_dependency_tree

		graph = _make_graph_with_edges()
		print_dependency_tree(graph, use_color=False)
		out = capsys.readouterr().out
		assert "Transitive Dependency Relationships" in out
		assert "requests" in out
		assert "urllib3" in out

	def test_tree_silent_when_no_edges(self, capsys: pytest.CaptureFixture) -> None:
		from outputs.console_reporter import print_dependency_tree

		print_dependency_tree(_make_empty_graph(), use_color=False)
		out = capsys.readouterr().out
		assert out == ""
