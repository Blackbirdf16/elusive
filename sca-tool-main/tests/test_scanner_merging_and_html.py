"""Tests for dependency merging, confidence, and HTML output indicators."""

from core.models import Dependency, ScanResult
from core.scanner import Scanner
from config import Config
from outputs.html_reporter import write_html
import tempfile
import os

class DummyAnalyzer:
    def __init__(self, deps):
        self.deps = deps
    def __call__(self, path):
        return self.deps

import pytest

def test_dependency_merging_and_confidence(tmp_path):
    # Create a temp requirements.txt file to trigger manifest analyzer
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("foo==1.0.0\n")

    # Simulate manifest and source analyzers
    dep_manifest = Dependency(name="foo", version="1.0.0", ecosystem="python", source="requirements.txt")
    dep_source = Dependency(name="foo", version=None, ecosystem="python", source="python_source")
    dep_other = Dependency(name="bar", version=None, ecosystem="python", source="python_source")
    analyzers = {
        "requirements.txt": DummyAnalyzer([dep_manifest]),
        "python_source": DummyAnalyzer([dep_source, dep_other]),
    }
    scanner = Scanner(Config(cache_db_path=":memory:"), analyzers=analyzers)
    deps = scanner.discover_dependencies(str(tmp_path))
    # Should merge foo, prefer manifest, and keep bar as low confidence
    foo = next(d for d in deps if d.name == "foo")
    bar = next(d for d in deps if d.name == "bar")
    assert foo.confidence == "high"
    assert "requirements.txt" in foo.provenance
    assert "python_source" not in foo.provenance  # Only manifest for foo
    assert bar.confidence == "low"
    assert "python_source" in bar.provenance

def test_html_report_confidence_and_provenance(tmp_path):
    dep = Dependency(name="baz", version=None, ecosystem="python", source="python_source", confidence="low", provenance=["python_source"])
    result = ScanResult(dependency=dep, vulnerabilities=[], risk_score=0.0, confidence="low")
    out = tmp_path / "report.html"
    write_html([result], str(out))
    html = out.read_text(encoding="utf-8")
    assert "Low confidence" in html
    assert "Version unknown" in html
    assert "python_source" in html
    assert "Heuristic" in html
