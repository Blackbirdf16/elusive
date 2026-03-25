"""Test dependency merging by (ecosystem, name, version), version preference, and provenance preservation."""

from core.models import Dependency
from core.scanner import Scanner
from config import Config

class DummyAnalyzer:
    def __init__(self, deps):
        self.deps = deps
    def __call__(self, path):
        return self.deps

def test_merging_by_ecosystem_name_version():
    # foo with unknown version, then foo with known version, both from different sources
    dep_unknown = Dependency(name="foo", version=None, ecosystem="python", source="python_source")
    dep_known = Dependency(name="foo", version="1.2.3", ecosystem="python", source="requirements.txt")
    dep_other = Dependency(name="bar", version="2.0.0", ecosystem="python", source="pyproject.toml")
    analyzers = {
        "python_source": DummyAnalyzer([dep_unknown]),
        "requirements.txt": DummyAnalyzer([dep_known]),
        "pyproject.toml": DummyAnalyzer([dep_other]),
    }
    scanner = Scanner(Config(cache_db_path=":memory:"), analyzers=analyzers)
    deps = scanner.discover_dependencies(".")
    # Should merge foo, known version wins, provenance includes both sources
    foo = next(d for d in deps if d.name == "foo")
    assert foo.version == "1.2.3"
    assert "python_source" in foo.provenance
    assert "requirements.txt" in foo.provenance
    assert foo.source == "requirements.txt"
    # Should keep bar as is
    bar = next(d for d in deps if d.name == "bar")
    assert bar.version == "2.0.0"
    assert bar.source == "pyproject.toml"
    assert "pyproject.toml" in bar.provenance
