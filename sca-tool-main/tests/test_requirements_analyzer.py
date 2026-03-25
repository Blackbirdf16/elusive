"""Pytest skeletons for analyzers.requirements_analyzer."""

from __future__ import annotations

from pathlib import Path

from analyzers.requirements_analyzer import (
    analyze_requirements,
    clean_requirement_line,
    parse_requirement_line,
)


def test_clean_requirement_line_strips_comments() -> None:
    assert clean_requirement_line("requests==2.31.0  # pinned") == "requests==2.31.0"


def test_parse_requirement_line_returns_dependency_for_valid_line() -> None:
    dep = parse_requirement_line("flask==3.0.0", "requirements.txt")
    assert dep is not None
    assert dep.name == "flask"
    assert dep.version == "3.0.0"


def test_analyze_requirements_reads_file(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("\n".join(["requests==2.31.0", "pytest>=8.0", "# comment"]))

    deps = analyze_requirements(str(req))

    assert len(deps) == 2
    assert any(d.name == "requests" and d.version == "2.31.0" for d in deps)
    assert any(d.name == "pytest" and d.version is None for d in deps)


def test_analyze_requirements_missing_file_returns_empty() -> None:
    deps = analyze_requirements("does-not-exist.txt")
    assert deps == []
