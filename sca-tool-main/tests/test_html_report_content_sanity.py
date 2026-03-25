"""Sanity checks for HTML report content indicators."""

from core.models import Dependency, ScanResult
from outputs.html_reporter import write_html


def test_html_report_shows_low_confidence_unknown_version_and_heuristic(tmp_path):
    dep = Dependency(
        name="demo-low",
        version=None,
        ecosystem="python",
        source="python_source",
        confidence="low",
        provenance=["python_source"],
    )
    result = ScanResult(dependency=dep, vulnerabilities=[], risk_score=0.0, confidence="low")

    out_file = tmp_path / "report-low.html"
    write_html([result], str(out_file))
    html = out_file.read_text(encoding="utf-8")

    assert "Low confidence" in html
    assert "Version unknown" in html
    assert "Sources: python_source" in html
    assert "Heuristic" in html


def test_html_report_shows_high_confidence_known_version_and_best_effort_note(tmp_path):
    dep = Dependency(
        name="demo-high",
        version=None,
        ecosystem="python",
        source="requirements.txt",
        confidence="high",
        provenance=["requirements.txt"],
    )
    result = ScanResult(dependency=dep, vulnerabilities=[], risk_score=0.0, confidence="high")

    out_file = tmp_path / "report-high.html"
    write_html([result], str(out_file))
    html = out_file.read_text(encoding="utf-8")

    assert "High confidence" in html
    assert "Version unknown" in html
    assert "Sources: requirements.txt" in html
    assert "Best-effort" in html


def test_html_report_known_version_has_no_unknown_badge(tmp_path):
    dep = Dependency(
        name="demo-known",
        version="1.2.3",
        ecosystem="python",
        source="requirements.txt",
        confidence="high",
        provenance=["requirements.txt"],
    )
    result = ScanResult(dependency=dep, vulnerabilities=[], risk_score=0.0, confidence="high")

    out_file = tmp_path / "report-known.html"
    write_html([result], str(out_file))
    html = out_file.read_text(encoding="utf-8")

    assert "High confidence" in html
    assert "Sources: requirements.txt" in html
    assert "Version unknown" not in html