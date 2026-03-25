"""Focused tests for the minimal Flask UI."""

from __future__ import annotations

from core.models import Dependency, ScanResult, Vulnerability
from ui.app import app as flask_app


class _FakeGraph:
    def to_tree_lines(self) -> list[str]:
        return [
            "python:flask:3.0.2",
            "  -> python:werkzeug:3.0.1",
        ]


class _FakeScanner:
    def __init__(self, config) -> None:
        self.config = config
        self.last_dependency_graph = _FakeGraph()

    def scan(self, project_root: str, business_impact: int = 3):
        dep = Dependency(name="flask", version="3.0.2", ecosystem="python", source="Pipfile.lock")
        vuln = Vulnerability(
            cve_id="CVE-TEST-UI-1",
            description="test",
            cvss_score=8.5,
            severity="HIGH",
            cvss_version="3.1",
        )
        return [ScanResult(dependency=dep, vulnerabilities=[vuln], risk_score=7.1)]


def test_ui_home_get() -> None:
    client = flask_app.test_client()
    response = client.get("/")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "SCA Tool Web UI" in body
    assert "Project path" in body


def test_ui_home_post_with_missing_path(monkeypatch) -> None:
    client = flask_app.test_client()
    response = client.post("/", data={"project_path": "./definitely-missing-path-xyz", "business_impact": "3"})

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Project path does not exist" in body


def test_ui_home_post_runs_scan_and_shows_results(monkeypatch, tmp_path) -> None:
    import ui.app as ui_module

    monkeypatch.setattr(ui_module, "Scanner", _FakeScanner)
    monkeypatch.setattr(ui_module, "load_config", lambda: object())

    client = flask_app.test_client()
    response = client.post("/", data={"project_path": str(tmp_path), "business_impact": "4"})

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Scan completed for" in body
    assert "CVE-TEST-UI-1" in body
    assert "Transitive Dependency Tree" in body
    assert "python:flask:3.0.2" in body
