"""Pytest skeletons for core.normalizer."""

from __future__ import annotations

from core.models import Dependency
from core.normalizer import (
    infer_scope_from_name_or_path,
    is_pinned_requirement,
    normalize_dependency,
    normalize_package_name,
    parse_version_spec,
)


def test_normalize_package_name_basic() -> None:
    assert normalize_package_name("Requests_Tool") == "requests-tool"


def test_parse_version_spec_equal() -> None:
    op, version = parse_version_spec("==1.2.3")
    assert op == "=="
    assert version == "1.2.3"


def test_is_pinned_requirement_true_for_equal() -> None:
    assert is_pinned_requirement("==2.0.0") is True
    assert is_pinned_requirement(">=2.0.0") is False


def test_infer_scope_from_name_or_path_dev_hint() -> None:
    assert infer_scope_from_name_or_path("tests/requirements-dev.txt") == "development"


def test_normalize_dependency_python_fields() -> None:
    dep = Dependency(
        name="My_Pkg",
        version=" 1.0.0 ",
        ecosystem="PYTHON",
        source="requirements.txt",
    )
    normalized = normalize_dependency(dep)
    assert normalized.name == "my-pkg"
    assert normalized.version == "1.0.0"
    assert normalized.ecosystem == "python"
