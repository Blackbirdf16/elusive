# Requirements Gap Analysis (Practica Extra Slides)

## Scope
This checklist maps the slide requirements to current implementation status in this repository.

Status legend:
- Done: implemented and usable
- Partial: implemented in part, with notable gaps
- Missing: not implemented yet

## Phase 1: Base Analysis and Documentation (20%)

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Document each function of provided base code | Partial | [README.md](../README.md) | General documentation exists, but not exhaustive function-level technical notes. |
| Create diagrams for vulnerability detection process | Done | [docs/architecture.md](architecture.md) | End-to-end flow and sequence diagrams documented. |
| Identify and explain current tool limitations | Partial | [README.md](../README.md) | Some limitations listed, but not systematically tied to architecture and detection flow. |

## Phase 2: Improvements and Extensions (50%)

### Improvement 1: CI/CD integration

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Pipeline integration | Done | [.gitlab-ci.yml](../.gitlab-ci.yml) | Validate/test/security/report stages implemented. |
| Fail mode on critical vulnerabilities | Done | [cli.py](../cli.py) | fail-on-severity threshold implemented via CLI and config. |
| SARIF report output for GitLab integration | Done | [outputs/sarif_reporter.py](../outputs/sarif_reporter.py) | SARIF 2.1.0 output implemented. |
| Severity threshold customization flags | Done | [cli.py](../cli.py) | --fail-on-severity supported. |
| Multi-project/workspace support | Done | [cli.py](../cli.py) | CLI supports scanning multiple project paths in one execution. |

### Improvement 2: Python source analysis

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Detect imports from .py files (relative/absolute handling) | Partial | [analyzers/python_source_analyzer.py](../analyzers/python_source_analyzer.py) | Absolute imports handled; explicit relative imports skipped intentionally. |
| Detect dependencies from setup.py, pyproject.toml, Pipfile | Done | [analyzers/setup_analyzer.py](../analyzers/setup_analyzer.py), [analyzers/pyproject_analyzer.py](../analyzers/pyproject_analyzer.py), [analyzers/pipfile_analyzer.py](../analyzers/pipfile_analyzer.py) | Implemented. |
| Generate transitive dependency tree | Partial | [core/scanner.py](../core/scanner.py), [core/dependency_graph.py](../core/dependency_graph.py), [outputs/html_reporter.py](../outputs/html_reporter.py), [outputs/json_reporter.py](../outputs/json_reporter.py), [outputs/console_reporter.py](../outputs/console_reporter.py) | Pipfile.lock transitive edges integrated and exposed in HTML, JSON, and console reporters with partial-coverage disclaimer; full resolver coverage for all ecosystems still pending. |
| Handle version operators (>=, <=, ~=, etc.) | Partial | [analyzers/requirements_analyzer.py](../analyzers/requirements_analyzer.py), [analyzers/pyproject_analyzer.py](../analyzers/pyproject_analyzer.py) | Operators parsed, but scanner keeps pinned versions only for exact equality. |

### Improvement 3: Prioritized risk analysis

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| CVSS-based prioritization | Done | [core/risk_engine.py](../core/risk_engine.py) | Implemented. |
| Popularity metrics (downloads/stars) | Partial | [core/risk_engine.py](../core/risk_engine.py), [tests/test_risk_engine.py](../tests/test_risk_engine.py) | Popularity-aware weighting implemented with curated percentile catalog; live downloads/stars API integration is still pending. |
| Exploitability indicator (public exploit availability) | Partial | [core/models.py](../core/models.py), [core/risk_engine.py](../core/risk_engine.py) | Field exists and affects score, but enrichment source is not implemented. |
| User-configurable business impact | Done | [cli.py](../cli.py), [core/risk_engine.py](../core/risk_engine.py) | Implemented via --business-impact. |
| Executive prioritized recommendations report | Partial | [core/recommender.py](../core/recommender.py), [outputs/html_reporter.py](../outputs/html_reporter.py) | Recommendations exist, but no dedicated executive report format. |

### Improvement 4: Safe patch recommender

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Suggest nearest patched version | Partial | [core/recommender.py](../core/recommender.py) | Best-effort fixed versions included when available. |
| Suggest alternative non-vulnerable libraries | Done | [core/recommender.py](../core/recommender.py), [tests/test_recommender.py](../tests/test_recommender.py) | Rule-based alternatives now suggested when no fixed version is available. |
| Context-based risk evaluation (prod/dev use) | Done | [core/scanner.py](../core/scanner.py), [core/risk_engine.py](../core/risk_engine.py) | Scope tracked and included in scoring. |
| Include advisory/documentation links | Partial | [core/vulnerability_service.py](../core/vulnerability_service.py), [core/models.py](../core/models.py) | References collected from NVD; not yet surfaced in all report formats consistently. |

### Improvement 5: Java/Maven support

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Parse pom.xml dependencies | Done | [analyzers/maven_analyzer.py](../analyzers/maven_analyzer.py) | Implemented. |
| Adapt NVD query for Java identifiers | Partial | [core/vulnerability_service.py](../core/vulnerability_service.py) | Maven keyword query exists; CPE mapping still heuristic. |
| Correctly map Java deps to CPE | Partial | [core/vulnerability_service.py](../core/vulnerability_service.py) | Conservative token checks, not full CPE resolution. |
| Handle Maven versioning semantics | Missing | [core/vulnerability_service.py](../core/vulnerability_service.py) | Uses semver parsing; Maven-specific rules are not fully handled. |
| Generate Java-specific reporting | Missing | [outputs](../outputs) | Reports are generic, not Java-specific. |

### Improvement 6: UI and visualization

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Improved CLI with options/colors/progress | Done | [cli.py](../cli.py), [outputs/console_reporter.py](../outputs/console_reporter.py) | ANSI colors, per-project progress messages, and `--no-color`/`--no-progress` flags implemented. Progress bars not implemented. |
| Simple web version (Flask/FastAPI) | Partial | [ui/app.py](../ui/app.py) | Minimal Flask UI implemented: scan submission, result listing, and dependency tree view. No real-time dashboard or trend graphs. |
| Interactive dashboard with trend graphs | Missing | [ui/app.py](../ui/app.py) | Not implemented. |
| Export to HTML/JSON/PDF | Partial | [outputs/html_reporter.py](../outputs/html_reporter.py), [outputs/json_reporter.py](../outputs/json_reporter.py) | HTML and JSON include transitive graph section when available; PDF export missing. |

## Phase 3: Documentation and Validation (30%)

| Requirement | Status | Evidence | Gap / Notes |
|---|---|---|---|
| Technical document (intro/context/objectives/design) | Partial | [README.md](../README.md), [docs/architecture.md](architecture.md) | Stronger now; still can be expanded for final academic formatting. |
| UML class/sequence diagrams | Partial | [docs/architecture.md](architecture.md) | Mermaid flow/sequence diagrams added; formal UML notation can still be refined. |
| Explain implemented improvements with code snippets | Partial | [README.md](../README.md) | High-level explanations present, but needs deeper technical walkthrough. |
| Explain problems found and solutions | Partial | [README.md](../README.md) | Some rationale exists, but not a dedicated section with evidence. |
| Validation with designed tests and results | Done | [tests](../tests) | Strong automated tests and CI execution. |
| Validation with real projects | Missing | [tests](../tests) | No documented real-world scan case studies yet. |
| Comparison with Snyk/Dependabot | Done | [README.md](../README.md) | Brief comparison section added with strengths and gaps. |

## Priority Roadmap (One by One)

1. Complete architecture documentation with process diagrams and explicit limitations. ✅
2. Add multi-project/workspace scan support in CLI and scanner orchestration. ✅
3. Extend transitive dependency support beyond Pipfile.lock (requirements lockfiles and Maven transitive modeling). ⬜ Ongoing.
4. Add safer CI controls (offline mode and cache TTL policy). ✅
5. Expand comparison section with measurable benchmark data and case studies. ✅ (qualitative comparison added to README).
