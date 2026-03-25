## Architecture Overview

This project is a modular SCA tool that discovers dependencies, queries NVD CVEs, filters applicability, computes risk, and emits reports in multiple formats.

Primary modules:
- analyzers: dependency extraction from requirements.txt, pyproject.toml, Pipfile, setup.py, python source imports, and pom.xml
- core.scanner: orchestration of discovery, merge, vulnerability filtering, risk scoring, and recommendation
- core.vulnerability_service: NVD query and cache plus CVE matching logic
- core.risk_engine: risk score and severity buckets
- outputs: console, JSON, CSV, SARIF, and HTML writers
- cli: argument parsing, report selection, and fail-on-severity policy

## End-to-End Flow

```mermaid
flowchart TD
	A[CLI main.py / cli.py] --> B[Scanner.discover_dependencies]
	B --> C[Analyzers]
	C --> C1[requirements.txt]
	C --> C2[pyproject.toml]
	C --> C3[Pipfile]
	C --> C4[setup.py]
	C --> C5[python imports]
	C --> C6[pom.xml]
	C --> D[Merge + confidence + provenance]
	D --> E[query_nvd + cache]
	E --> F[filter_vulnerabilities]
	F --> G[risk_engine.compute_risk]
	G --> H[recommender]
	H --> I[reporters: console/json/csv/sarif/html]
	I --> J[CLI fail policy by severity]
```

## Core Sequence (Simplified)

```mermaid
sequenceDiagram
	participant U as User/CI
	participant CLI as cli.main
	participant S as Scanner
	participant V as VulnerabilityService
	participant R as RiskEngine
	participant O as Reporter

	U->>CLI: run scan command
	CLI->>S: scan(project_root, business_impact)
	S->>S: discover_dependencies()
	loop each dependency
		S->>V: query_nvd(package, version, ecosystem)
		V-->>S: payload (cache/API)
		S->>V: filter_vulnerabilities(payload, dependency)
		V-->>S: applicable vulnerabilities
		S->>R: compute_risk(vulnerabilities, scope, business_impact)
		R-->>S: risk score
	end
	S-->>CLI: list of scan results
	CLI->>O: write selected report format
	CLI-->>U: exit code based on fail-on-severity
```

## Design Decisions

1. Modular analyzers by source type:
analyzers are isolated by file format/ecosystem to reduce coupling and simplify testing.

2. Conservative matching in vulnerability filtering:
the service favors avoiding false positives when CPE criteria do not strongly match dependency tokens.

3. Confidence and provenance tracking:
dependencies discovered from manifests are marked high confidence; source-only discoveries are low confidence and surfaced in reporting.

4. Cache-first NVD integration:
SQLite cache reduces repeated API calls and improves local and CI speed.

5. Reporter separation:
Output formatters are isolated from scan logic to keep rendering concerns independent from analysis logic.

6. Dependency graph exposure in reporters:
The optional `DependencyGraph` object is passed from Scanner to HTML, JSON, and console reporters. Each reporter renders graph data only when edges exist (i.e., a lockfile provided parent-child information), and includes an explicit disclaimer about partial coverage.

## Current Limitations

1. Transitive dependency analysis is partial:
DependencyGraph captures parent-child edges from Pipfile.lock and pip-compile lockfiles; full resolver-level transitive expansion for all ecosystems is not performed. Graph data is exposed in HTML, JSON, and console reporters with an explicit disclaimer.

2. Maven version semantics are not fully modeled:
Version applicability logic is semver-oriented and may not cover all Maven edge cases.

3. Exploitability/popularity enrichment is limited:
Risk scoring includes a popularity-aware weight using a curated percentile catalog, but no live downloads/stars API integration is in place.

4. Multi-project/workspace scan mode is supported at CLI level:
The CLI accepts multiple project paths in one invocation; scanner-level merge across paths is sequential rather than unified.

5. Web UI is minimal:
A Flask-based web interface exists (`ui/app.py`) for scan submission and result browsing, but does not include interactive dashboards or trend graphs.

## Validation Notes

Automated tests cover analyzers, scanner merging, risk engine behavior, output generation, SARIF shape, vulnerability service behavior, recommender logic, CLI exit-code policy, and reporter graph exposure. 66 tests pass as of the last CI run.

Reference test suites:
- tests/test_analyzers.py
- tests/test_cli.py
- tests/test_normalizer.py
- tests/test_outputs.py
- tests/test_recommender.py
- tests/test_reporter_graph.py
- tests/test_requirements_analyzer.py
- tests/test_risk_engine.py
- tests/test_sarif_reporter.py
- tests/test_scanner_merging.py
- tests/test_scanner_merging_and_html.py
- tests/test_vulnerability_service.py
- tests/test_ui_app.py
