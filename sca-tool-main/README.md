# Modular Software Composition Analysis (SCA) Tool

## Project Overview

This repository contains a modular **Software Composition Analysis (SCA)** prototype developed as part of a **DevSecOps academic project**. The tool scans a target project to:

- discover dependencies from supported manifests and best-effort source analysis,
- query the **NVD (National Vulnerability Database)** for potentially relevant CVEs,
- compute a **prioritized risk view** using severity and simple contextual factors,
- generate **remediation recommendations** where possible, and
- export results in multiple reporting formats (console, JSON, CSV, SARIF, HTML).

The current prototype is primarily focused on **Python projects**, while also including **initial Maven/Java support** as an extension.

### Why SCA matters in DevSecOps

Modern software is heavily built on open-source and third-party components. In a DevSecOps context, SCA helps identify known vulnerable dependencies early in the lifecycle, from local development to CI/CD pipelines and release preparation. While SCA does not replace secure coding, code review, SAST, or DAST, it provides visibility into supply-chain risk and supports earlier remediation decisions.

## Objectives

### What CVE and severity mean

A CVE is a public identifier for a known security issue (for example, CVE-2024-12345).
Severity expresses likely impact, commonly via CVSS score bands from Low to Critical.
Higher severity usually indicates greater exploitation risk or broader impact if unpatched.
In this project, severity helps prioritize remediation order, not guarantee exploitability in every environment.

The main objectives of this project are:

- Build a modular SCA prototype that can be extended with new analyzers and output formats.
- Support multiple dependency discovery sources, including manifest-based and source-based analysis.
- Integrate an automated dependency security check into CI/CD.
- Provide both human-readable and machine-consumable reports.
- Serve as a practical academic prototype for experimenting with DevSecOps-oriented dependency security workflows.

## Implemented Improvements

This project started from a professor-provided baseline script focused on scanning Python requirements against NVD. It was extended into a more complete prototype with the following improvements:

- **CI/CD integration**
  - A GitLab CI pipeline validates syntax, runs tests, executes scans, and generates downloadable report artifacts.

- **Python source analysis**
  - Best-effort discovery of imported Python packages from source files, complementing manifest-based scanning.

- **Prioritized risk analysis**
  - A simple risk engine that combines vulnerability severity with contextual factors such as dependency scope, configurable business impact, and a popularity-aware weighting factor derived from a curated percentile catalog.

- **Patch recommendation and alternative library suggestions**
  - A recommender component that suggests remediation direction, best-effort fixed-version guidance, and alternative libraries when no fixed version is available.

- **Maven/Java support**
  - An analyzer for `pom.xml` that adds initial support for Java dependency discovery in Maven-based projects.

- **Transitive dependency graph (partial)**
  - Parent-child dependency relationships are captured from Pipfile.lock and pip-compile lockfiles and exposed in HTML, JSON, and console reports with an explicit partial-coverage disclaimer.

- **Colorized console output and progress indicators**
  - ANSI-colored severity labels and per-project scan progress in console mode, with `--no-color` and `--no-progress` flags for CI environments.

- **Minimal Flask web UI**
  - A lightweight web interface (`ui/app.py`) for submitting scans and browsing results without the command line.

- **HTML reporting / visualization**
  - A browser-friendly HTML report to present results in a more readable format than raw JSON, CSV, or SARIF.

- **JSON / CSV / SARIF outputs**
  - Multiple export formats for different use cases:
    - **JSON** for structured processing (includes dependency graph when available),
    - **CSV** for spreadsheet-friendly output,
    - **SARIF** for compatibility with security tooling and machine-readable reporting.

## Project Architecture

The tool is organized into a modular structure with clearly separated responsibilities:

- `analyzers/`
  - Dependency discovery per source type and ecosystem.
  - Includes analyzers for:
    - `requirements.txt`
    - `pyproject.toml`
    - `Pipfile`
    - `setup.py`
    - Python source imports
    - Maven `pom.xml`

- `core/`
  - Core scanning logic and domain models.
  - Includes:
    - dependency normalization,
    - vulnerability lookup and caching,
    - risk scoring,
    - recommendation logic,
    - scan orchestration.

- `outputs/`
  - Report writers for supported formats:
    - console
    - JSON
    - CSV
    - SARIF
    - HTML

- `tests/`
  - `pytest`-based validation of selected core behaviors and outputs.

- `ui/`
  - Minimal Flask web interface (`ui/app.py`) for scan submission and result browsing.
- `cli.py`
  - Command-line interface for argument parsing, output selection, and fail-on-severity behavior.

- `main.py`
  - Lightweight application entrypoint that delegates execution to the CLI.

## Folder Structure

```text
.
├── analyzers/
│   ├── maven_analyzer.py
│   ├── pipfile_analyzer.py
│   ├── pyproject_analyzer.py
│   ├── python_source_analyzer.py
│   ├── requirements_analyzer.py
│   └── setup_analyzer.py
├── core/
│   ├── dependency_graph.py
│   ├── models.py
│   ├── normalizer.py
│   ├── recommender.py
│   ├── risk_engine.py
│   ├── scanner.py
│   └── vulnerability_service.py
├── outputs/
│   ├── console_reporter.py
│   ├── csv_reporter.py
│   ├── html_reporter.py
│   ├── json_reporter.py
│   └── sarif_reporter.py
├── tests/
│   ├── conftest.py
│   ├── test_analyzers.py
│   ├── test_cli.py
│   ├── test_normalizer.py
│   ├── test_outputs.py
│   ├── test_recommender.py
│   ├── test_reporter_graph.py
│   ├── test_requirements_analyzer.py
│   ├── test_risk_engine.py
│   ├── test_sarif_reporter.py
│   ├── test_scanner_merging.py
│   ├── test_scanner_merging_and_html.py
│   ├── test_ui_app.py
│   └── test_vulnerability_service.py
├── ui/
│   └── app.py
├── .env.example
├── .gitlab-ci.yml
├── .gitignore
├── cli.py
├── config.py
└── main.py
```

## Installation and Requirements

### Prerequisites

- Python 3.11
- Internet access to the NVD API for live queries, unless cached results are used

### Required Python packages

The project currently relies on:

- `requests`
- `packaging`
- `pytest`

Install them with:

```bash
pip install requests packaging pytest
```

If a `requirements.txt` file is available in your local copy, you may also use:

```bash
pip install -r requirements.txt
```

### Optional configuration

You can copy the example environment file:

```bash
cp .env.example .env
```

Supported configuration variables include:

- `NVD_API_KEY`  
  Optional, but recommended for improved NVD API rate limits.

- `NVD_API_URL`  
  NVD CVE API endpoint.

- `CACHE_DB_PATH`  
  Path to the local SQLite cache.

- `RESULTS_PER_PAGE`  
  Maximum number of NVD results requested per query.

- `DEFAULT_FAIL_ON_SEVERITY`  
  Default severity threshold for CLI fail behavior.

- `DEFAULT_OUTPUT_FORMAT`  
  Default report output format.

## Usage Examples

Run the tool from the repository root using `main.py`.

### Console output

```bash
python main.py . --format console
```

### JSON report

```bash
python main.py . --format json --output outputs/report.json
```

### CSV report

```bash
python main.py . --format csv --output outputs/report.csv
```

### SARIF report

```bash
python main.py . --format sarif --output outputs/report.sarif
```

### HTML report

```bash
python main.py . --format html --output outputs/report.html
```

### Fail on severity threshold

```bash
python main.py . --format console --fail-on-severity HIGH
```

### Confidence-aware fail policy

By default, fail-on-severity considers only high-confidence findings.
To include low-confidence findings in CI fail decisions, use:

```bash
python main.py . --format console --fail-on-severity HIGH --include-low-confidence-in-fail
```

### Scan multiple projects/workspaces

```bash
python main.py service-a service-b --format sarif --output outputs/multi.sarif
```

### Adjust business impact

```bash
python main.py . --format console --business-impact 5
```

## CI/CD Pipeline

The repository includes a GitLab pipeline defined in `.gitlab-ci.yml`.

The pipeline is organized into four stages:

### `validate`

Validates Python syntax using `python -m compileall .`

### `test`

Runs the automated test suite with `pytest`

### `security`

Executes the scanner in console mode as an automated dependency security check

### `report`

Generates downloadable artifacts:

- `outputs/report.json`
- `outputs/report.csv`
- `outputs/report.sarif`
- `outputs/report.html`

This allows the project to demonstrate an automated DevSecOps workflow in which scanning and reporting are integrated directly into version control and CI/CD.

## Testing

Testing is implemented with `pytest`. The current test suite focuses on validating selected core behaviors, including:

- dependency normalization,
- requirement parsing,
- risk scoring logic (including popularity-aware weighting),
- recommender and alternative library suggestions,
- vulnerability filtering safety,
- CVE deduplication,
- SARIF report structure,
- transitive graph exposure in HTML, JSON, and console reporters,
- CLI exit-code and confidence-aware fail policy,
- Flask web UI route behavior.

**66 tests pass** as of the last CI run.

This is an academic prototype, so the goal of the test suite is to validate the main workflow and reduce regressions, not to claim production-level assurance.

## Limitations

This project is a functional academic prototype, but it has important limitations:

### Dependency-to-vulnerability matching is best-effort

Package identification and mapping to NVD/CPE records is heuristic and not fully precise.

### False positives are possible

NVD keyword and CPE-based matching can associate CVEs that are not truly applicable to the scanned dependency.

### Source-based dependency discovery may lack exact versions

Imports discovered directly from source files often do not provide pinned versions, which reduces vulnerability applicability precision.

### Transitive dependency analysis is partial

Parent-child edges are captured from Pipfile.lock and pip-compile lockfiles and exposed in reports. Full resolver-level transitive expansion across all ecosystems is not performed.

### Maven support is still initial

Maven dependency parsing exists, but ecosystem-specific matching and precision are not yet mature.

### Remediation guidance is approximate

Patch recommendations and fixed-version suggestions depend on available data and should be interpreted as best-effort guidance.

## Future Work

Potential future improvements include:

- stronger dependency-to-CVE matching logic,
- full transitive dependency resolution via lockfile parsers and resolver integration,
- improved version handling and ecosystem-aware package identification,
- more reliable remediation guidance and live advisory enrichment,
- support for additional ecosystems such as npm, NuGet, or Go modules,
- interactive web UI with trend graphs and historical comparison,
- PDF report export,
- more advanced CI/CD policy controls and per-scope severity gating.

## Brief Comparison with Snyk and Dependabot

This project provides a transparent, customizable SCA prototype suitable for academic and internal experimentation, while Snyk and Dependabot are mature production platforms with broader ecosystem intelligence.

- Strengths of this project:
  - fully inspectable local logic for dependency discovery, matching, and scoring,
  - customizable CI policy behavior and multiple report formats (JSON/CSV/SARIF/HTML),
  - easy experimentation with research-oriented heuristics and risk models.

- Where Snyk/Dependabot are stronger:
  - larger and continuously curated advisory datasets,
  - deeper ecosystem-native remediation workflows and automated pull requests,
  - broader enterprise-grade governance, policy, and monitoring features.

In practice, this tool is best positioned as a learning and prototyping platform, not a direct replacement for commercial-grade SCA products.

## Authors / Academic Context

Developed by Lorela Elezaj as part of a DevSecOps academic project.

This repository documents the implemented prototype, its modular architecture, validation approach, reporting capabilities, CI/CD integration, and known limitations. It is intended both as project documentation and as a foundation for the final academic report.
