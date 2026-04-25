from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict
from typing import Optional

from .aggregator import SecurityReportAggregator
from .llm_reporter import OpenRouterReporter


def _read_first_env(*names: str) -> str:
    for name in names:
        value = os.getenv(name, "").strip()
        if value:
            return value
    return ""


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Unifica reportes de seguridad y genera un informe natural con IA.")
    parser.add_argument("--current-dir", help="Directorio con reportes actuales.")
    parser.add_argument("--baseline-dir", help="Directorio con reportes baseline para calcular cambios.")
    parser.add_argument("--new-pr-dir", help="Alias de --current-dir: reportes del nuevo pull request.")
    parser.add_argument("--last-pr-dir", help="Alias de --baseline-dir: reportes del ultimo pull request.")
    parser.add_argument("--current-label", default="new_pull_request", help="Etiqueta del conjunto de reportes actuales.")
    parser.add_argument("--baseline-label", default="previous_pull_request", help="Etiqueta del conjunto de reportes baseline.")
    parser.add_argument("--output", default="security-unified-report.md", help="Fichero de salida del informe.")
    parser.add_argument("--dump-json", help="Guarda el payload normalizado en JSON para auditoria.")
    parser.add_argument("--no-llm", action="store_true", help="Evita llamada a IA y genera informe local.")
    args = parser.parse_args(argv)

    current_dir = args.current_dir or args.new_pr_dir
    baseline_dir = args.baseline_dir or args.last_pr_dir
    if not current_dir:
        raise SystemExit("Debes indicar --current-dir o --new-pr-dir.")

    aggregator = SecurityReportAggregator()
    current = aggregator.load_findings_from_dir(current_dir)
    baseline = aggregator.load_findings_from_dir(baseline_dir) if baseline_dir else []
    delta = aggregator.compute_delta(current=current, baseline=baseline)
    change_view = aggregator.compute_security_change_view(current=current, baseline=baseline, delta=delta)

    if args.dump_json:
        payload = {
            "comparison_context": {
                "baseline_label": args.baseline_label,
                "current_label": args.current_label,
            },
            "current": [asdict(item) for item in current],
            "baseline": [asdict(item) for item in baseline],
            "delta": {
                "new": [asdict(item) for item in delta.new],
                "resolved": [asdict(item) for item in delta.resolved],
                "persistent": [asdict(item) for item in delta.persistent],
            },
            "security_change_view": asdict(change_view),
        }
        with open(args.dump_json, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)

    report_text = ""
    if args.no_llm:
        report_text = aggregator.build_fallback_report(delta)
    else:
        api_key = _read_first_env("OPENROUTER_API_KEY", "OPENROUTER_KEY", "API_KEY", "OPENAI_API_KEY")
        model = _read_first_env("OPENROUTER_MODEL", "MODEL", "OPENAI_MODEL") or "qwen/qwen3-32b:free"
        base_url = _read_first_env("OPENROUTER_BASE_URL", "BASE_URL", "OPENAI_BASE_URL") or "https://openrouter.ai/api/v1"
        app_url = _read_first_env("OPENROUTER_APP_URL")
        app_name = _read_first_env("OPENROUTER_APP_NAME")
        if not api_key:
            report_text = (
                "No se encontro API key (OPENROUTER_API_KEY/OPENROUTER_KEY/API_KEY). Se genera informe fallback local.\n\n"
                + aggregator.build_fallback_report(delta)
            )
        else:
            try:
                reporter = OpenRouterReporter(
                    api_key=api_key,
                    model=model,
                    base_url=base_url,
                    app_url=app_url or None,
                    app_name=app_name or None,
                )
                report_text = reporter.generate_report(
                    delta,
                    change_view,
                    baseline_label=args.baseline_label,
                    current_label=args.current_label,
                )
            except Exception as exc:
                report_text = (
                    f"La llamada al modelo fallo ({exc}). Se genera informe fallback local.\n\n"
                    + aggregator.build_fallback_report(delta)
                )

    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(report_text + "\n")

    print(f"Informe generado en: {args.output}")
    print(f"Hallazgos nuevos: {len(delta.new)} | Persistentes: {len(delta.persistent)} | Resueltos: {len(delta.resolved)}")
