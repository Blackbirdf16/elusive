from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass
class Finding:
    tool: str
    category: str
    severity: str
    title: str
    description: str
    file_path: Optional[str]
    line: Optional[int]
    fingerprint: str
    evidence: str

    def pointer(self) -> Optional[str]:
        if not self.file_path:
            return None
        if self.line:
            return f"{self.file_path}:{self.line}"
        return self.file_path


@dataclass
class DeltaReport:
    new: List[Finding]
    resolved: List[Finding]
    persistent: List[Finding]


@dataclass
class SecurityChangeView:
    attack_surface_before: List[str]
    attack_surface_after: List[str]
    trust_boundaries_introduced: List[str]
    permissions_expanded: List[str]
    permissions_reduced: List[str]


class SecurityReportAggregator:
    ATTACK_SURFACE_HINTS = (
        "endpoint",
        "route",
        "api",
        "public",
        "exposed",
        "unauthenticated",
        "open redirect",
        "ssrf",
        "xss",
    )
    TRUST_BOUNDARY_HINTS = (
        "external",
        "third-party",
        "outbound",
        "http://",
        "https://",
        "requests.",
        "webhook",
        "s3",
        "queue",
        "smtp",
        "boto3",
    )
    PERMISSION_EXPANDED_HINTS = (
        "unauthenticated",
        "anonymous",
        "allow_any",
        "public",
        "missing authorization",
        "privilege escalation",
        "admin",
        "access control",
    )
    PERMISSION_REDUCED_HINTS = (
        "auth added",
        "authentication required",
        "fixed authorization",
        "hardened",
        "restricted access",
        "least privilege",
        "permission tightened",
    )

    def load_findings_from_dir(self, directory: str) -> List[Finding]:
        findings: List[Finding] = []
        if not os.path.isdir(directory):
            return findings

        for root, _, files in os.walk(directory):
            for filename in files:
                full_path = os.path.join(root, filename)
                findings.extend(self._parse_file(full_path))
        return findings

    def _parse_file(self, path: str) -> List[Finding]:
        lower = os.path.basename(path).lower()

        if lower.endswith(".sarif") or lower.endswith(".sarif.json"):
            return self._parse_sarif(path)
        if lower.endswith(".json"):
            return self._parse_generic_json(path)
        if lower.endswith(".txt") or lower.endswith(".log"):
            return self._parse_plain_text(path)
        return []

    def _parse_sarif(self, path: str) -> List[Finding]:
        data = self._read_json(path)
        if not isinstance(data, dict):
            return []

        findings: List[Finding] = []
        for run in data.get("runs", []):
            tool_name = (
                (((run.get("tool") or {}).get("driver") or {}).get("name"))
                or "sarif-tool"
            )
            rules = {}
            for rule in (((run.get("tool") or {}).get("driver") or {}).get("rules") or []):
                rule_id = str(rule.get("id") or "")
                rules[rule_id] = rule

            for result in run.get("results", []):
                rule_id = str(result.get("ruleId") or "")
                rule_data = rules.get(rule_id, {})
                title = (
                    ((result.get("message") or {}).get("text"))
                    or ((rule_data.get("shortDescription") or {}).get("text"))
                    or rule_id
                    or "SARIF finding"
                )
                severity = self._normalize_severity(
                    str(result.get("level") or rule_data.get("defaultConfiguration", {}).get("level") or "medium")
                )
                location = ((result.get("locations") or [{}])[0].get("physicalLocation") or {})
                artifact = location.get("artifactLocation") or {}
                region = location.get("region") or {}
                file_path = artifact.get("uri")
                line = region.get("startLine")
                description = (
                    ((rule_data.get("fullDescription") or {}).get("text"))
                    or ((result.get("message") or {}).get("markdown"))
                    or ""
                )
                evidence = f"{rule_id} {title}".strip()
                findings.append(
                    self._build_finding(
                        tool=tool_name,
                        category="sast",
                        severity=severity,
                        title=title,
                        description=description,
                        file_path=file_path,
                        line=self._to_int(line),
                        evidence=evidence,
                    )
                )
        return findings

    def _parse_generic_json(self, path: str) -> List[Finding]:
        data = self._read_json(path)
        if data is None:
            return []

        lower = os.path.basename(path).lower()
        if "safety" in lower:
            return self._parse_safety_json(data)
        if isinstance(data, dict) and "runs" in data:
            return self._parse_sarif(path)
        return self._parse_loose_json(data, path)

    def _parse_safety_json(self, data: object) -> List[Finding]:
        findings: List[Finding] = []
        if not isinstance(data, (dict, list)):
            return findings

        if isinstance(data, dict):
            candidates = data.get("vulnerabilities") or data.get("issues") or []
        else:
            candidates = data

        if not isinstance(candidates, list):
            return findings

        for item in candidates:
            if not isinstance(item, dict):
                continue
            title = str(item.get("advisory") or item.get("issue") or item.get("cve") or "Dependency vulnerability")
            package = str(item.get("package_name") or item.get("package") or "unknown-package")
            version = str(item.get("analyzed_version") or item.get("installed_version") or "unknown-version")
            vuln_id = str(item.get("vulnerability_id") or item.get("cve") or "")
            severity = self._normalize_severity(str(item.get("severity") or "high"))
            description = f"{package}@{version} {vuln_id}".strip()
            findings.append(
                self._build_finding(
                    tool="safety",
                    category="sca",
                    severity=severity,
                    title=title,
                    description=description,
                    file_path="requirements.txt",
                    line=None,
                    evidence=description,
                )
            )
        return findings

    def _parse_loose_json(self, data: object, path: str) -> List[Finding]:
        findings: List[Finding] = []

        # Parse common "findings/issues/results/vulnerabilities" containers.
        containers = []
        if isinstance(data, dict):
            for key in ("findings", "issues", "results", "vulnerabilities", "alerts"):
                value = data.get(key)
                if isinstance(value, list):
                    containers.extend(value)
        elif isinstance(data, list):
            containers = data

        for item in containers:
            if not isinstance(item, dict):
                continue
            tool = str(item.get("tool") or os.path.basename(path))
            title = str(item.get("title") or item.get("name") or item.get("message") or "Security finding")
            severity = self._normalize_severity(str(item.get("severity") or item.get("level") or "medium"))
            description = str(item.get("description") or item.get("details") or "")
            file_path = str(item.get("file") or item.get("path") or "") or None
            line = self._to_int(item.get("line") or item.get("line_number"))
            evidence = str(item.get("rule") or item.get("id") or title)
            findings.append(
                self._build_finding(
                    tool=tool,
                    category="security",
                    severity=severity,
                    title=title,
                    description=description,
                    file_path=file_path,
                    line=line,
                    evidence=evidence,
                )
            )
        return findings

    def _parse_plain_text(self, path: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.readlines()
        except OSError:
            return findings

        lower = os.path.basename(path).lower()
        tool = "text-tool"
        category = "security"
        if "bandit" in lower:
            tool = "bandit"
            category = "sast"
        elif "pylint" in lower:
            tool = "pylint"
            category = "code-quality"
        elif "secret" in lower:
            tool = "secrets-scan"
            category = "secrets"

        pointer_pattern = re.compile(r"(?P<file>[\w./\\-]+\.\w+):(?P<line>\d+)")
        severity_pattern = re.compile(r"(?i)\b(low|medium|high|critical|warning|error)\b")

        for line in lines:
            if not line.strip():
                continue
            pointer_match = pointer_pattern.search(line)
            severity_match = severity_pattern.search(line)
            file_path = pointer_match.group("file") if pointer_match else None
            line_number = self._to_int(pointer_match.group("line")) if pointer_match else None
            severity = self._normalize_severity(severity_match.group(1) if severity_match else "medium")
            findings.append(
                self._build_finding(
                    tool=tool,
                    category=category,
                    severity=severity,
                    title=line.strip()[:140],
                    description=line.strip(),
                    file_path=file_path,
                    line=line_number,
                    evidence=line.strip(),
                )
            )
        return findings

    def compute_delta(self, current: Sequence[Finding], baseline: Sequence[Finding]) -> DeltaReport:
        current_map = {finding.fingerprint: finding for finding in current}
        baseline_map = {finding.fingerprint: finding for finding in baseline}

        new_items = [current_map[key] for key in sorted(current_map.keys() - baseline_map.keys())]
        resolved_items = [baseline_map[key] for key in sorted(baseline_map.keys() - current_map.keys())]
        persistent_items = [current_map[key] for key in sorted(current_map.keys() & baseline_map.keys())]

        return DeltaReport(new=new_items, resolved=resolved_items, persistent=persistent_items)

    def compute_security_change_view(
        self, current: Sequence[Finding], baseline: Sequence[Finding], delta: DeltaReport
    ) -> SecurityChangeView:
        before = self._extract_attack_surface(baseline)
        after = self._extract_attack_surface(current)
        trust_boundaries = self._extract_trust_boundaries(delta.new)
        permissions_expanded = self._extract_permission_changes(delta.new, self.PERMISSION_EXPANDED_HINTS)
        permissions_reduced = self._extract_permission_changes(delta.resolved, self.PERMISSION_EXPANDED_HINTS)

        return SecurityChangeView(
            attack_surface_before=before,
            attack_surface_after=after,
            trust_boundaries_introduced=trust_boundaries,
            permissions_expanded=permissions_expanded,
            permissions_reduced=permissions_reduced,
        )

    def build_fallback_report(self, delta: DeltaReport) -> str:
        change_view = self.compute_security_change_view(
            current=delta.new + delta.persistent,
            baseline=delta.resolved + delta.persistent,
            delta=delta,
        )
        lines = []
        lines.append("Informe unificado de seguridad (fallback local, sin LLM)")
        lines.append("")
        lines.append(
            f"Hallazgos nuevos: {len(delta.new)} | Persistentes: {len(delta.persistent)} | Resueltos: {len(delta.resolved)}"
        )
        lines.append("")

        if delta.new:
            lines.append("Cambios de seguridad detectados en esta iteracion:")
            for finding in delta.new[:20]:
                pointer = finding.pointer() or "sin puntero"
                lines.append(
                    f"- [{finding.severity}] {finding.tool} | {finding.title} | codigo: {pointer}"
                )
            lines.append("")

        if delta.resolved:
            lines.append("Mejoras respecto a baseline:")
            for finding in delta.resolved[:10]:
                pointer = finding.pointer() or "sin puntero"
                lines.append(
                    f"- [resuelto] {finding.tool} | {finding.title} | codigo: {pointer}"
                )
            lines.append("")

        lines.append("Superficie de ataque antes / despues:")
        if change_view.attack_surface_before:
            lines.append(f"- Antes: {', '.join(change_view.attack_surface_before[:12])}")
        else:
            lines.append("- Antes: sin evidencia clara en reportes previos.")
        if change_view.attack_surface_after:
            lines.append(f"- Despues: {', '.join(change_view.attack_surface_after[:12])}")
        else:
            lines.append("- Despues: sin evidencia clara en reportes actuales.")
        lines.append("")

        lines.append("Nuevas fronteras de confianza introducidas:")
        if change_view.trust_boundaries_introduced:
            for item in change_view.trust_boundaries_introduced[:12]:
                lines.append(f"- {item}")
        else:
            lines.append("- No se detectan nuevas fronteras de confianza en los hallazgos nuevos.")
        lines.append("")

        lines.append("Permisos ampliados/reducidos:")
        if change_view.permissions_expanded:
            for item in change_view.permissions_expanded[:12]:
                lines.append(f"- [ampliado] {item}")
        else:
            lines.append("- [ampliado] No hay evidencias directas de ampliacion de permisos.")
        if change_view.permissions_reduced:
            for item in change_view.permissions_reduced[:12]:
                lines.append(f"- [reducido] {item}")
        else:
            lines.append("- [reducido] No hay evidencias directas de reduccion de permisos.")
        lines.append("")

        lines.append("Punteros recomendados para revision:")
        pointers = []
        for finding in delta.new[:30]:
            pointer = finding.pointer()
            if pointer and pointer not in pointers:
                pointers.append(pointer)
        if not pointers:
            lines.append("- No se encontraron punteros de codigo en los reportes.")
        else:
            for pointer in pointers:
                lines.append(f"- {pointer}")

        return "\n".join(lines)

    def _extract_attack_surface(self, findings: Sequence[Finding]) -> List[str]:
        values: List[str] = []
        route_pattern = re.compile(r"(/[\w./:-]+)")
        for finding in findings:
            text = " ".join([finding.title, finding.description, finding.evidence]).lower()
            if any(hint in text for hint in self.ATTACK_SURFACE_HINTS):
                routes = route_pattern.findall(" ".join([finding.title, finding.description, finding.evidence]))
                if routes:
                    for route in routes:
                        values.append(route)
                else:
                    pointer = finding.pointer() or finding.tool
                    values.append(pointer)
        return self._dedupe(values)

    def _extract_trust_boundaries(self, findings: Sequence[Finding]) -> List[str]:
        values: List[str] = []
        url_pattern = re.compile(r"(https?://[^\s]+)")
        for finding in findings:
            text_full = " ".join([finding.title, finding.description, finding.evidence])
            text = text_full.lower()
            if any(hint in text for hint in self.TRUST_BOUNDARY_HINTS):
                urls = url_pattern.findall(text_full)
                pointer = finding.pointer() or "sin puntero"
                if urls:
                    values.append(f"{pointer} -> {urls[0]}")
                else:
                    values.append(f"{pointer} -> {finding.title}")
        return self._dedupe(values)

    def _extract_permission_changes(self, findings: Sequence[Finding], hints: Sequence[str]) -> List[str]:
        values: List[str] = []
        for finding in findings:
            text = " ".join([finding.title, finding.description, finding.evidence]).lower()
            if any(hint in text for hint in hints):
                pointer = finding.pointer() or "sin puntero"
                values.append(f"{pointer} | {finding.title}")
        return self._dedupe(values)

    def _dedupe(self, values: Sequence[str]) -> List[str]:
        seen = set()
        output: List[str] = []
        for value in values:
            if value in seen:
                continue
            seen.add(value)
            output.append(value)
        return output

    def _build_finding(
        self,
        tool: str,
        category: str,
        severity: str,
        title: str,
        description: str,
        file_path: Optional[str],
        line: Optional[int],
        evidence: str,
    ) -> Finding:
        fingerprint_source = "|".join(
            [
                tool.strip().lower(),
                category.strip().lower(),
                severity.strip().lower(),
                title.strip().lower(),
                (file_path or "").strip().lower(),
                str(line or ""),
                evidence.strip().lower(),
            ]
        )
        fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()[:24]
        return Finding(
            tool=tool.strip() or "unknown-tool",
            category=category.strip() or "security",
            severity=self._normalize_severity(severity),
            title=title.strip() or "Security finding",
            description=description.strip(),
            file_path=file_path.strip() if isinstance(file_path, str) and file_path.strip() else None,
            line=line,
            fingerprint=fingerprint,
            evidence=evidence.strip(),
        )

    def _read_json(self, path: str) -> Optional[object]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return json.load(handle)
        except (OSError, json.JSONDecodeError):
            return None

    def _normalize_severity(self, raw: str) -> str:
        value = (raw or "").strip().lower()
        if value in ("critical",):
            return "critical"
        if value in ("high", "error"):
            return "high"
        if value in ("medium", "warning", "warn"):
            return "medium"
        if value in ("low", "info", "informational", "note"):
            return "low"
        return "medium"

    def _to_int(self, value: object) -> Optional[int]:
        try:
            if value is None:
                return None
            number = int(str(value))
            if number > 0:
                return number
            return None
        except (TypeError, ValueError):
            return None


class OpenAIReporter:
    def __init__(self, api_key: str, model: str, base_url: str) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")

    def generate_report(self, delta: DeltaReport, change_view: SecurityChangeView) -> str:
        prompt = self._build_prompt(delta, change_view)
        payload = {
            "model": self.model,
            "input": prompt,
        }
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url=f"{self.base_url}/responses",
            data=data,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                raw = response.read().decode("utf-8")
                body = json.loads(raw)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError):
            raise RuntimeError("No se pudo generar el informe con la API de IA.")

        text = body.get("output_text")
        if isinstance(text, str) and text.strip():
            return text.strip()

        # Fallback for alternative response shapes.
        if isinstance(body.get("output"), list):
            chunks: List[str] = []
            for item in body["output"]:
                for content in item.get("content", []):
                    text_value = content.get("text")
                    if text_value:
                        chunks.append(text_value)
            if chunks:
                return "\n".join(chunks).strip()

        raise RuntimeError("La API de IA respondio sin texto utilizable.")

    def _build_prompt(self, delta: DeltaReport, change_view: SecurityChangeView) -> str:
        summary_payload = {
            "new_count": len(delta.new),
            "persistent_count": len(delta.persistent),
            "resolved_count": len(delta.resolved),
            "new_findings": [asdict(finding) for finding in delta.new[:80]],
            "persistent_findings": [asdict(finding) for finding in delta.persistent[:40]],
            "resolved_findings": [asdict(finding) for finding in delta.resolved[:40]],
            "security_change_view": asdict(change_view),
        }
        instructions = (
            "Eres un analista de seguridad DevSecOps.\n"
            "Genera un unico informe en espanol, en lenguaje natural, y con este formato:\n"
            "1) Resumen ejecutivo (maximo 8 lineas)\n"
            "2) Superficie de ataque antes/despues\n"
            "3) Nuevas fronteras de confianza introducidas\n"
            "4) Permisos ampliados/reducidos\n"
            "5) Cambios de seguridad de esta iteracion (nuevos, persistentes, resueltos)\n"
            "6) Riesgo por categoria (SAST, DAST, SCA, secretos, otros)\n"
            "7) Punteros al codigo con formato archivo:linea\n"
            "8) Recomendaciones priorizadas (maximo 6)\n"
            "No inventes datos que no esten en el JSON."
        )
        return f"{instructions}\n\nJSON_DE_ENTRADA:\n{json.dumps(summary_payload, ensure_ascii=False)}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Unifica reportes de seguridad y genera un informe natural con IA.")
    parser.add_argument("--current-dir", help="Directorio con reportes actuales.")
    parser.add_argument("--baseline-dir", help="Directorio con reportes baseline para calcular cambios.")
    parser.add_argument("--new-pr-dir", help="Alias de --current-dir: reportes del nuevo pull request.")
    parser.add_argument("--last-pr-dir", help="Alias de --baseline-dir: reportes del ultimo pull request.")
    parser.add_argument("--output", default="security-unified-report.md", help="Fichero de salida del informe.")
    parser.add_argument("--dump-json", help="Guarda el payload normalizado en JSON para auditoria.")
    parser.add_argument("--no-llm", action="store_true", help="Evita llamada a IA y genera informe local.")
    args = parser.parse_args()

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

    report_text: str
    if args.no_llm:
        report_text = aggregator.build_fallback_report(delta)
    else:
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        model = os.getenv("OPENAI_MODEL", "gpt-5-mini").strip()
        base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
        if not api_key:
            report_text = (
                "OPENAI_API_KEY no configurada. Se genera informe fallback local.\n\n"
                + aggregator.build_fallback_report(delta)
            )
        else:
            try:
                reporter = OpenAIReporter(api_key=api_key, model=model, base_url=base_url)
                report_text = reporter.generate_report(delta, change_view)
            except RuntimeError:
                report_text = (
                    "La llamada al modelo fallo. Se genera informe fallback local.\n\n"
                    + aggregator.build_fallback_report(delta)
                )

    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(report_text + "\n")

    print(f"Informe generado en: {args.output}")
    print(f"Hallazgos nuevos: {len(delta.new)} | Persistentes: {len(delta.persistent)} | Resueltos: {len(delta.resolved)}")


if __name__ == "__main__":
    main()
