from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import asdict
from typing import List

from .models import DeltaReport, SecurityChangeView

import os

api_key = os.environ["API_KEY"]

class OpenAIReporter:
    def __init__(self, model: str, base_url: str) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")

    def generate_report(
        self,
        delta: DeltaReport,
        change_view: SecurityChangeView,
        baseline_label: str = "previous_pull_request",
        current_label: str = "new_pull_request",
    ) -> str:
        prompt = self._build_prompt(delta, change_view, baseline_label=baseline_label, current_label=current_label)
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

    def _build_prompt(
        self,
        delta: DeltaReport,
        change_view: SecurityChangeView,
        baseline_label: str,
        current_label: str,
    ) -> str:
        summary_payload = {
            "comparison_context": {
                "baseline_label": baseline_label,
                "current_label": current_label,
            },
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
            f"Compara exactamente dos conjuntos de reportes: '{baseline_label}' (anterior) vs '{current_label}' (nuevo).\n"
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
