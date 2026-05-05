from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import asdict
from typing import List, Optional

from .models import DeltaReport, SecurityChangeView



class OpenRouterReporter:
    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        app_url: Optional[str] = None,
        app_name: Optional[str] = None,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.app_url = app_url
        self.app_name = app_name

    def generate_report(
        self,
        delta: DeltaReport,
        change_view: SecurityChangeView,
        baseline_label: str = "previous_pull_request",
        current_label: str = "new_pull_request",
    ) -> str:
        prompt = self._build_prompt(delta, change_view, baseline_label=baseline_label, current_label=current_label)
        candidate_models = []
        for candidate in (self.model, "openrouter/auto"):
            if candidate and candidate not in candidate_models:
                candidate_models.append(candidate)

        last_error = "Unknown error"
        body = None
        for candidate_model in candidate_models:
            try:
                body = self._call_openrouter(prompt=prompt, model=candidate_model)
                break
            except RuntimeError as exc:
                last_error = str(exc)
                # Retry only on known model-availability issue.
                if "No endpoints found" in last_error and candidate_model != "openrouter/auto":
                    continue
                raise

        if body is None:
            raise RuntimeError(last_error)

        choices = body.get("choices")
        if isinstance(choices, list) and choices:
            message = choices[0].get("message", {})
            content = message.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()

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

    def _call_openrouter(self, prompt: str, model: str) -> dict:
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": prompt,
                }
            ],
        }
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if self.app_url:
            headers["HTTP-Referer"] = self.app_url
        if self.app_name:
            headers["X-Title"] = self.app_name
        request = urllib.request.Request(
            url=f"{self.base_url}/chat/completions",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            response_text = ""
            try:
                response_text = exc.read().decode("utf-8", errors="replace")
            except Exception:
                response_text = ""
            raise RuntimeError(
                f"OpenRouter HTTP {exc.code}: {exc.reason}. Body: {response_text[:500]}"
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"No se pudo generar el informe con la API de IA: {exc}")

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


# Backward compatibility name.
OpenAIReporter = OpenRouterReporter
