No se encontro API key (OPENROUTER_API_KEY/OPENROUTER_KEY/API_KEY). Se genera informe fallback local.

Informe unificado de seguridad (fallback local, sin LLM)

Hallazgos nuevos: 1 | Persistentes: 1 | Resueltos: 1

Cambios de seguridad detectados en esta iteracion:
- [medium] bandit | >> Issue: [B101:assert_used] Use of assert detected. file.py:42 Severity: Medium | codigo: file.py:42

Mejoras respecto a baseline:
- [resuelto] bandit | Public endpoint /api/test app.py:10 Severity: High | codigo: app.py:10

Superficie de ataque antes / despues:
- Antes: /api/test
- Despues: sin evidencia clara en reportes actuales.

Nuevas fronteras de confianza introducidas:
- No se detectan nuevas fronteras de confianza en los hallazgos nuevos.

Permisos ampliados/reducidos:
- [ampliado] No hay evidencias directas de ampliacion de permisos.
- [reducido] app.py:10 | Public endpoint /api/test app.py:10 Severity: High

Punteros recomendados para revision:
- file.py:42
