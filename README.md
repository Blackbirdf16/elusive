# Elusive

# Security Diff for Pull Requests

## Equipo

El proyecto es desarrollado por el siguiente equipo:

- **Luis Landaverde**
- **David Zarzavilla Borrego**
- **Ezequiel Sanchez Garcia**
- **Gonzalo Munoz Rubio**
- **Jesus Ramirez Galvez**
- **Lorela Elezaj**
- **Pablo Miguel Aguilar Blanco**

---

## Componentes del Proyecto

El sistema se compone de los siguientes modulos principales:

- **Analizador de Diffs:** Examina los cambios introducidos en un Pull Request.
- **Motor de Deteccion de Impacto en Seguridad:** Identifica modificaciones relevantes como nuevos endpoints, cambios en autenticacion, ampliacion de permisos o exposicion de recursos.
- **Evaluador de Riesgo:** Clasifica el impacto del cambio segun su nivel de criticidad.
- **Generador de Reporte:** Produce un resumen estructurado del impacto en seguridad.
- **Integracion DevOps (opcional):** Permite la automatizacion del analisis dentro de un pipeline CI/CD antes de aprobar el merge.

---

## Descripcion del Proyecto

Security Diff es una propuesta de analisis diferencial de seguridad aplicada a Pull Requests en entornos DevOps.

El objetivo es evaluar como los cambios introducidos en el codigo afectan la superficie de ataque, las fronteras de confianza y los permisos del sistema, proporcionando un resumen claro del impacto en seguridad antes de integrar los cambios en produccion.

---

## MVP Implementado

Se ha anadido un analizador base en `security_diff.py` que procesa un diff unificado y genera:

- Superficie de ataque antes y despues.
- Nuevas fronteras de confianza.
- Cambios de permisos.
- Un resumen en lenguaje natural con la salida minima solicitada.

### Ejecucion

1. Generar un diff unificado:

```bash
git diff main...feature-branch > cambio.diff
```

2. Ejecutar el analizador:

```bash
python security_diff.py cambio.diff
```

3. Si se quiere salida estructurada:

```bash
python security_diff.py --json cambio.diff
```

### Ejemplo de salida

```text
Esta PR permite a usuarios no autenticados acceder a codigo que antes requeria iniciar sesion en /reports.
```

---

## Informe Unificado con IA (SAST + DAST + SCA + Secretos)

Se ha anadido `ai_security_report.py` para consolidar reportes de herramientas de seguridad y generar un unico informe en lenguaje natural.

### Que hace

- Lee reportes en un directorio (`.json`, `.txt`, `.log`, `SARIF`).
- Normaliza hallazgos de SAST, SCA y otros escaneres.
- Compara `current` vs `baseline` para detectar:
- `new` (nuevos)
- `persistent` (persistentes)
- `resolved` (resueltos)
- Genera un informe unico con punteros a codigo (`archivo:linea`).
- Si hay `OPENROUTER_API_KEY` (o `API_KEY`), llama a la API para redactar el informe final.
- Si no hay API key o falla la llamada, genera fallback local.

### Variables de entorno

- `OPENROUTER_API_KEY`: API key para generar el informe con IA (recomendado).
- `API_KEY`: alternativa compatible para CI.
- `OPENROUTER_MODEL`: opcional, por defecto `openai/gpt-4.1-mini`.
- `OPENROUTER_BASE_URL`: opcional, por defecto `https://openrouter.ai/api/v1`.
- `OPENROUTER_APP_URL`: opcional, cabecera `HTTP-Referer`.
- `OPENROUTER_APP_NAME`: opcional, cabecera `X-Title`.

### Ejecucion

```bash
python ai_security_report.py --current-dir . --baseline-dir baseline_reports --output security-unified-report.md
```

### Solo modo local (sin IA)

```bash
python ai_security_report.py --current-dir . --baseline-dir baseline_reports --no-llm
```
