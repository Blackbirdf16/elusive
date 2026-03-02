# Guía de Mejoras Progresivas del Pipeline

Esta guía describe cómo cada alumno puede implementar mejoras incrementales al pipeline de CI/CD.

## Estructura de Trabajo

1. Crear una rama desde main con el nombre: feature/improvement-<nombre>
2. Implementar una mejora (una por MR)
3. Crear un Merge Request describiendo el cambio
4. Observar el pipeline ejecutarse
5. Revisar los reportes de seguridad

## Mejoras Sugeridas

### 1. Linting con Flake8

Agregar validación de estilo de código Python.

### 2. Análisis de Complejidad

Detectar funciones demasiado complejas con Radon.

### 3. Análisis Estático con Pylint

Análisis profundo de código Python.

### 4. Análisis de Dependencias Vulnerables

Detectar dependencias con vulnerabilidades conocidas usando Safety.

### 5. Pruebas de Seguridad Dinámicas (DAST)

Probar la aplicación en ejecución con OWASP ZAP.

### 6. Generación de SBOM

Crear un inventario de todas las dependencias.

### 7. Notificación de Resultados

Enviar resumen del pipeline a Slack o email.

## Vulnerabilidades Intencionales en app.py

1. XSS Reflejado (línea 8)
2. SQL Injection (línea 13)
3. Deserialización Insegura (línea 18)
4. Command Injection (línea 23)

Bandit debe detectar todas estas vulnerabilidades.
