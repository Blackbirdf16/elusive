# Elusive

# Security Diff for Pull Requests

## Equipo

El proyecto es desarrollado por el siguiente equipo:

- **Luis Landaverde**
- **David Zarzavilla Borrego**
- **Ezequiel Sanchez Garcia**
- **Gonzalo Muñoz Rubio**
- **Jesús Ramírez Gálvez**
- **Lorela Elezaj**
- **Pablo Miguel Aguilar Blanco**

---

## Componentes del Proyecto

El sistema se compone de los siguientes módulos principales:

- **Analizador de Diffs:** Examina los cambios introducidos en un Pull Request.
- **Motor de Detección de Impacto en Seguridad:** Identifica modificaciones relevantes como nuevos endpoints, cambios en autenticación, ampliación de permisos o exposición de recursos.
- **Evaluador de Riesgo:** Clasifica el impacto del cambio según su nivel de criticidad.
- **Generador de Reporte:** Produce un resumen estructurado del impacto en seguridad.
- **Integración DevOps (opcional):** Permite la automatización del análisis dentro de un pipeline CI/CD antes de aprobar el merge.

---

## Descripción del Proyecto

Security Diff es una propuesta de análisis diferencial de seguridad aplicada a Pull Requests en entornos DevOps.  

El objetivo es evaluar cómo los cambios introducidos en el código afectan la superficie de ataque, las fronteras de confianza y los permisos del sistema, proporcionando un resumen claro del impacto en seguridad antes de integrar los cambios en producción.

Commit to lori-sast