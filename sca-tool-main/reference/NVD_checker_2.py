import requests
import json
import csv
import os
import sqlite3
from packaging import version as semver

# Configuración de nuestra BD-cache de vulnerabilidades
db_path = 'vulnerabilidades_cache.db'

# Configuración del acceso a NVD
nvd_api_url = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
API_KEY = os.getenv('NVD_API_KEY', '')

headers = {
    'Accept': 'application/json'
}

if API_KEY:
    headers['apiKey'] = API_KEY


def init_db():
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('''
              CREATE TABLE IF NOT EXISTS vulnerabilidades_cache
              (
                  paquete
                  TEXT
                  NOT
                  NULL,
                  version
                  TEXT
                  NOT
                  NULL,
                  json_resultado
                  TEXT
                  NOT
                  NULL,
                  PRIMARY
                  KEY
              (
                  paquete,
                  version
              )
                  )
              ''')
    conn.commit()
    conn.close()


def obtener_cache(paquete, version):
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('SELECT json_resultado FROM vulnerabilidades_cache WHERE paquete=? AND version=?', (paquete, version))
    row = c.fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def guardar_cache(paquete, version, resultado_json):
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('REPLACE INTO vulnerabilidades_cache (paquete, version, json_resultado) VALUES (?, ?, ?)',
              (paquete, version, json.dumps(resultado_json)))
    conn.commit()
    conn.close()


def consultar_nvd(paquete: str, version: str):
    params = {
        'keywordSearch': paquete,
        'resultsPerPage': 200
    }
    try:
        response = requests.get(nvd_api_url, headers=headers, params=params, timeout=30)
        if response.status_code == 200:
            data = response.json()
            guardar_cache(paquete, version, data)
            return data
        else:
            print(f"Error {response.status_code} al consultar NVD para {paquete}")
            return None
    except Exception as e:
        print(f"Excepción al consultar NVD para {paquete}: {e}")
        return None


def leer_requirements(path='requirements.txt'):
    if not os.path.exists(path):
        print(f"No se encuentra el archivo {path}")
        return []
    with open(path, 'r') as f:
        lines = f.readlines()

    paquetes_vistos = set()
    paquetes = []

    for line in lines:
        line = line.strip()
        if line and '==' in line and not line.startswith('#'):
            try:
                pkg, ver = line.split('==')
                pkg = pkg.strip()
                ver = ver.strip()
                if pkg and ver:
                    clave = (pkg, ver)
                    if clave not in paquetes_vistos:
                        paquetes.append(clave)
                        paquetes_vistos.add(clave)
            except ValueError:
                print(f"Línea ignorada (formato incorrecto): {line}")

    print(f"Se encontraron {len(paquetes)} paquetes únicos en requirements.txt")
    return paquetes


def obtener_puntuacion_cvss(cve):
    """
    Extrae la puntuación CVSS v3 (o v2 como fallback) de una CVE
    """
    try:
        # Intentar obtener CVSS v3 primero
        metrics = cve.get('metrics', {})

        # CVSS v3.1
        if 'cvssMetricV31' in metrics:
            for metric in metrics['cvssMetricV31']:
                cvss_data = metric.get('cvssData', {})
                if cvss_data:
                    return {
                        'score': cvss_data.get('baseScore', 0),
                        'severity': metric.get('baseSeverity', 'UNKNOWN'),
                        'version': '3.1'
                    }

        # CVSS v3.0
        if 'cvssMetricV30' in metrics:
            for metric in metrics['cvssMetricV30']:
                cvss_data = metric.get('cvssData', {})
                if cvss_data:
                    return {
                        'score': cvss_data.get('baseScore', 0),
                        'severity': metric.get('baseSeverity', 'UNKNOWN'),
                        'version': '3.0'
                    }

        # CVSS v2 como fallback
        if 'cvssMetricV2' in metrics:
            for metric in metrics['cvssMetricV2']:
                cvss_data = metric.get('cvssData', {})
                if cvss_data:
                    severity = 'LOW'
                    score = cvss_data.get('baseScore', 0)
                    if score >= 7.0:
                        severity = 'HIGH'
                    elif score >= 4.0:
                        severity = 'MEDIUM'

                    return {
                        'score': score,
                        'severity': severity,
                        'version': '2.0'
                    }
    except Exception as e:
        print(f"Error obteniendo puntuación CVSS: {e}")

    return {
        'score': 0,
        'severity': 'UNKNOWN',
        'version': 'N/A'
    }


def version_afectada(version_objetivo, cpe_data):
    """
    Determina si una versión está afectada según los rangos del CPE
    """
    try:
        v_obj = semver.parse(version_objetivo)

        start_incl = cpe_data.get('versionStartIncluding')
        start_excl = cpe_data.get('versionStartExcluding')
        end_incl = cpe_data.get('versionEndIncluding')
        end_excl = cpe_data.get('versionEndExcluding')

        # Si no hay límites, la vulnerabilidad aplica a todas las versiones
        if not (start_incl or start_excl or end_incl or end_excl):
            return True

        # Verificar límite inferior
        if start_incl:
            try:
                if v_obj < semver.parse(start_incl):
                    return False
            except:
                return False

        if start_excl:
            try:
                if v_obj <= semver.parse(start_excl):
                    return False
            except:
                return False

        # Verificar límite superior
        if end_incl:
            try:
                if v_obj > semver.parse(end_incl):
                    return False
            except:
                return False

        if end_excl:
            try:
                if v_obj >= semver.parse(end_excl):
                    return False
            except:
                return False

        return True

    except Exception as e:
        print(f"Error en version_afectada: {e}")
        return False


def filtrar_por_version(data, package, version_objetivo):
    """
    Filtra vulnerabilidades que realmente afectan a la versión específica
    """
    vulnerabilidades = []

    if not data or 'vulnerabilities' not in data:
        return vulnerabilidades

    print(f"  Analizando {len(data['vulnerabilities'])} vulnerabilidades potenciales para {package}...")

    for item in data['vulnerabilities']:
        cve = item.get('cve', {})
        cve_id = cve.get('id')

        if not cve_id:
            continue

        descriptions = cve.get('descriptions', [])
        desc = next((d['value'] for d in descriptions if d['lang'] == 'en'), '')

        # Obtener puntuación CVSS
        cvss_info = obtener_puntuacion_cvss(cve)

        # Buscar en configuraciones CPE
        configurations = cve.get('configurations', [])
        es_vulnerable = False

        for config in configurations:
            if es_vulnerable:
                break

            for node in config.get('nodes', []):
                if es_vulnerable:
                    break

                for cpe_match in node.get('cpeMatch', []):
                    if not cpe_match.get('vulnerable', False):
                        continue

                    # Verificar que el CPE corresponde al paquete
                    cpe_uri = cpe_match.get('criteria', '').lower()

                    # Diferentes formas de matchear el paquete en el CPE
                    package_lower = package.lower()
                    if (package_lower not in cpe_uri and
                            package_lower.replace('-', '_') not in cpe_uri and
                            package_lower.replace('_', '-') not in cpe_uri):
                        continue

                    # Verificar si la versión está afectada
                    if version_afectada(version_objetivo, cpe_match):
                        es_vulnerable = True
                        break

        # Solo si encontramos evidencia concreta de que es vulnerable, lo añadimos
        if es_vulnerable:
            # Limpiar descripción
            desc_limpia = desc.replace('\n', ' ').replace('\r', '').replace(',', ';')
            vulnerabilidades.append({
                'cve_id': cve_id,
                'descripcion': desc_limpia[:200],
                'cvss_score': cvss_info['score'],
                'severidad': cvss_info['severity'],
                'cvss_version': cvss_info['version']
            })

    print(f"  Se encontraron {len(vulnerabilidades)} vulnerabilidades que afectan a {package}=={version_objetivo}")
    return vulnerabilidades


def main():
    print("Inicializando base de datos de caché...")
    init_db()

    print("Leyendo requirements.txt...")
    paquetes = leer_requirements()
    if not paquetes:
        print("No se encontraron paquetes para analizar")
        return

    print(f"Analizando {len(paquetes)} paquetes únicos...")

    resultados_totales = []
    paquetes_con_vulnerabilidades = 0
    total_vulnerabilidades = 0
    todas_vulnerabilidades_detalle = []  # Para el ranking por gravedad

    for i, (paquete, version) in enumerate(paquetes, 1):
        print(f"\n[{i}/{len(paquetes)}] Analizando {paquete} (versión {version})...")

        # Intentar obtener de caché primero
        data = obtener_cache(paquete, version)
        if not data:
            print(f"  Consultando NVD para {paquete}...")
            data = consultar_nvd(paquete, version)
            if not data:
                print(f"  Error al consultar {paquete}, continuando...")
                continue

        # Filtrar vulnerabilidades específicas para esta versión
        vulnerabilidades = filtrar_por_version(data, paquete, version)

        if vulnerabilidades:
            paquetes_con_vulnerabilidades += 1
            total_vulnerabilidades += len(vulnerabilidades)

            for vuln in vulnerabilidades:
                # Añadir a resultados para CSV
                resultados_totales.append([
                    paquete,
                    version,
                    vuln['cve_id'],
                    f"CVSS: {vuln['cvss_score']} ({vuln['severidad']}) - {vuln['descripcion']}"
                ])

                # Añadir a lista detallada para ranking
                todas_vulnerabilidades_detalle.append({
                    'paquete': paquete,
                    'version': version,
                    'cve_id': vuln['cve_id'],
                    'cvss_score': vuln['cvss_score'],
                    'severidad': vuln['severidad'],
                    'descripcion': vuln['descripcion']
                })

    # Escribir resultados al CSV
    if resultados_totales:
        with open('vulnerabilidades_detectadas.csv', 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(['Paquete', 'Versión', 'CVE ID', 'Descripción (con CVSS)'])
            writer.writerows(resultados_totales)

        print(f"\n{'=' * 60}")
        print(f"RESUMEN FINAL:")
        print(f"{'=' * 60}")
        print(f"Paquetes analizados: {len(paquetes)}")
        print(f"Paquetes con vulnerabilidades: {paquetes_con_vulnerabilidades}")
        print(f"Total vulnerabilidades encontradas: {total_vulnerabilidades}")
        print(f"Archivo generado: vulnerabilidades_detectadas.csv")
        print(f"{'=' * 60}")

        # Mostrar TOP 10 vulnerabilidades más graves
        print(f"\n🔴 TOP 10 VULNERABILIDADES MÁS GRAVES:")
        print(f"{'-' * 60}")

        # Ordenar por puntuación CVSS (descendente)
        vulnerabilidades_ordenadas = sorted(
            todas_vulnerabilidades_detalle,
            key=lambda x: x['cvss_score'],
            reverse=True
        )[:10]

        for i, vuln in enumerate(vulnerabilidades_ordenadas, 1):
            # Definir emoji según severidad
            if vuln['severidad'] == 'CRITICAL' or vuln['cvss_score'] >= 9.0:
                emoji = "⚠️ CRÍTICA"
            elif vuln['severidad'] == 'HIGH' or vuln['cvss_score'] >= 7.0:
                emoji = "‼️ ALTA"
            elif vuln['severidad'] == 'MEDIUM' or vuln['cvss_score'] >= 4.0:
                emoji = "👀 MEDIA"
            else:
                emoji = "ℹ️ BAJA"

            print(f"{i}. {emoji} {vuln['cve_id']} (CVSS: {vuln['cvss_score']})")
            print(f"   Paquete: {vuln['paquete']}=={vuln['version']}")
            print(f"   Desc: {vuln['descripcion'][:100]}...")
            print()

        # Estadísticas por severidad
        criticas = sum(
            1 for v in todas_vulnerabilidades_detalle if v['severidad'] == 'CRITICAL' or v['cvss_score'] >= 9.0)
        altas = sum(1 for v in todas_vulnerabilidades_detalle if
                    (v['severidad'] == 'HIGH' or 7.0 <= v['cvss_score'] < 9.0) and not (
                                v['severidad'] == 'CRITICAL' or v['cvss_score'] >= 9.0))
        medias = sum(1 for v in todas_vulnerabilidades_detalle if
                     (v['severidad'] == 'MEDIUM' or 4.0 <= v['cvss_score'] < 7.0) and v['cvss_score'] < 7.0)
        bajas = sum(1 for v in todas_vulnerabilidades_detalle if v['severidad'] == 'LOW' or v['cvss_score'] < 4.0)

        print(f"\n📊 DISTRIBUCIÓN POR SEVERIDAD:")
        print(f"  ⚠️ Críticas: {criticas}")
        print(f"  ‼️    Altas: {altas}")
        print(f"  👀   Medias: {medias}")
        print(f"  ℹ️    Bajas: {bajas}")

    else:
        print("\n✅ No se encontraron vulnerabilidades para escribir en el CSV")


if __name__ == '__main__':
    main()