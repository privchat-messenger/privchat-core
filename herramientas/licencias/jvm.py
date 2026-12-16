"""Licencias de las bibliotecas Java/Kotlin que van dentro de cada app (O9).

Pide a Gradle el árbol de dependencias de ejecución de cada módulo que se
reparte, se queda con las coordenadas resueltas (sin restricciones «(c)», sin
proyectos propios, sin BOM) y lee la licencia del POM de la caché de Gradle
(subiendo al POM padre si el hijo no la dice). Escribe salida/jvm.json.

Uso (desde la raíz del proyecto, en Windows):  python -I herramientas/licencias/jvm.py
"""
import json, os, re, subprocess, sys
import xml.etree.ElementTree as ET

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SALIDA = os.path.join(os.path.dirname(__file__), "salida")
CACHE = os.path.join(os.path.expanduser("~"), ".gradle", "caches", "modules-2", "files-2.1")

# Lo que se reparte y con qué configuración se resuelve en ejecución.
MODULOS = {
    "android": (":app", "releaseRuntimeClasspath"),
    "escritorio": (":escritorio-app", "jvmRuntimeClasspath"),
    "bot": (":demonio", "runtimeClasspath"),
    # Kotlin/Native: las mismas bibliotecas en su versión para el iPhone.
    "iphone": (":escritorio-app", "iosArm64CompileKlibraries"),
}

LINEA = re.compile(r"^[| +\\-]*--- ([^:\s]+):([^:\s]+):(\{[^}]*\}|\S+)(?: -> (\S+))?( \(c\))?( \(\*\))?")


def coordenadas(modulo, configuracion):
    gradle = os.path.join(RAIZ, "gradlew.bat" if os.name == "nt" else "gradlew")
    r = subprocess.run([gradle, f"{modulo}:dependencies", "--configuration", configuracion, "-q"],
                       cwd=RAIZ, capture_output=True, text=True, encoding="utf-8", errors="replace", shell=os.name == "nt")
    vistas = set()
    for l in r.stdout.splitlines():
        m = LINEA.match(l)
        if not m or m.group(5):
            continue
        grupo, artefacto, version, resuelta = m.group(1), m.group(2), m.group(3), m.group(4)
        vistas.add((grupo, artefacto, resuelta or version))
    if not vistas:
        sys.exit(f"Gradle no dio dependencias de {modulo} {configuracion}:\n{r.stderr[-2000:]}")
    return vistas


def pom(grupo, artefacto, version):
    d = os.path.join(CACHE, grupo, artefacto, version)
    if not os.path.isdir(d):
        return None
    for sub in os.listdir(d):
        f = os.path.join(d, sub, f"{artefacto}-{version}.pom")
        if os.path.exists(f):
            return f
    return None


def leer_pom(f):
    texto = open(f, encoding="utf-8", errors="replace").read()
    texto = re.sub(r'\sxmlns="[^"]+"', "", texto, count=1)
    return ET.fromstring(texto)


def licencias(grupo, artefacto, version, profundidad=0):
    """(licencias [(nombre, url)], url del proyecto, empaquetado) del POM, o del padre."""
    f = pom(grupo, artefacto, version)
    if f is None:
        return [], None, None
    x = leer_pom(f)
    empaquetado = (x.findtext("packaging") or "jar").strip()
    lic = [((l.findtext("name") or "").strip(), (l.findtext("url") or "").strip()) for l in x.findall("licenses/license")]
    url = (x.findtext("url") or "").strip() or None
    if not lic and profundidad < 5:
        p = x.find("parent")
        if p is not None:
            pl, pu, _ = licencias(p.findtext("groupId").strip(), p.findtext("artifactId").strip(), p.findtext("version").strip(), profundidad + 1)
            lic, url = pl, url or pu
    return lic, url, empaquetado


def textos_del_jar(grupo, artefacto, version):
    """Los ficheros de licencia que el propio JAR (o el classes.jar del AAR) trae dentro."""
    import io, zipfile
    d = os.path.join(CACHE, grupo, artefacto, version)
    out = {}
    if not os.path.isdir(d):
        return out
    for sub in os.listdir(d):
        for ext in (".jar", ".aar"):
            f = os.path.join(d, sub, f"{artefacto}-{version}{ext}")
            if not os.path.exists(f):
                continue
            try:
                z = zipfile.ZipFile(f)
                if ext == ".aar" and "classes.jar" in z.namelist():
                    z = zipfile.ZipFile(io.BytesIO(z.read("classes.jar")))
                for n in z.namelist():
                    base = n.rsplit("/", 1)[-1].lower()
                    if (n.startswith("META-INF/") or "/" not in n) and base.startswith(("license", "licence", "notice", "copying")) and not n.endswith(("/", ".class")):
                        out[n] = z.read(n).decode("utf-8", "replace")
            except (zipfile.BadZipFile, OSError):
                pass
    return out


def main():
    os.makedirs(SALIDA, exist_ok=True)
    todas = {}
    for donde, (modulo, conf) in MODULOS.items():
        for c in coordenadas(modulo, conf):
            todas.setdefault(c, set()).add(donde)
    filas, sin = [], []
    for (g, a, v), donde in sorted(todas.items()):
        lic, url, emp = licencias(g, a, v)
        if emp == "pom" or a.endswith("-bom"):
            continue  # BOM y agregadores: no llevan código
        if not lic:
            sin.append(f"{g}:{a}:{v}")
        filas.append({"coordenada": f"{g}:{a}:{v}", "licencias": [{"nombre": n, "url": u} for n, u in lic],
                      "proyecto": url, "en": sorted(donde), "textos": textos_del_jar(g, a, v)})
    json.dump(filas, open(os.path.join(SALIDA, "jvm.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"jvm: {len(filas)} bibliotecas; sin licencia en el POM: {len(sin)}")
    for s in sin:
        print("  SIN LICENCIA:", s)


if __name__ == "__main__":
    main()
