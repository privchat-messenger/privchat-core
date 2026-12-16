"""Licencias de las bibliotecas de Rust de los módulos nativos (O9).

Se ejecuta en WSL (allí están cargo y el registro de paquetes): para cada
módulo nativo, `cargo metadata` da el grafo entero de dependencias (de todas
las plataformas: más vale de más) con la licencia declarada y la carpeta de
cada paquete, de donde se leen sus ficheros LICENSE/COPYING/NOTICE.
Escribe salida/rust.json.

Uso (en WSL, desde la raíz del espejo ~/PrivChat o del árbol de Windows):
    python3 herramientas/licencias/rust.py RAIZ_DEL_ARBOL
"""
import json, os, subprocess, sys

RAIZ = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
SALIDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "salida")

# Módulo nativo -> en qué apps va.
MODULOS = {
    "arti-jni": ["android", "escritorio", "iphone", "bot"],
    "cripto": ["android", "escritorio", "iphone", "bot"],
    "codec2-jni": ["android", "escritorio", "iphone"],
    "camara-jni": ["escritorio"],
    "ble-jni": ["escritorio"],
}
PREFIJOS = ("license", "licence", "copying", "notice", "copyright", "unlicense")


def textos(carpeta):
    out = {}
    try:
        nombres = sorted(os.listdir(carpeta))
    except OSError:
        return out
    for n in nombres:
        if n.lower().startswith(PREFIJOS) and os.path.isfile(os.path.join(carpeta, n)):
            try:
                out[n] = open(os.path.join(carpeta, n), encoding="utf-8", errors="replace").read()
            except OSError:
                pass
    return out


def main():
    os.makedirs(SALIDA, exist_ok=True)
    paquetes = {}
    for modulo, donde in MODULOS.items():
        d = os.path.join(RAIZ, modulo)
        if not os.path.exists(os.path.join(d, "Cargo.toml")):
            sys.exit(f"falta {d}/Cargo.toml")
        r = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--offline"],
                           cwd=d, capture_output=True, text=True)
        if r.returncode != 0:
            r = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=d, capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"cargo metadata falló en {modulo}:\n{r.stderr[-1500:]}")
        meta = json.loads(r.stdout)
        propios = set(meta.get("workspace_members", []))
        for p in meta["packages"]:
            if p["id"] in propios or p.get("source") is None:
                continue
            clave = f'{p["name"]} {p["version"]}'
            fila = paquetes.setdefault(clave, {
                "nombre": p["name"], "version": p["version"], "licencia": p.get("license") or "",
                "fichero_licencia": p.get("license_file"), "repositorio": p.get("repository") or "",
                "autores": p.get("authors") or [], "en": set(), "textos": textos(os.path.dirname(p["manifest_path"])),
            })
            fila["en"].update(donde)
    filas = sorted(paquetes.values(), key=lambda f: (f["nombre"], f["version"]))
    for f in filas:
        f["en"] = sorted(f["en"])
    json.dump(filas, open(os.path.join(SALIDA, "rust.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    sin = [f'{f["nombre"]} {f["version"]}' for f in filas if not f["licencia"] and not f["textos"]]
    print(f"rust: {len(filas)} paquetes; sin licencia declarada ni fichero: {len(sin)}")
    for s in sin:
        print("  SIN LICENCIA:", s)


if __name__ == "__main__":
    main()
