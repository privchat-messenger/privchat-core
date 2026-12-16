#!/usr/bin/env python3
"""Monta los paquetes de idioma de la traducción (docs/diseno-traduccion-chats.md §5).

De los modelos de Firefox Translations (Mozilla, MPL-2.0) ya bajados y
comprobados contra el registro de Mozilla (`rs.json`, Remote Settings), hace
un paquete «texto-<idioma>» por idioma con los dos sentidos con el inglés,
lo rellena a 112 MiB (todos pesan lo mismo: el tamaño no dice el idioma), lo
trocea en ficheros de 1 MiB y escribe su índice:

    <salida>/m/<huella>/i        los SHA-256 de cada trozo, seguidos
    <salida>/m/<huella>/0..111   los trozos

La **huella** es el SHA-256 del índice y es lo que va en la app firmada
(`ModelosConocidos.kt`): el guion imprime las líneas listas para pegar, y con
--kotlin las escribe él entre las marcas `// <paquetes>`.

El formato del paquete es el de `PaqueteIdioma` (nucleo/.../GestorModelos.kt).
Todo es determinista: los mismos modelos dan la misma huella (el relleno sale
de SHA-256 en modo contador con el nombre del paquete).

Uso: empaquetar.py <rs.json> <dir modelos> <salida> [--kotlin <ModelosConocidos.kt>] es ru zh-Hans ...
"""
import hashlib, json, os, struct, sys

MIB = 1024 * 1024
TROZOS = 112
MAGIA = b"PCIDIOMA"


def version(s):
    return tuple(int(x) if x.isdigit() else 0 for x in s.replace("a", ".").replace("b", ".").split("."))


def registro(rs):
    """(origen, destino) -> {nombre: (sha256, tamaño, versión)} con la versión más alta de cada tipo."""
    mejor = {}
    for r in json.load(open(rs, encoding="utf-8"))["data"]:
        k = (r["fromLang"], r["toLang"], r["fileType"])
        if k not in mejor or version(r["version"]) > version(mejor[k]["version"]):
            mejor[k] = r
    sal = {}
    for (f, t, _), r in mejor.items():
        sal.setdefault((f, t), {})[r["name"]] = (r["attachment"]["hash"], r["attachment"]["size"], r["version"])
    return sal


def corto(idioma):
    return idioma.split("-")[0].lower()


def sentido(reg, modelos, o, d):
    """Los ficheros de un sentido, comprobados contra Mozilla, con su nombre dentro del paquete."""
    carpeta = os.path.join(modelos, f"{o}-{d}")
    par = corto(o) + corto(d)
    sal = []
    esperados = reg.get((o, d))
    if not esperados:
        sys.exit(f"Mozilla no tiene {o}->{d} en {sys.argv[1]}")
    for nombre, (h, tam, ver) in sorted(esperados.items()):
        if nombre.startswith("model."): dentro = par + ".modelo"
        elif nombre.startswith("lex."): dentro = par + ".lista"
        elif nombre.startswith("vocab."): dentro = par + ".vocab"
        elif nombre.startswith("srcvocab."): dentro = par + ".vocab_o"
        elif nombre.startswith("trgvocab."): dentro = par + ".vocab_d"
        else: continue  # estimadores de calidad y demás: no se usan
        datos = open(os.path.join(carpeta, nombre), "rb").read()
        if len(datos) != tam or hashlib.sha256(datos).hexdigest() != h:
            sys.exit(f"{o}-{d}/{nombre}: no coincide con el registro de Mozilla")
        sal.append((dentro, datos, nombre, ver, h))
    nombres = {x[0].split(".")[1] for x in sal}
    if not ({"modelo", "lista"} <= nombres and ("vocab" in nombres or {"vocab_o", "vocab_d"} <= nombres)):
        sys.exit(f"{o}-{d}: faltan ficheros ({sorted(nombres)})")
    return sal


def montar(ficheros):
    cab = len(MAGIA) + 2 + sum(1 + len(n) + 16 for n, _ in ficheros)
    partes = [MAGIA, bytes([1, len(ficheros)])]
    d = cab
    for n, b in ficheros:
        partes.append(bytes([len(n)]) + n.encode("ascii") + struct.pack(">QQ", d, len(b)))
        d += len(b)
    return b"".join(partes) + b"".join(b for _, b in ficheros)


def relleno(semilla, n):
    sal = bytearray()
    i = 0
    while len(sal) < n:
        sal += hashlib.sha256(semilla + struct.pack(">Q", i)).digest()
        i += 1
    return bytes(sal[:n])


def main():
    a = sys.argv[1:]
    kotlin = None
    if "--kotlin" in a:
        i = a.index("--kotlin"); kotlin = a[i + 1]; del a[i:i + 2]
    rs, modelos, salida, idiomas = a[0], a[1], a[2], a[3:]
    reg = registro(rs)
    lineas, tabla = [], []
    for L in idiomas:
        c = corto(L)
        fs = sentido(reg, modelos, L, "en") + sentido(reg, modelos, "en", L)
        paquete = montar([(n, b) for n, b, *_ in fs])
        if len(paquete) > TROZOS * MIB:
            sys.exit(f"texto-{c}: {len(paquete)} B no caben en {TROZOS} MiB")
        util = len(paquete)
        paquete += relleno(f"privchat texto-{c}".encode(), TROZOS * MIB - util)
        indice = b"".join(hashlib.sha256(paquete[i * MIB:(i + 1) * MIB]).digest() for i in range(TROZOS))
        huella = hashlib.sha256(indice).hexdigest()
        d = os.path.join(salida, "m", huella)
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "i"), "wb").write(indice)
        for i in range(TROZOS):
            open(os.path.join(d, str(i)), "wb").write(paquete[i * MIB:(i + 1) * MIB])
        lineas.append(f'        Paquete("texto-{c}", "{c}", "{huella}", TROZOS_TEXTO),')
        for n, b, origen, ver, h in fs:
            tabla.append(f"texto-{c}\t{huella}\t{n}\t{origen}\tv{ver}\t{len(b)}\t{h}")
        print(f"texto-{c}\t{huella}\t{util} B útiles", flush=True)
    open(os.path.join(salida, "paquetes.tsv"), "w", encoding="utf-8").write("\n".join(tabla) + "\n")
    print("\n".join(lineas))
    if kotlin:
        s = open(kotlin, encoding="utf-8").read()
        ini, fin = "        // <paquetes>\n", "        // </paquetes>\n"
        i, j = s.index(ini) + len(ini), s.index(fin)
        open(kotlin, "w", encoding="utf-8", newline="\n").write(s[:i] + "\n".join(lineas) + "\n" + s[j:])


if __name__ == "__main__":
    main()
