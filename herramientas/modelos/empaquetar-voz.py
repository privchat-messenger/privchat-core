#!/usr/bin/env python3
"""Monta el paquete de voz de la transcripción (docs/diseno-traduccion-chats.md §9).

«voz-base»: el modelo `base` de Whisper cuantizado q5_1 (ggml, de
huggingface.co/ggerganov/whisper.cpp; OpenAI, MIT) y el detector de voz
Silero VAD v5.1.2 en ggml (huggingface.co/ggml-org/whisper-vad; MIT), con el
formato de `PaqueteIdioma`, rellenado a 64 MiB y troceado como los de texto
(ver empaquetar.py: mismas funciones, misma huella = SHA-256 del índice).

Los SHA-256 de los dos ficheros van escritos aquí: si lo bajado no es eso, no
se empaqueta.

Uso: empaquetar-voz.py <dir con los ggml> <salida> [--kotlin <ModelosConocidos.kt>]
"""
import hashlib, importlib.util, os, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
_e = importlib.util.spec_from_file_location("empaquetar", os.path.join(AQUI, "empaquetar.py"))
emp = importlib.util.module_from_spec(_e); _e.loader.exec_module(emp)
MIB = emp.MIB

# paquete: (trozos, constante de Kotlin, [(nombre en el paquete, fichero, sha256)])
PAQUETES = {
    "voz-base": (64, "TROZOS_VOZ", [
        ("voz.modelo", "ggml-base-q5_1.bin", "422f1ae452ade6f30a004d7e5c6a43195e4433bc370bf23fac9cc591f01a8898"),
        ("voz.detector", "ggml-silero-v5.1.2.bin", "29940d98d42b91fbd05ce489f3ecf7c72f0a42f027e4875919a28fb4c04ea2cf"),
    ]),
}


def main():
    a = sys.argv[1:]
    kotlin = None
    if "--kotlin" in a:
        i = a.index("--kotlin"); kotlin = a[i + 1]; del a[i:i + 2]
    origen, salida = a[0], a[1]
    lineas, tabla = [], []
    for nombre, (trozos, constante, ficheros) in PAQUETES.items():
        fs, filas = [], []
        for n, f, h in ficheros:
            b = open(os.path.join(origen, f), "rb").read()
            if hashlib.sha256(b).hexdigest() != h:
                sys.exit(f"{f}: el SHA-256 no es el esperado ({hashlib.sha256(b).hexdigest()})")
            fs.append((n, b))
            filas.append((n, f, len(b), h))
        paquete = emp.montar(fs)
        util = len(paquete)
        if util > trozos * MIB:
            sys.exit(f"{nombre}: {util} B no caben en {trozos} MiB")
        paquete += emp.relleno(f"privchat {nombre}".encode(), trozos * MIB - util)
        indice = b"".join(hashlib.sha256(paquete[i * MIB:(i + 1) * MIB]).digest() for i in range(trozos))
        huella = hashlib.sha256(indice).hexdigest()
        d = os.path.join(salida, "m", huella)
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "i"), "wb").write(indice)
        for i in range(trozos):
            open(os.path.join(d, str(i)), "wb").write(paquete[i * MIB:(i + 1) * MIB])
        lineas.append(f'        Paquete("{nombre}", "", "{huella}", {constante}),')
        tabla += [(nombre, huella, *r) for r in filas]
        print(f"{nombre}\t{huella}\t{util} B útiles", flush=True)
    open(os.path.join(salida, "paquetes-voz.tsv"), "w", encoding="utf-8").write(
        "\n".join("\t".join(str(x) for x in r) for r in tabla) + "\n")
    print("\n".join(lineas))
    if kotlin:
        s = open(kotlin, encoding="utf-8").read()
        ini, fin = "        // <voz>\n", "        // </voz>\n"
        i, j = s.index(ini) + len(ini), s.index(fin)
        open(kotlin, "w", encoding="utf-8", newline="\n").write(s[:i] + "\n".join(lineas) + "\n" + s[j:])


if __name__ == "__main__":
    main()
