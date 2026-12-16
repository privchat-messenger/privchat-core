#!/usr/bin/env python3
"""Monta el paquete de la voz sintética de «Escuchar la traducción»
(docs/diseno-traduccion-chats.md §4.3 y §9.1).

«habla-st3»: Supertonic-3 cuantizado a int8, tal como lo publica sherpa-onnx
(github.com/k2-fsa/sherpa-onnx, versión tts-models,
sherpa-onnx-supertonic-3-tts-int8-2026-05-11.tar.bz2, SHA-256
82fa96f9…c427; pesos de Supertone, OpenRAIL-M), con el formato de
`PaqueteIdioma`, rellenado a 144 MiB y troceado como los demás (ver
empaquetar.py: mismas funciones, misma huella = SHA-256 del índice).

Los SHA-256 de los siete ficheros van escritos aquí: si lo bajado no es eso,
no se empaqueta.

Uso: empaquetar-habla.py <dir del modelo> <salida> [--kotlin <ModelosConocidos.kt>]
"""
import hashlib, importlib.util, os, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
_e = importlib.util.spec_from_file_location("empaquetar", os.path.join(AQUI, "empaquetar.py"))
emp = importlib.util.module_from_spec(_e); _e.loader.exec_module(emp)
MIB = emp.MIB

# paquete: (trozos, constante de Kotlin, [(nombre en el paquete, fichero, sha256)])
PAQUETES = {
    "habla-st3": (144, "TROZOS_HABLA", [
        ("habla.json", "tts.json", "42078d3aef1cd43ab43021f3c54f47d2d75ceb4e75f627f118890128b06a0d09"),
        ("habla.indice", "unicode_indexer.bin", "8402ca48e5189a8950138580b0fff64db6f072f24ac07cd54ba8b2fbb9883b30"),
        ("habla.estilo", "voice.bin", "67d5209b0ee8ce6c74105ffbe12fe6a7628aea3b4ba2fcb308a4a67938a93ce8"),
        ("habla.duracion", "duration_predictor.int8.onnx", "c3eb91414d5ff8a7a239b7fe9e34e7e2bf8a8140d8375ffb14718b1c639325db"),
        ("habla.texto", "text_encoder.int8.onnx", "c7befd5ea8c3119769e8a6c1486c4edc6a3bc8365c67621c881bbb774b9902ff"),
        ("habla.vector", "vector_estimator.int8.onnx", "20cd86fa5c6effedfda0e7cffe5b0569ca401c440a0c3a1d72bf39286c0db3fd"),
        ("habla.vocoder", "vocoder.int8.onnx", "e923d60f53f95eb1ce235f1dc33ec56d9c057823c96fa6f8acf98f32b0da6152"),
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
    open(os.path.join(salida, "paquetes-habla.tsv"), "w", encoding="utf-8").write(
        "\n".join("\t".join(str(x) for x in r) for r in tabla) + "\n")
    print("\n".join(lineas))
    if kotlin:
        s = open(kotlin, encoding="utf-8").read()
        ini, fin = "        // <habla>\n", "        // </habla>\n"
        i, j = s.index(ini) + len(ini), s.index(fin)
        open(kotlin, "w", encoding="utf-8", newline="\n").write(s[:i] + "\n".join(lineas) + "\n" + s[j:])


if __name__ == "__main__":
    main()
