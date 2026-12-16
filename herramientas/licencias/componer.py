"""Junta el inventario en LICENCIAS-DE-TERCEROS.txt (O9 de docs/diseno-apariencia.md).

Entradas (las deja cada guion en salida/):
  jvm.json   bibliotecas Java/Kotlin (jvm.py, en Windows)
  rust.json  paquetes de Rust de los módulos nativos (rust.py, en WSL)
  go.json    módulos de Go de lyrebird (go.sh, donde esté su código)
y los textos fijos de textos/ (lo que no sale de ningún gestor de paquetes).

Escribe salida/LICENCIAS-DE-TERCEROS.txt y, con --instalar, lo copia a donde
lo leen las apps: la común (composeResources/files), Android (assets) y el bot.

Uso:  python -I herramientas/licencias/componer.py [--instalar]
"""
import datetime, hashlib, json, os, re, shutil, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.abspath(os.path.join(AQUI, "..", ".."))
SALIDA = os.path.join(AQUI, "salida")
TEXTOS = os.path.join(AQUI, "textos")
NOMBRE = "LICENCIAS-DE-TERCEROS.txt"
DESTINOS = [
    "escritorio-app/src/commonMain/composeResources/files/licencias-de-terceros.txt",
    "app/src/main/assets/licencias-de-terceros.txt",
    "demonio/src/main/dist/LICENCIAS-DE-TERCEROS.txt",
    # appResourcesRootDir del escritorio: `common/` va en los paquetes de todos los sistemas.
    "escritorio-app/recursos-nativos/common/LICENCIAS-DE-TERCEROS.txt",
]

APPS = {"android": "Android", "escritorio": "PC (Windows, Linux, macOS)", "iphone": "iPhone", "bot": "bot"}

# Lo que no viene de Gradle, cargo ni Go: (nombre, versión, licencia, en, fichero de textos/).
NATIVOS = [
    ("Monero wallet2 (monero-project)", "0.18.5.4", "BSD-3-Clause", ["android", "escritorio"], "monero-wallet2.txt"),
    ("Boost", "(la que pide Monero 0.18.5.4)", "BSL-1.0", ["android", "escritorio"], "boost.txt"),
    ("OpenSSL", "3.0.22", "Apache-2.0", ["android", "escritorio"], "openssl.txt"),
    ("libsodium", "(la que pide Monero 0.18.5.4)", "ISC", ["android", "escritorio"], "libsodium.txt"),
    ("unbound", "(la que pide Monero 0.18.5.4)", "BSD-3-Clause", ["android", "escritorio"], "unbound.txt"),
    ("expat", "(la que pide Monero 0.18.5.4)", "MIT", ["android", "escritorio"], "expat.txt"),
    # La traducción de los chats (traductor-jni); los textos los copia bergamot.sh.
    ("bergamot-translator (browsermt; la traducción en el aparato)", "9271618e", "MPL-2.0", ["android", "escritorio", "iphone"], "bergamot-translator.txt"),
    ("Modelos de traducción de Mozilla (firefox-translations-models)", "(los de herramientas/modelos/paquetes.tsv)", "MPL-2.0", ["android", "escritorio", "iphone"], "bergamot-translator.txt"),
    ("Marian NMT (marian-dev, en bergamot)", "1.9.56", "MIT", ["android", "escritorio", "iphone"], "bergamot-marian.txt"),
    ("ssplit-cpp (en bergamot)", "(la de bergamot 9271618e)", "Apache-2.0", ["android", "escritorio", "iphone"], "bergamot-ssplit.txt"),
    ("PCRE2 (en bergamot)", "10.39", "BSD-3-Clause WITH PCRE2-exception", ["android", "escritorio", "iphone"], "bergamot-pcre2.txt"),
    ("SentencePiece (en bergamot)", "0.1.94", "Apache-2.0", ["android", "escritorio", "iphone"], "bergamot-sentencepiece.txt"),
    ("Protocol Buffers lite (en SentencePiece)", "(la de SentencePiece 0.1.94)", "BSD-3-Clause", ["android", "escritorio", "iphone"], "bergamot-protobuf.txt"),
    ("Abseil (en SentencePiece)", "(la de SentencePiece 0.1.94)", "Apache-2.0", ["android", "escritorio", "iphone"], "bergamot-absl.txt"),
    ("Darts-clone (en SentencePiece)", "(la de SentencePiece 0.1.94)", "BSD-3-Clause", ["android", "escritorio", "iphone"], "bergamot-darts.txt"),
    ("esaxx (en SentencePiece)", "(la de SentencePiece 0.1.94)", "MIT", ["android", "escritorio", "iphone"], "bergamot-esaxx.txt"),
    ("intgemm (en Marian; x86)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio"], "bergamot-intgemm.txt"),
    ("ruy (en Marian; ARM)", "(la de Marian 1.9.56)", "Apache-2.0", ["android", "escritorio", "iphone"], "bergamot-ruy.txt"),
    ("ONNX.js (multiplicación de matrices, en Marian; x86)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio"], "bergamot-onnxjs.txt"),
    ("faiss (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-faiss.txt"),
    ("yaml-cpp (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-yaml-cpp.txt"),
    ("spdlog (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-spdlog.txt"),
    ("CLI11 (en Marian)", "(la de Marian 1.9.56)", "BSD-3-Clause", ["android", "escritorio", "iphone"], "bergamot-cli11.txt"),
    ("pathie-cpp (en Marian)", "(la de Marian 1.9.56)", "BSD-2-Clause", ["android", "escritorio", "iphone"], "bergamot-pathie.txt"),
    ("zstr (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-zstr.txt"),
    ("cnpy (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-cnpy.txt"),
    ("half (en Marian)", "(la de Marian 1.9.56)", "BSD-3-Clause", ["android", "escritorio", "iphone"], "bergamot-half.txt"),
    ("phf (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-phf.txt"),
    ("mio (en Marian)", "(la de Marian 1.9.56)", "MIT", ["android", "escritorio", "iphone"], "bergamot-mio.txt"),
    ("zlib (en Marian)", "1.2.11", "Zlib", ["android", "escritorio", "iphone"], "bergamot-zlib.txt"),
    # La transcripción de las notas de voz (voz-jni); los textos los copia voz.sh.
    ("whisper.cpp y ggml (la transcripción en el aparato)", "19788774", "MIT", ["android", "escritorio", "iphone"], "voz-whisper-cpp.txt"),
    ("tinyBLAS (Mozilla, en ggml)", "(la de whisper.cpp 19788774)", "MIT", ["android", "escritorio", "iphone"], "voz-tinyblas.txt"),
    ("Modelo Whisper «base» (OpenAI; se descarga en el paquete de voz)", "ggml-base-q5_1", "MIT", ["android", "escritorio", "iphone"], "voz-modelo-whisper.txt"),
    ("Silero VAD (detector de voz; se descarga en el paquete de voz)", "5.1.2", "MIT", ["android", "escritorio", "iphone"], "voz-silero.txt"),
    # «Escuchar la traducción» en Android y Linux (habla-jni); los textos los copia habla.sh.
    # En Windows, macOS e iPhone la voz es la del sistema: no se reparte nada.
    ("sherpa-onnx (la voz sintética en el aparato; Android y Linux)", "2.0.3 (38016c6e)", "Apache-2.0", ["android", "escritorio"], "habla-sherpa-onnx.txt"),
    ("Modelo Supertonic-3 (Supertone; se descarga en el paquete de voz sintética)", "int8, 2026-05-11", "OpenRAIL-M", ["android", "escritorio"], "habla-modelo-supertonic.txt"),
    ("ONNX Runtime (en sherpa-onnx)", "1.28.2 (en Android, 1.28.0)", "MIT", ["android", "escritorio"], "habla-onnxruntime.txt"),
    ("Componentes de terceros de ONNX Runtime", "(los de ONNX Runtime 1.28)", "varias (ver el texto)", ["android", "escritorio"], "habla-onnxruntime-terceros.txt"),
    ("kaldi-native-fbank (en sherpa-onnx)", "1.23.1", "Apache-2.0", ["android", "escritorio"], "habla-kaldi-native-fbank.txt"),
    ("kaldi-decoder (en sherpa-onnx)", "0.4.0", "Apache-2.0", ["android", "escritorio"], "habla-kaldi-decoder.txt"),
    ("kaldi-hmm-gmm (en sherpa-onnx)", "1.2.1", "Apache-2.0", ["android", "escritorio"], "habla-kaldi-hmm-gmm.txt"),
    ("kaldi_native_io (en sherpa-onnx)", "1.23.2", "Apache-2.0", ["android", "escritorio"], "habla-kaldi-native-io.txt"),
    ("kaldifst (en sherpa-onnx)", "1.9.0", "Apache-2.0", ["android", "escritorio"], "habla-kaldifst.txt"),
    ("OpenFst (en sherpa-onnx)", "1.8.5", "Apache-2.0", ["android", "escritorio"], "habla-openfst.txt"),
    ("simple-sentencepiece (en sherpa-onnx)", "0.7", "Apache-2.0", ["android", "escritorio"], "habla-simple-sentencepiece.txt"),
    ("KISS FFT (en sherpa-onnx)", "febd4cae", "BSD-3-Clause", ["android", "escritorio"], "habla-kissfft.txt"),
    ("utf8proc (en sherpa-onnx)", "2.12.0", "MIT", ["android", "escritorio"], "habla-utf8proc.txt"),
    ("Eigen (en sherpa-onnx)", "5.0.1", "MPL-2.0", ["android", "escritorio"], "habla-eigen.txt"),
    ("JSON for Modern C++ (nlohmann; en sherpa-onnx)", "3.12.0", "MIT", ["android", "escritorio"], "habla-json.txt"),
    ("Go (biblioteca estándar, en lyrebird)", "go1.25.1", "BSD-3-Clause", ["android", "escritorio", "iphone"], "go.txt"),
    ("Go (concesión de patentes)", "go1.25.1", "PATENTS", ["android", "escritorio", "iphone"], "go-patents.txt"),
    ("Roboto (fuente)", "3.015", "OFL-1.1", ["escritorio", "iphone"], "roboto.txt"),
    ("OpenJDK (entorno de Java que va dentro del PC)", "21", "GPL-2.0 WITH Classpath-exception-2.0", ["escritorio", "bot"], "openjdk-gpl2-classpath-exception.txt"),
]

# Textos fijos para lo que se nombra pero no trae su fichero.
FIJO_POR_COORDENADA = {
    "io.github.jaredmdobson:concentus": "concentus.txt",
    "net.zetetic:sqlcipher-android": "sqlcipher.txt",
}


def fijo(nombre):
    p = os.path.join(TEXTOS, nombre)
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else None


def cuerpo_mit(rust):
    """El cuerpo de la licencia MIT (sin la línea de copyright), de un paquete que la trae."""
    for f in rust:
        for n, t in f["textos"].items():
            if "mit" in n.lower() and "Permission is hereby granted" in t:
                return t[t.index("Permission is hereby granted"):]
    raise SystemExit("no encuentro el texto MIT en ningún paquete de Rust")


def normalizar(t):
    return re.sub(r"\s+", " ", t).strip()


def main():
    jvm = json.load(open(os.path.join(SALIDA, "jvm.json"), encoding="utf-8"))
    rust = json.load(open(os.path.join(SALIDA, "rust.json"), encoding="utf-8"))
    go = json.load(open(os.path.join(SALIDA, "go.json"), encoding="utf-8"))
    apache = fijo("estandar-Apache-2.0.txt")
    lgpl = fijo("estandar-LGPL-2.1.txt")
    gplce = fijo("openjdk-gpl2-classpath-exception.txt")
    mit = cuerpo_mit(rust)
    filas, avisos = [], []

    # Java / Kotlin
    for x in jvm:
        g, a, v = x["coordenada"].split(":")
        nombres = " / ".join(l["nombre"] or l["url"] for l in x["licencias"]) or "?"
        textos = dict(x.get("textos") or {})
        clave = f"{g}:{a}"
        if not textos and clave in FIJO_POR_COORDENADA:
            t = fijo(FIJO_POR_COORDENADA[clave])
            if t:
                textos[FIJO_POR_COORDENADA[clave]] = t
            else:
                avisos.append(f"falta el texto de {clave} (textos/{FIJO_POR_COORDENADA[clave]})")
        if not textos:
            if "apache" in nombres.lower():
                textos["Apache-2.0"] = apache
            elif "gplv2+ce" in nombres.lower() or "classpath" in nombres.lower():
                textos["GPL-2.0 WITH Classpath-exception-2.0"] = gplce
            elif "public domain" in nombres.lower():
                pass
            else:
                avisos.append(f"sin texto: {x['coordenada']} ({nombres})")
        filas.append({"tipo": "Java/Kotlin", "nombre": f"{g}:{a}", "version": v, "licencia": nombres,
                      "en": x["en"], "textos": textos, "web": x.get("proyecto") or ""})

    # Rust
    for x in rust:
        expr = x["licencia"] or ("ver " + (x["fichero_licencia"] or "su fichero"))
        textos = dict(x["textos"])
        if not textos:
            e = expr.upper()
            if "MIT" in e:
                autores = ", ".join(re.sub(r"\s*<[^>]*>", "", a) for a in x["autores"]) or f'los autores de {x["nombre"]}'
                textos["MIT"] = f"Copyright (c) {autores}\n\n" + mit
            elif "APACHE-2.0" in e:
                textos["Apache-2.0"] = apache
            elif "LGPL-2.1" in e:
                textos["LGPL-2.1"] = lgpl
            else:
                avisos.append(f"sin texto: {x['nombre']} {x['version']} ({expr})")
        # codec2: el código es LGPL-2.1 (lo dicen sus fuentes) aunque el paquete no trae el fichero.
        if "LGPL" in expr.upper() and "LGPL-2.1" not in textos:
            textos["LGPL-2.1"] = lgpl
        filas.append({"tipo": "Rust", "nombre": x["nombre"], "version": x["version"], "licencia": expr,
                      "en": x["en"], "textos": textos, "web": x["repositorio"]})

    # Go (lyrebird)
    for x in go:
        filas.append({"tipo": "Go", "nombre": x["modulo"], "version": x["version"], "licencia": "ver texto",
                      "en": ["android", "escritorio", "iphone"], "textos": x["textos"], "web": "https://" + x["modulo"]})

    # Nativos
    for nombre, version, lic, en, fichero in NATIVOS:
        t = fijo(fichero)
        if t is None:
            avisos.append(f"falta textos/{fichero}")
        filas.append({"tipo": "Nativo", "nombre": nombre, "version": version, "licencia": lic, "en": en,
                      "textos": {fichero: t} if t else {}, "web": ""})

    # Textos, una vez cada uno.
    por_texto = {}
    for i, f in enumerate(filas):
        for n, t in f["textos"].items():
            if not t:
                continue
            h = hashlib.sha256(normalizar(t).encode()).hexdigest()
            por_texto.setdefault(h, {"texto": t.strip("\n"), "quien": []})["quien"].append(i)
    orden = sorted(por_texto.values(), key=lambda d: min(d["quien"]))
    numero = {}
    for k, d in enumerate(orden, 1):
        for i in d["quien"]:
            numero.setdefault(i, []).append(k)

    hoy = datetime.date.today().isoformat()
    lineas = [
        "PrivChat — Licencias de terceros / Third-party licences",
        "=" * 60,
        "",
        "PrivChat usa software de otras personas. Estas son sus licencias, tal como",
        "las publican sus autores (en su idioma original). Cada componente dice en",
        "qué apps va y con qué número de texto se corresponde su licencia.",
        "",
        "PrivChat uses software by other people. These are their licences, as",
        "published by their authors. Each component lists the apps it ships in and",
        "the number of the licence text that applies to it.",
        "",
        f"Generado / generated: {hoy} (herramientas/licencias/componer.py)",
        f"Componentes / components: {len(filas)} · textos / texts: {len(orden)}",
        "",
        "=" * 60,
        "COMPONENTES / COMPONENTS",
        "=" * 60,
    ]
    for i, f in enumerate(filas):
        en = ", ".join(APPS[e] for e in f["en"] if e in APPS)
        nums = ", ".join(f"#{n}" for n in numero.get(i, [])) or "—"
        lineas.append(f"{f['nombre']} {f['version']}".strip())
        lineas.append(f"    {f['tipo']} · {f['licencia']} · {en} · texto {nums}" + (f" · {f['web']}" if f["web"] else ""))
    lineas += ["", "=" * 60, "TEXTOS DE LAS LICENCIAS / LICENCE TEXTS", "=" * 60]
    for k, d in enumerate(orden, 1):
        quien = [filas[i] for i in d["quien"]]
        nombres = ", ".join(f"{q['nombre']} {q['version']}".strip() for q in quien[:12]) + (f" y {len(quien) - 12} más / and {len(quien) - 12} more" if len(quien) > 12 else "")
        lineas += ["", "-" * 60, f"#{k} — {nombres}", "-" * 60, "", d["texto"]]
    texto = "\n".join(lineas) + "\n"
    os.makedirs(SALIDA, exist_ok=True)
    salida = os.path.join(SALIDA, NOMBRE)
    open(salida, "w", encoding="utf-8", newline="\n").write(texto)
    print(f"{NOMBRE}: {len(filas)} componentes, {len(orden)} textos, {len(texto.encode()) // 1024} KB")
    for a in avisos:
        print("  AVISO:", a)
    if "--instalar" in sys.argv:
        for d in DESTINOS:
            p = os.path.join(RAIZ, d)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            shutil.copyfile(salida, p)
            print("  instalado en", d)
    return 1 if avisos and "--estricto" in sys.argv else 0


if __name__ == "__main__":
    sys.exit(main())
