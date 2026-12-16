"""Vigila que en `src/commonMain` no se cuele nada que solo exista en la JVM.

Mientras `:nucleo` tenga un solo objetivo (`jvm`), el compilador compila
`commonMain` junto a `jvmMain` y NO avisa si un fichero comun usa
`ByteBuffer`, `Charsets`, `String.format` o `System.currentTimeMillis`: lo
avisaria el segundo objetivo (Kotlin/Native), que exige descargar su cadena
(docs/diseno-apple.md, B0). Hasta entonces, este guion es la vigilancia.

    python nucleo/pureza.py        # sale con 1 si encuentra algo
"""
import os
import re
import sys

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "commonMain")

# Cada patron, con el sustituto que hay en `comun` o en la stdlib comun.
PROHIBIDO = [
    (r"\bjava\.", "ningun java.*: comun no tiene JDK"),
    (r"\bjavax\.", "ningun javax.*"),
    (r"\borg\.bouncycastle\b", "BouncyCastle solo en jvmMain (expect/actual)"),
    (r"\borg\.json\b", "org.json solo en jvmMain"),
    (r"\bByteBuffer\b", "LectorBytes / EscritorBytes"),
    (r"\bBufferUnderflowException\b", "FaltanBytes"),
    (r"\bCharsets\b", "encodeToByteArray() / decodeToString()"),
    (r"\bString\(\s*[A-Za-z_][\w.]*\s*(,|\))", "ByteArray.decodeToString(desde, hasta)"),
    # `String.toByteArray()` es de la JVM; `List<Byte>.toByteArray()` y `Uuid.toByteArray()` son comunes.
    (r"(\"|\btexto|\bname|\bpie|\bnombre|\bs|\bstr|\bcadena)\.toByteArray\(\s*\)", "encodeToByteArray() (toByteArray() sin charset es de la JVM)"),
    (r"\bString\.format\b|\"\s*\.format\(|%02x", "aHex() / interpolacion"),
    (r"\bMessageDigest\b", "sha256() / HashSha256 / igualesTiempoConstante()"),
    (r"\bSecureRandom\b", "CryptoPrimitives.randomBytes()"),
    (r"\bBase64\b(?!Url)", "Base64Url"),
    (r"\bBigInteger\b", "decimalDeHex()"),
    (r"\bSystem\.", "ahoraMs() / copyInto()"),
    (r"\bsynchronized\s*\(", "bloqueado(cerrojo) { }"),
    (r"\bThread\b|\bExecutors\b|\bConcurrentHashMap\b|\bReentrantLock\b", "solo jvmMain"),
    (r"@Volatile\b(?!.*kotlin\.concurrent)", "@kotlin.concurrent.Volatile"),
    (r"\bprintStackTrace\b", "Registro"),
    (r"\bLocale\b", "sin Locale: lowercase() sin argumentos"),
    (r"\bMath\.", "kotlin.math"),
    (r"\bInteger\.|\bCharacter\.|\bArrays\.|\bCollections\.", "stdlib comun"),
    (r"\bFile\b|\bRandomAccessFile\b|\bInputStream\b|\bOutputStream\b", "expect de fichero (pendiente)"),
    (r"\bexternal fun\b", "expect object (JNI solo en jvmMain)"),
    (r"\bUUID\b", "CryptoPrimitives.randomBytes(16).aHex()"),
    (r"\.javaClass\b|::class\.java\b", "::class.simpleName (reflexion de la JVM)"),
    (r"\.toByteArray\(Charsets", "encodeToByteArray()"),
    (r"\bStringBuilder\(\s*\d", "StringBuilder() (el constructor con capacidad es de la JVM)"),
]


def limpio(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def principal() -> int:
    hallazgos = 0
    for carpeta, _, ficheros in os.walk(RAIZ):
        for nombre in sorted(ficheros):
            if not nombre.endswith(".kt"):
                continue
            ruta = os.path.join(carpeta, nombre)
            texto = open(ruta, encoding="utf-8").read()
            for numero, linea in enumerate(limpio(texto).splitlines(), 1):
                for patron, sustituto in PROHIBIDO:
                    if re.search(patron, linea):
                        rel = os.path.relpath(ruta, RAIZ).replace(os.sep, "/")
                        print(f"{rel}:{numero}: {linea.strip()[:100]}\n    -> {sustituto}")
                        hallazgos += 1
    print(f"{hallazgos} hallazgos en commonMain" if hallazgos else "commonMain limpio: nada de la JVM")
    return 1 if hallazgos else 0


if __name__ == "__main__":
    sys.exit(principal())
