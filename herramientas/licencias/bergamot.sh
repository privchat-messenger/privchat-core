#!/usr/bin/env bash
# Los textos de licencia de bergamot-translator y de lo que lleva dentro (la
# traducción de los chats, traductor-jni), copiados de su propio árbol a
# textos/bergamot-*.txt. Se repite si cambia el commit de bergamot.
# uso (WSL): bergamot.sh ~/f0-traduccion/bergamot-translator
set -euo pipefail
B=$1; M="$B/3rd_party/marian-dev"; T="$M/src/3rd_party"
AQUI=$(cd "$(dirname "$0")" && pwd)/textos
c() { # origen destino
  [ -f "$1" ] || { echo "FALTA $1"; exit 1; }
  cp "$1" "$AQUI/bergamot-$2.txt"; echo "$2 <- ${1#$B/}"
}
c "$B/LICENSE" translator
c "$M/LICENSE.md" marian
c "$B/3rd_party/ssplit-cpp/LICENSE.md" ssplit
c "$T/sentencepiece/LICENSE" sentencepiece
c "$T/sentencepiece/third_party/protobuf-lite/LICENSE" protobuf
c "$T/sentencepiece/third_party/absl/LICENSE" absl
c "$T/intgemm/LICENSE" intgemm
c "$T/ruy/LICENSE" ruy
c "$T/yaml-cpp/LICENSE" yaml-cpp
c "$T/spdlog/LICENSE" spdlog
c "$T/CLI/LICENSE" cli11
c "$T/pathie-cpp/LICENSE" pathie
c "$T/zstr/LICENSE" zstr
c "$T/cnpy/LICENSE" cnpy
# half_float (BSD-3-Clause) y zlib no traen fichero: el texto va en su cabecera.
sed -n '2,/^\*\//p' "$T/half_float/umHalf.h" > "$AQUI/bergamot-half.txt"; echo "half <- umHalf.h"
sed -n '1,/^\*\//p' "$T/zlib/zlib.h" > "$AQUI/bergamot-zlib.txt"; echo "zlib <- zlib.h"
c "$T/faiss/LICENSE" faiss
c "$T/onnxjs/LICENSE" onnxjs
c "$T/phf/LICENSE" phf
c "$T/mio/LICENSE" mio
c "$B/3rd_party/ssplit-cpp/src/3rd-party/pcre2-10.39/LICENCE" pcre2
c "$T/sentencepiece/third_party/darts_clone/LICENSE" darts 2>/dev/null || true
c "$T/sentencepiece/third_party/esaxx/LICENSE" esaxx 2>/dev/null || true
