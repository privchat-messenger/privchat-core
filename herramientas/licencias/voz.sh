#!/usr/bin/env bash
# Los textos de licencia de la transcripción de notas de voz (voz-jni):
# whisper.cpp con su ggml y el tinyBLAS de Mozilla que ggml lleva dentro,
# copiados de su árbol a textos/voz-*.txt. Los del modelo Whisper (OpenAI) y
# del detector de voz Silero no vienen en ese árbol: se pasan sus LICENSE.
# uso: voz.sh <whisper.cpp> <LICENSE de openai/whisper> <LICENSE de snakers4/silero-vad>
set -euo pipefail
W=$1; AQUI=$(cd "$(dirname "$0")" && pwd)/textos
cp "$W/LICENSE" "$AQUI/voz-whisper-cpp.txt"
# tinyBLAS (MIT): el texto va en la cabecera de sgemm.cpp.
sed -n '1,/^$/p' "$W/ggml/src/ggml-cpu/llamafile/sgemm.cpp" | sed -e 's#^// \{0,1\}##' > "$AQUI/voz-tinyblas.txt"
cp "$2" "$AQUI/voz-modelo-whisper.txt"
cp "$3" "$AQUI/voz-silero.txt"
ls -l "$AQUI"/voz-*.txt
