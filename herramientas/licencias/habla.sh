#!/usr/bin/env bash
# Los textos de licencia de «Escuchar la traducción» en Android y Linux
# (habla-jni): sherpa-onnx y lo que su CMake baja y queda enlazado dentro de
# libprivchat_habla.so, copiados a textos/habla-*.txt. Los de onnxruntime
# (la estática viene sin ellos) se pasan aparte, y el del modelo Supertonic-3
# (OpenRAIL-M) se baja de Hugging Face.
# uso (en WSL): habla.sh <sherpa-onnx> <carpeta de construcción con _deps> <carpeta con LICENSE y ThirdPartyNotices.txt de onnxruntime>
set -euo pipefail
S=$1; D=$2/_deps; AQUI=$(cd "$(dirname "$0")" && pwd)/textos
cp "$S/LICENSE" "$AQUI/habla-sherpa-onnx.txt"
cp "$D/kaldi_decoder-src/LICENSE" "$AQUI/habla-kaldi-decoder.txt"
cp "$D/kaldi_hmm_gmm-src/LICENSE" "$AQUI/habla-kaldi-hmm-gmm.txt"
cp "$D/kaldi_native_fbank-src/LICENSE" "$AQUI/habla-kaldi-native-fbank.txt"
cp "$D/kaldi_native_io-src/LICENSE" "$AQUI/habla-kaldi-native-io.txt"
cp "$D/kaldifst-src/LICENSE" "$AQUI/habla-kaldifst.txt"
cp "$D/openfst-src/COPYING" "$AQUI/habla-openfst.txt"
cat "$D/kissfft-src/COPYING" "$D"/kissfft-src/LICENSES/BSD-3-Clause* > "$AQUI/habla-kissfft.txt"
cp "$D/simple-sentencepiece-src/LICENSE" "$AQUI/habla-simple-sentencepiece.txt"
cp "$D/utf8proc-src/LICENSE.md" "$AQUI/habla-utf8proc.txt"
cp "$D/eigen-src/COPYING.MPL2" "$AQUI/habla-eigen.txt"
cp "$D/json-src/LICENSE.MIT" "$AQUI/habla-json.txt"
# onnxruntime: github.com/microsoft/onnxruntime no respondía el 06-12-2026;
# los dos textos salen de la rueda oficial de PyPI (onnxruntime 1.28.0, la
# 1.28 que hay publicada allí; SHA-256 a166b78e…8bb5): onnxruntime/LICENSE y
# onnxruntime/ThirdPartyNotices.txt.
cp "$3/LICENSE" "$AQUI/habla-onnxruntime.txt"
cp "$3/ThirdPartyNotices.txt" "$AQUI/habla-onnxruntime-terceros.txt"
curl -fsSL "https://huggingface.co/Supertone/supertonic-3/resolve/main/LICENSE" -o "$AQUI/habla-modelo-supertonic.txt"
ls -l "$AQUI"/habla-*.txt
