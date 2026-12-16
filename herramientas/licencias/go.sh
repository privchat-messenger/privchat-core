#!/bin/bash
# Licencias de los módulos de Go que compila lyrebird (O9). Se ejecuta donde
# esté el código de lyrebird en su commit fijado y la caché de módulos (el Mac
# o WSL): solo los módulos que entran de verdad en el binario
# (`go list -deps`), con sus ficheros LICENSE. Escribe JSON por la salida.
#   sh go.sh ~/lyrebird-src > go.json
set -e
cd "${1:-$HOME/lyrebird-src}"
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"
go list -deps -f '{{with .Module}}{{.Path}}|{{.Version}}|{{.Dir}}{{with .Replace}}|{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/lyrebird \
  | sort -u | python3 -c '
import json, os, sys
filas = []
for l in sys.stdin:
    p = l.strip().split("|")
    if len(p) < 3 or not p[2]: continue
    ruta, version, carpeta = p[0], p[1], p[-1]
    if len(p) >= 6: version = p[1] + " => " + p[3] + " " + p[4]
    textos = {}
    for n in sorted(os.listdir(carpeta)):
        if n.lower().startswith(("license", "licence", "copying", "notice", "patents")) and os.path.isfile(os.path.join(carpeta, n)):
            textos[n] = open(os.path.join(carpeta, n), encoding="utf-8", errors="replace").read()
    filas.append({"modulo": ruta, "version": version or "(lyrebird)", "textos": textos})
json.dump(filas, sys.stdout, ensure_ascii=False, indent=1)
'
