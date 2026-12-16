# Licencias de terceros (O9)

Inventario automático de lo que PrivChat lleva de otros, para la pantalla
«Licencias de terceros» (Ajustes → PrivChat, en las cuatro plataformas) y
para los paquetes. **Se regenera con cada versión**, antes de construir:

1. `python -I herramientas/licencias/jvm.py` (Windows): bibliotecas
   Java/Kotlin de Android, el PC, el iPhone y el bot, con la licencia de su
   POM y el texto que traiga el propio JAR.
2. En WSL: `python3 herramientas/licencias/rust.py /mnt/c/PrivChat`:
   paquetes de Rust de los módulos nativos (`cargo metadata`), con sus ficheros
   de licencia.
3. Donde esté el código de lyrebird (el Mac): `bash go.sh ~/lyrebird-src > salida/go.json`.
4. `python -I herramientas/licencias/componer.py --instalar`: junta todo en
   `salida/LICENCIAS-DE-TERCEROS.txt` y lo copia a la común
   (`composeResources/files`), a Android (`assets`), al bot (`src/main/dist`)
   y a los paquetes del PC (`recursos-nativos/common`). Con `--estricto` falla
   si a algún componente le falta el texto.

`textos/` guarda los textos de lo que no sale de ningún gestor de paquetes
(Monero wallet2 y sus dependencias en C/C++, Go, Roboto, OpenJDK, Concentus,
SQLCipher) y los estándar (Apache-2.0, LGPL-2.1) para quien no trae el suyo.
Si cambia la versión de Monero, de OpenSSL o de Go, se actualizan a mano.
