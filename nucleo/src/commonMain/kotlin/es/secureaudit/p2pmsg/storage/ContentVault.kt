package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.AccesoAleatorio
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.abrirLectura
import es.secureaudit.p2pmsg.comun.abrirEscritura
import es.secureaudit.p2pmsg.comun.FuenteConDevolucion
import es.secureaudit.p2pmsg.comun.FuenteEnMemoria
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.ErrorES
import es.secureaudit.p2pmsg.comun.FinDeDatos
import es.secureaudit.p2pmsg.comun.copiarA
import es.secureaudit.p2pmsg.comun.leerTodo
import es.secureaudit.p2pmsg.comun.write
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile
import es.secureaudit.p2pmsg.comun.renombrarEncima
import es.secureaudit.p2pmsg.comun.sincronizar

/**
 * Capa de cifrado opcional que se añade **por encima** del sellado del
 * Keystore, con una clave que solo existe si hay PIN.
 *
 * Existe porque proteger solo la base de datos dejaba dos agujeros grandes:
 * los adjuntos descifrados vivían en claro en `filesDir/attachments`, y la
 * identidad seguía abriéndose sola, de modo que quien tuviera el dispositivo
 * podía suplantarte aunque no pudiera leer una sola conversación.
 *
 * El blob es autodescriptivo: lleva una marca al principio si tiene esta capa.
 * Así una migración a medias no rompe nada — cada fichero se lee como esté, y
 * se reescribe cuando toca — que es justo lo que hace falta cuando lo que
 * puede quedar a medias es la identidad del usuario.
 *
 * **Orden de las capas**: esta va SIEMPRE por fuera, es decir en disco queda
 * `ContentVault(KeystoreVault(datos))`. Importa porque [rewrite] trabaja sobre
 * el fichero tal cual, sin saber con qué alias del Keystore se sello: si la
 * capa fuese la de dentro, cambiar el PIN exigiria desellar y volver a sellar
 * cada fichero, y bastaria equivocarse en un sitio para dejar la identidad
 * ilegible.
 */
object ContentVault {

    private val MAGIC = "PCP1".encodeToByteArray()
    private val AAD = "privchat-content-vault-v1".encodeToByteArray()

    /** nonce(12) + tag(16) que anade el AEAD. */
    private const val OVERHEAD = 28

    // ---- Formato v2 (1.18.0): en flujo, por trozos ----
    //
    // Para los adjuntos grandes (docs/diseno-archivos-grandes-y-presentacion.md
    // §1). Un solo AEAD sobre el fichero entero obliga a tenerlo entero en
    // memoria para cifrar y, peor, para descifrar (el Cipher no suelta claro
    // sin verificar la etiqueta). Con trozos de 1 MB cada uno lleva su
    // etiqueta y se lee y se escribe de uno en uno:
    //
    //   "PCP2" | trozo(4) | total(8) | nonce_base(12, los 4 ultimos a cero)
    //   por trozo i: ChaCha20-Poly1305(clave, nonce_base con i en los 4
    //   ultimos bytes, AAD = "privchat-content-vault-v2" | i(4) | ultimo(1)
    //   | total(8)) sobre el claro -> cifrado + etiqueta(16)
    //
    // El indice y la marca de ultimo van en el AAD, y el total en la
    // cabecera y en el AAD: reordenar, quitar o truncar trozos no verifica.
    private val MAGIC2 = "PCP2".encodeToByteArray()
    private val AAD2 = "privchat-content-vault-v2".encodeToByteArray()
    const val TROZO = 1024 * 1024
    private const val CABECERA2 = 4 + 4 + 8 + 12
    private const val ETIQUETA = 16

    // ---- Formato v3 (1.20.0): por fragmentos, en posicion fija ----
    //
    // Para los archivos de varios GB (docs/diseno-archivos-gb.md §3.1). El v2
    // es un flujo: hay que escribirlo de principio a fin y su AAD lleva el
    // tamaño total, que el receptor no conoce hasta que llega el ultimo
    // fragmento. Con v3 cada fragmento del adjunto es un registro sellado en
    // una posicion **fija**, asi que se puede escribir el 900 antes que el 4 y
    // continuar tras un reinicio sin volver a empezar:
    //
    //   "PCP3" | trozo(4) | n_frag(4) | nonce_base(12, los 4 ultimos a cero)
    //   registro i, en el offset CABECERA3 + i*(trozo + 16):
    //     ChaCha20-Poly1305(clave, nonce_base con i en los 4 ultimos bytes,
    //       AAD = "privchat-content-vault-v3" | i(4) | n_frag(4)) sobre el
    //       payload del fragmento
    //
    // Todos los registros miden trozo+16 salvo el ultimo, que es mas corto y
    // esta al final: por eso las posiciones son fijas. El indice y n_frag van
    // en el AAD, asi que reordenar, duplicar o truncar no verifica.
    //
    // El prefijo (el nombre del adjunto) y el sufijo (el pie) NO estan aqui:
    // viajan dentro de los fragmentos y sus longitudes se guardan en la base,
    // que es donde estan autenticadas. Los lectores se los saltan.
    private val MAGIC3 = "PCP3".encodeToByteArray()
    private val AAD3 = "privchat-content-vault-v3".encodeToByteArray()
    private const val CABECERA3 = 4 + 4 + 4 + 12

    private fun esV2(cab: ByteArray, n: Int): Boolean = n >= MAGIC2.size && MAGIC2.indices.all { cab[it] == MAGIC2[it] }
    private fun esV3(cab: ByteArray, n: Int): Boolean = n >= MAGIC3.size && MAGIC3.indices.all { cab[it] == MAGIC3[it] }
    private fun esV1(cab: ByteArray, n: Int): Boolean = n >= MAGIC.size && MAGIC.indices.all { cab[it] == MAGIC[it] }

    /**
     * El nonce del fragmento [indice]: la base del fichero con el indice
     * SUMADO a sus 4 ultimos bytes (modulo 2^32). Asi la base entera (96
     * bits) es aleatoria y la probabilidad de que dos ficheros con la misma
     * clave compartan un nonce es N^2 / 2^97, no N^2 / 2^65 (auditoria
     * 2026-09, N-3). Los ficheros creados antes tenian esos 4 bytes a cero, y
     * sumar sobre cero es lo que hacian: se leen igual.
     */
    private fun nonceDe(base: ByteArray, indice: Int): ByteArray = base.copyOf().also {
        val suma = LectorBytes(base, 8, 4).int + indice
        it[8] = (suma ushr 24).toByte(); it[9] = (suma ushr 16).toByte()
        it[10] = (suma ushr 8).toByte(); it[11] = suma.toByte()
    }

    private fun aadDe(indice: Int, ultimo: Boolean, total: Long): ByteArray =
        EscritorBytes(AAD2.size + 4 + 1 + 8).put(AAD2).putInt(indice).put(if (ultimo) 1 else 0).putLong(total).array()

    private fun aad3De(indice: Int, nFrag: Int): ByteArray =
        EscritorBytes(AAD3.size + 4 + 4).put(AAD3).putInt(indice).putInt(nFrag).array()

    private fun trozoCifrado(key: ByteArray, nonce: ByteArray, aad: ByteArray, claro: ByteArray, desde: Int, n: Int): ByteArray =
        CryptoPrimitives.aeadCifrarConNonce(key, nonce, aad, claro.copyOfRange(desde, desde + n))

    private fun trozoClaro(key: ByteArray, nonce: ByteArray, aad: ByteArray, cifrado: ByteArray): ByteArray =
        CryptoPrimitives.aeadDescifrarConNonce(key, nonce, aad, cifrado)

    /**
     * Abre [file] para escribir [total] bytes de claro en flujo, formato v2.
     * El total tiene que conocerse de antemano (va en la cabecera y en cada
     * AAD); escribir mas o menos lanza al cerrar. Sin clave, el fichero queda
     * en claro tal cual (solo caminos de migracion).
     */
    fun escribir(key: ByteArray?, file: Fichero, total: Long, trozo: Int = TROZO): SumideroBytes {
        require(total >= 0 && trozo > 0)
        val out = file.abrirEscritura()
        if (key == null) return out
        // 96 bits aleatorios enteros; el indice se suma en nonceDe (N-3).
        val base = CryptoPrimitives.randomBytes(12)
        out.write(MAGIC2)
        out.write(EscritorBytes(4 + 8).putInt(trozo).putLong(total).array())
        out.write(base)
        return EscritorV2(key, out, base, trozo, total)
    }

    private class EscritorV2(
        private val key: ByteArray,
        private val out: SumideroBytes,
        private val base: ByteArray,
        private val trozo: Int,
        private val total: Long,
    ) : SumideroBytes() {
        private val buf = ByteArray(trozo)
        private var lleno = 0
        private var escritos = 0L
        private var indice = 0
        private var ultimoEmitido = false
        private var cerrado = false

        private fun emitir(ultimo: Boolean) {
            out.write(trozoCifrado(key, nonceDe(base, indice), aadDe(indice, ultimo, total), buf, 0, lleno))
            escritos += lleno
            lleno = 0
            indice++
            if (ultimo) ultimoEmitido = true
        }

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            var d = off
            var q = len
            while (q > 0) {
                if (escritos + lleno + q > total) throw ErrorES("Mas bytes de los anunciados ($total)")
                val c = minOf(q, trozo - lleno)
                b.copyInto(buf, lleno, d, d + c)
                lleno += c; d += c; q -= c
                if (lleno == trozo) emitir(ultimo = escritos + lleno == total)
            }
        }

        override fun flush() = out.flush()

        override fun close() {
            if (cerrado) return
            cerrado = true
            try {
                if (!ultimoEmitido) emitir(ultimo = true)
                if (escritos != total) throw ErrorES("Se escribieron $escritos B de $total")
                out.flush()
            } finally {
                out.close()
            }
        }
    }

    // ---------------- v3: crear, escribir un fragmento, leer ----------------

    /** Cabecera de un v3 recien empezado: [nFrag] registros de [trozo] bytes de payload. */
    fun crearV3(key: ByteArray, file: Fichero, trozo: Int, nFrag: Int) {
        require(trozo > 0 && nFrag > 0) { "v3 necesita al menos un fragmento" }
        // 96 bits aleatorios enteros; el indice se suma en nonceDe (N-3).
        val base = CryptoPrimitives.randomBytes(12)
        file.parentFile?.mkdirs()
        AccesoAleatorio(file, "rw").use { raf ->
            raf.setLength(0)
            raf.write(MAGIC3)
            raf.write(EscritorBytes(8).putInt(trozo).putInt(nFrag).array())
            raf.write(base)
        }
    }

    /** Cabecera leida de un v3: (trozo, n_frag, nonce_base). */
    private fun cabecera3(raf: AccesoAleatorio): Triple<Int, Int, ByteArray> {
        val cab = ByteArray(CABECERA3)
        raf.seek(0)
        raf.readFully(cab)
        if (!esV3(cab, cab.size)) throw ErrorES("No es un fichero v3")
        val bb = LectorBytes(cab, MAGIC3.size, CABECERA3 - MAGIC3.size)
        val trozo = bb.int
        val nFrag = bb.int
        val base = ByteArray(12).also { bb.get(it) }
        if (trozo <= 0 || nFrag <= 0) throw ErrorES("Cabecera v3 invalida")
        return Triple(trozo, nFrag, base)
    }

    private fun offset3(trozo: Int, indice: Int): Long = CABECERA3.toLong() + indice.toLong() * (trozo.toLong() + ETIQUETA)

    /**
     * Sella el payload de un fragmento y lo deja en SU sitio. Se puede llamar
     * en cualquier orden y mas de una vez con los mismos datos (un reintento
     * reescribe el mismo registro). Solo el ultimo fragmento puede ser mas
     * corto que el trozo.
     */
    fun escribirFragmentoV3(key: ByteArray, file: Fichero, indice: Int, datos: ByteArray) {
        AccesoAleatorio(file, "rw").use { raf ->
            val (trozo, nFrag, base) = cabecera3(raf)
            require(indice in 0 until nFrag) { "fragmento $indice fuera de 0..${nFrag - 1}" }
            require(datos.size <= trozo) { "fragmento $indice de ${datos.size} B por encima del trozo ($trozo)" }
            require(indice == nFrag - 1 || datos.size == trozo) { "solo el ultimo fragmento puede ser corto" }
            val sellado = trozoCifrado(key, nonceDe(base, indice), aad3De(indice, nFrag), datos, 0, datos.size)
            raf.seek(offset3(trozo, indice))
            raf.write(sellado)
        }
    }

    /**
     * true si el registro [indice] **ya lleva algo escrito**.
     *
     * Existe por la duda 7 de la auditoria 2026-09, que es la unica ruta
     * imaginada hacia una **reutilizacion de nonce**: el nonce de un fragmento
     * es `base + indice`, asi que escribir dos veces el mismo indice con
     * contenidos distintos repite (clave, nonce) en ChaCha20-Poly1305, y eso
     * es catastrofico —revela el XOR de los dos claros y permite falsificar
     * etiquetas—. Lo que hoy impide reescribir es el mapa de fragmentos de la
     * base, que vive en otra capa que el fichero: si el proceso muere entre
     * escribir el registro y anotar el bit, el mapa dice «no lo tengo» y un
     * peer hostil podria mandar OTRO contenido para ese mismo indice.
     *
     * La comprobacion es de 16 bytes: la **etiqueta** del registro, que va al
     * final. Un registro que nunca se escribio es un hueco de ceros —el
     * fichero se crea con `setLength(0)` y cada registro va a su desplazamiento
     * — y la probabilidad de que una etiqueta real sea todo ceros es 2⁻¹²⁸.
     */
    fun fragmentoEscritoV3(file: Fichero, indice: Int): Boolean {
        if (!file.exists()) return false
        return try {
            AccesoAleatorio(file, "r").use { raf ->
                val (trozo, nFrag, _) = cabecera3(raf)
                if (indice !in 0 until nFrag) return false
                val off = offset3(trozo, indice)
                // El ultimo puede ser corto: no se sabe donde cae su etiqueta
                // hasta que se escribe, pero entonces el fichero llega mas
                // alla de su comienzo, que es justo lo que se pregunta.
                if (indice == nFrag - 1) return raf.length() > off
                val etiqueta = off + trozo
                if (raf.length() < etiqueta + ETIQUETA) return false
                val bytes = ByteArray(ETIQUETA)
                raf.seek(etiqueta)
                raf.readFully(bytes)
                bytes.any { it != 0.toByte() }
            }
        } catch (e: Exception) {
            // Un fichero que no es v3, o truncado: no hay registro que
            // proteger, y quien llama ya trata ese caso creandolo de nuevo.
            false
        }
    }

    /**
     * El payload en claro de UN registro, o null si ese fragmento no se
     * escribio (o no verifica). Lo usa el receptor para leer el nombre del
     * adjunto del fragmento 0 y el pie de los ultimos sin tener que abrir el
     * fichero entero.
     */
    fun leerFragmentoV3(key: ByteArray, file: Fichero, indice: Int): ByteArray? {
        if (!file.exists()) return null
        return try {
            AccesoAleatorio(file, "r").use { raf ->
                val (trozo, nFrag, base) = cabecera3(raf)
                if (indice !in 0 until nFrag) return null
                val off = offset3(trozo, indice)
                val largo = if (indice == nFrag - 1) (raf.length() - off).toInt() else trozo + ETIQUETA
                if (largo <= ETIQUETA || off + largo > raf.length()) return null
                val cifrado = ByteArray(largo)
                raf.seek(off)
                raf.readFully(cifrado)
                trozoClaro(key, nonceDe(base, indice), aad3De(indice, nFrag), cifrado)
            }
        } catch (e: Exception) {
            null
        }
    }

    /** true si [file] lleva el formato v3 por fragmentos. */
    fun esPorFragmentos(file: Fichero): Boolean {
        if (!file.exists()) return false
        val cab = ByteArray(MAGIC3.size)
        val n = file.abrirLectura().use { leerTodo(it, cab, cab.size) }
        return esV3(cab, n)
    }

    /**
     * Bytes de payload que guarda un v3 **completo**: todos los registros
     * menos el ultimo miden el trozo, y el ultimo se deduce del tamaño del
     * fichero. Con [prefijo] y [sufijo] descuenta el nombre y el pie del
     * adjunto, que viajan dentro de los fragmentos.
     */
    fun tamanoV3(file: Fichero, prefijo: Int = 0, sufijo: Int = 0): Long {
        if (!file.exists()) return 0
        AccesoAleatorio(file, "r").use { raf ->
            val (trozo, nFrag, _) = cabecera3(raf)
            val ultimo = raf.length() - offset3(trozo, nFrag - 1) - ETIQUETA
            if (ultimo < 0) return 0
            val total = (nFrag - 1).toLong() * trozo + ultimo
            return maxOf(0L, total - prefijo - sufijo)
        }
    }

    /**
     * Lee el contenido de un v3 saltandose [prefijo] bytes al principio y
     * [sufijo] al final. Falla al llegar a un registro que no se escribio
     * nunca (fichero a medias), que es lo que debe pasar: un adjunto
     * incompleto no se abre.
     */
    fun leerV3(key: ByteArray?, file: Fichero, prefijo: Int = 0, sufijo: Int = 0): FuenteBytes {
        if (key == null) throw PinRequiredException()
        val raf = AccesoAleatorio(file, "r")
        return try {
            val (trozo, nFrag, base) = cabecera3(raf)
            val ultimo = raf.length() - offset3(trozo, nFrag - 1) - ETIQUETA
            if (ultimo < 0) throw FinDeDatos("Fichero v3 truncado")
            val total = (nFrag - 1).toLong() * trozo + ultimo
            LectorV3(key, raf, base, trozo, nFrag, prefijo.toLong(), maxOf(0L, total - prefijo - sufijo))
        } catch (e: Exception) {
            runCatching { raf.close() }
            throw e
        }
    }

    private class LectorV3(
        private val key: ByteArray,
        private val raf: AccesoAleatorio,
        private val base: ByteArray,
        private val trozo: Int,
        private val nFrag: Int,
        saltar: Long,
        private var quedan: Long,
    ) : FuenteBytes() {
        private var claro = ByteArray(0)
        private var pos = 0
        private var indice = 0
        private var porSaltar = saltar

        private fun siguiente(): Boolean {
            if (indice >= nFrag) return false
            val off = CABECERA3.toLong() + indice.toLong() * (trozo.toLong() + ETIQUETA)
            val largo = if (indice == nFrag - 1) (raf.length() - off).toInt() else trozo + ETIQUETA
            if (largo <= ETIQUETA && indice == nFrag - 1 && quedan > 0) throw FinDeDatos("Fichero v3 truncado")
            val cifrado = ByteArray(largo)
            raf.seek(off)
            raf.readFully(cifrado)
            claro = try {
                trozoClaro(key, nonceDe(base, indice), aad3De(indice, nFrag), cifrado)
            } catch (e: Exception) {
                // Un registro que no se escribio nunca son ceros: no verifica,
                // y eso es exactamente lo que hay que decir.
                throw WrongPinException()
            }
            pos = 0
            indice++
            return true
        }

        override fun read(): Int {
            val uno = ByteArray(1)
            val n = read(uno, 0, 1)
            return if (n <= 0) -1 else uno[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (quedan <= 0) return -1
            while (pos >= claro.size || porSaltar > 0) {
                if (pos >= claro.size) {
                    if (!siguiente()) return -1
                }
                if (porSaltar > 0) {
                    val s = minOf(porSaltar, (claro.size - pos).toLong()).toInt()
                    pos += s
                    porSaltar -= s
                }
            }
            val n = minOf(minOf(len.toLong(), quedan), (claro.size - pos).toLong()).toInt()
            claro.copyInto(b, off, pos, pos + n)
            pos += n
            quedan -= n
            return n
        }

        override fun close() = raf.close()
    }

    /**
     * Lee [file] en flujo: v2 trozo a trozo, v1 (o en claro) de una vez. La
     * excepcion, si la clave no abre, salta al leer el primer trozo.
     */
    fun leer(key: ByteArray?, file: Fichero): FuenteBytes = leer(key, file.abrirLectura())

    fun leer(key: ByteArray?, file: Fichero, prefijo: Int, sufijo: Int): FuenteBytes =
        if (esPorFragmentos(file)) leerV3(key, file, prefijo, sufijo) else leer(key, file)

    fun leer(key: ByteArray?, entrada: FuenteBytes): FuenteBytes {
        val pb = FuenteConDevolucion(entrada, MAGIC2.size)
        val cab = ByteArray(MAGIC2.size)
        val n = leerTodo(pb, cab, cab.size)
        if (esV3(cab, n)) {
            // Un v3 se lee por posiciones, no en flujo: quien tenga solo el
            // flujo no puede saber donde acaba cada registro sin la cabecera,
            // asi que se rechaza en vez de devolver basura.
            pb.close()
            throw ErrorES("Un fichero v3 se lee con leerV3(clave, fichero, prefijo, sufijo)")
        }
        if (esV2(cab, n)) {
            if (key == null) { pb.close(); throw PinRequiredException() }
            val resto = ByteArray(CABECERA2 - MAGIC2.size)
            if (leerTodo(pb, resto, resto.size) != resto.size) { pb.close(); throw WrongPinException() }
            val bb = LectorBytes(resto)
            val trozo = bb.int
            val total = bb.long
            val base = ByteArray(12).also { bb.get(it) }
            if (trozo <= 0 || total < 0) { pb.close(); throw WrongPinException() }
            return LectorV2(key, pb, base, trozo, total)
        }
        if (n > 0) pb.unread(cab, 0, n)
        if (esV1(cab, n)) {
            // v1: un solo AEAD; hay que tenerlo entero.
            val todo = pb.use { it.leerTodo() }
            return FuenteEnMemoria(unwrap(key, todo))
        }
        return pb
    }

    private fun leerTodo(entrada: FuenteBytes, dest: ByteArray, n: Int): Int {
        var leidos = 0
        while (leidos < n) {
            val r = entrada.read(dest, leidos, n - leidos)
            if (r < 0) break
            leidos += r
        }
        return leidos
    }

    private class LectorV2(
        private val key: ByteArray,
        private val entrada: FuenteBytes,
        private val base: ByteArray,
        private val trozo: Int,
        private val total: Long,
    ) : FuenteBytes() {
        private var claro = ByteArray(0)
        private var pos = 0
        private var consumidos = 0L
        private var indice = 0
        private var fin = false

        private fun siguienteTrozo(): Boolean {
            if (fin) return false
            val quedan = total - consumidos
            val largo = minOf(trozo.toLong(), quedan).toInt()
            val ultimo = quedan - largo == 0L
            val cifrado = ByteArray(largo + ETIQUETA)
            if (leerTodo(entrada, cifrado, cifrado.size) != cifrado.size) throw FinDeDatos("Fichero truncado")
            claro = try {
                trozoClaro(key, nonceDe(base, indice), aadDe(indice, ultimo, total), cifrado)
            } catch (e: Exception) {
                throw WrongPinException()
            }
            pos = 0
            consumidos += claro.size
            indice++
            if (ultimo) fin = true
            return claro.isNotEmpty()
        }

        override fun read(): Int {
            val uno = ByteArray(1)
            val n = read(uno, 0, 1)
            return if (n <= 0) -1 else uno[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (pos >= claro.size) {
                if (!siguienteTrozo() && pos >= claro.size) return -1
            }
            val n = minOf(len, claro.size - pos)
            claro.copyInto(b, off, pos, pos + n)
            pos += n
            return n
        }

        override fun close() = entrada.close()
    }

    /** true si [blob] lleva la capa del PIN. */
    fun isProtected(blob: ByteArray): Boolean =
        blob.size > MAGIC.size && MAGIC.indices.all { blob[it] == MAGIC[it] }

    /**
     * @param key clave de contenido. En la app **nunca es null** —se deriva
     *   siempre, con PIN o sin el, ver DatabaseKey.contentKey—. Se admite null
     *   solo para los caminos de migracion, que tienen que poder leer y
     *   reescribir blobs anteriores a esta capa.
     */
    fun wrap(key: ByteArray?, plaintext: ByteArray): ByteArray {
        if (key == null) return plaintext
        return MAGIC + CryptoPrimitives.aeadEncrypt(key, AAD, plaintext)
    }

    /**
     * @throws PinRequiredException si el blob lleva la capa y no hay clave.
     * @throws WrongPinException si la clave no lo abre.
     */
    fun unwrap(key: ByteArray?, blob: ByteArray): ByteArray {
        // v2 (1.18.0): se lee por trozos aunque venga entero en memoria.
        if (esV2(blob, blob.size)) return leer(key, FuenteEnMemoria(blob)).use { it.leerTodo() }
        if (!isProtected(blob)) return blob
        if (key == null) throw PinRequiredException()
        return try {
            CryptoPrimitives.aeadDecrypt(key, AAD, blob.copyOfRange(MAGIC.size, blob.size))
        } catch (e: Exception) {
            throw WrongPinException()
        }
    }

    /** Bytes de contenido real: descuenta la marca, el nonce y el tag si los lleva. */
    fun plaintextSize(file: Fichero): Long = plaintextSize(file, 0, 0)

    /** Con [prefijo] y [sufijo] para un v3 (el nombre y el pie del adjunto). */
    fun plaintextSize(file: Fichero, prefijo: Int, sufijo: Int): Long {
        if (!file.exists()) return 0
        val length = file.length()
        if (length < MAGIC.size) return length
        val header = ByteArray(CABECERA2)
        val n = file.abrirLectura().use { leerTodo(it, header, header.size) }
        if (esV3(header, n)) return runCatching { tamanoV3(file, prefijo, sufijo) }.getOrDefault(0L)
        // v2: el total va en la cabecera.
        if (esV2(header, n) && n >= CABECERA2) return LectorBytes(header, 8, 8).long
        if (length < MAGIC.size + OVERHEAD) return length
        val protected = esV1(header, n)
        return if (protected) length - MAGIC.size - OVERHEAD else length
    }

    /** true si el fichero lleva el formato v2 en flujo. */
    fun esFlujo(file: Fichero): Boolean {
        if (!file.exists()) return false
        val cab = ByteArray(MAGIC2.size)
        val n = file.abrirLectura().use { leerTodo(it, cab, cab.size) }
        return esV2(cab, n)
    }

    /** Reescribe un fichero con (o sin) la capa. No hace nada si ya está como toca. */
    fun rewrite(file: Fichero, currentKey: ByteArray?, newKey: ByteArray?) {
        if (!file.exists()) return
        // v3: registro a registro, conservando indices y posiciones — si se
        // convirtiera a v2 se perderia poder seguir escribiendo fragmentos, y
        // una transferencia a medias no podria continuar tras cambiar el PIN.
        if (esPorFragmentos(file)) {
            if (currentKey == null || newKey == null) return
            if (currentKey.contentEqualsOrBothNull(newKey)) return
            val tmp = Fichero(file.parentFile, "${file.name}.rewrap")
            AccesoAleatorio(file, "r").use { raf ->
                val (trozo, nFrag, base) = cabecera3(raf)
                crearV3(newKey, tmp, trozo, nFrag)
                for (i in 0 until nFrag) {
                    val off = offset3(trozo, i)
                    val largo = if (i == nFrag - 1) (raf.length() - off).toInt() else trozo + ETIQUETA
                    if (largo <= ETIQUETA) continue
                    val cifrado = ByteArray(largo)
                    raf.seek(off)
                    raf.readFully(cifrado)
                    // Un registro nunca escrito no verifica: se salta, y la
                    // transferencia lo volvera a pedir.
                    val claro = runCatching {
                        trozoClaro(currentKey, nonceDe(base, i), aad3De(i, nFrag), cifrado)
                    }.getOrNull() ?: continue
                    escribirFragmentoV3(newKey, tmp, i, claro)
                }
            }
            tmp.sincronizar()
            renombrarEncima(tmp, file)
            return
        }
        // v2: en flujo, que para eso esta. Sin clave nueva no hay v2 posible
        // (quedaria en claro); con la clave igual no hay nada que hacer.
        if (esFlujo(file)) {
            if (currentKey.contentEqualsOrBothNull(newKey)) return
            val total = plaintextSize(file)
            val tmp = Fichero(file.parentFile, "${file.name}.rewrap")
            leer(currentKey, file).use { entrada ->
                escribir(newKey, tmp, total).use { salida -> entrada.copiarA(salida) }
            }
            tmp.sincronizar()
            renombrarEncima(tmp, file)
            return
        }
        val blob = file.leerBytes()
        val alreadyRight = isProtected(blob) == (newKey != null)
        if (alreadyRight && currentKey.contentEqualsOrBothNull(newKey)) return

        val plaintext = unwrap(currentKey, blob)
        val rewritten = wrap(newKey, plaintext)
        val tmp = Fichero(file.parentFile, "${file.name}.rewrap")
        tmp.escribirBytes(rewritten)
        // Sin camino de respaldo (fallo 124, revision §2.1): hasta la 2.23.1,
        // si el renombrado fallaba se escribia ENCIMA del original sin fsync,
        // y un corte ahi dejaba el fichero truncado: la identidad, por
        // ejemplo. Ahora el temporal se fuerza a disco y, si no se puede
        // renombrar, se aborta sin tocar el original.
        tmp.sincronizar()
        renombrarEncima(tmp, file)
    }

    /**
     * true si [key] abre [file], leyendo lo minimo: el blob entero de un v1,
     * el primer trozo de un v2, el primer registro escrito de un v3. Un
     * fichero que no existe, vacio, sin capa o un v3 sin ningun registro
     * escrito abre con cualquier clave (no hay nada que no abra).
     *
     * Es la pieza del cambio de PIN todo o nada (fallo 124, §7.4 del
     * diagnostico): con las dos sales en el diario, cada fichero se prueba
     * con las dos claves y se deja en la del material confirmado.
     */
    fun abreCon(key: ByteArray, file: Fichero): Boolean {
        if (!file.exists() || file.length() == 0L) return true
        val cab = ByteArray(MAGIC2.size)
        val n = file.abrirLectura().use { leerTodo(it, cab, cab.size) }
        return when {
            esV3(cab, n) -> runCatching {
                AccesoAleatorio(file, "r").use { raf ->
                    val (trozo, nFrag, base) = cabecera3(raf)
                    for (i in 0 until nFrag) {
                        val off = offset3(trozo, i)
                        if (off >= raf.length()) break
                        val largo = if (i == nFrag - 1) (raf.length() - off).toInt() else trozo + ETIQUETA
                        if (largo <= ETIQUETA) continue
                        val cifrado = ByteArray(largo)
                        raf.seek(off)
                        raf.readFully(cifrado)
                        // El primer registro escrito decide: si no verifica,
                        // esta clave no es la suya.
                        return runCatching { trozoClaro(key, nonceDe(base, i), aad3De(i, nFrag), cifrado) }.isSuccess
                    }
                    true
                }
            }.getOrDefault(false)
            esV2(cab, n) -> runCatching { leer(key, file).use { it.read() } }.isSuccess
            esV1(cab, n) -> runCatching { unwrap(key, file.leerBytes()) }.isSuccess
            else -> true
        }
    }

    /**
     * Deja [file] cifrado con [destino]. Si ya abre con [destino] no hace
     * nada; si no, lo recifra desde la primera de [candidatas] que lo abra.
     *
     * @return true si hubo que recifrarlo.
     * @throws WrongPinException si no lo abre ninguna: el fichero no es de
     *   este almacen (o esta dañado), y quien llama decide si para.
     */
    fun recifrarConCualquiera(file: Fichero, candidatas: List<ByteArray>, destino: ByteArray): Boolean {
        if (!file.exists() || !file.isFile()) return false
        if (abreCon(destino, file)) return false
        val abre = candidatas.firstOrNull { !it.contentEquals(destino) && abreCon(it, file) } ?: throw WrongPinException()
        rewrite(file, abre, destino)
        return true
    }

    /** Reescribe todos los ficheros de un directorio (los adjuntos ya descifrados). */
    fun rewriteDirectory(directory: Fichero, currentKey: ByteArray?, newKey: ByteArray?) {
        if (!directory.isDirectory()) return
        directory.hijos()?.forEach { file ->
            if (file.isFile() && !file.name.endsWith(".rewrap")) rewrite(file, currentKey, newKey)
        }
    }

    private fun ByteArray?.contentEqualsOrBothNull(other: ByteArray?): Boolean =
        if (this == null || other == null) this == null && other == null else contentEquals(other)
}
