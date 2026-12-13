package es.secureaudit.p2pmsg.llamada

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * El cifrado del flujo de una llamada (docs/diseno-videollamadas.md §15.3).
 *
 * La petición del usuario fue que una llamada vaya «igual de cifrada que
 * cualquier mensaje». Se cumple así: la materia de la clave viaja **dentro de
 * sobres del ratchet** (la `OFERTA` lleva `secreto` y el X25519 efímero `ea`
 * de quien llama; la `RESPUESTA`, el `eb` de quien contesta), y de ahí sale
 *
 *     K = HKDF-SHA256(ikm  = secreto ‖ X25519(ea, eb),
 *                     salt = id_llamada,
 *                     info = "privchat-llamada-v1" ‖ onion ‖ ea ‖ eb)
 *
 * con 64 bytes: los 32 primeros cifran lo que manda quien llama y los 32
 * siguientes lo que manda quien contesta. Quien rompa el ratchet necesita
 * además el X25519 efímero, que solo vive en memoria y se olvida al colgar
 * (secreto hacia delante por llamada); quien rompa X25519 necesita el secreto
 * que viajó por el ratchet híbrido post-cuántico.
 *
 * Cada mensaje del flujo, dentro del prefijo de longitud de arti-jni:
 *
 *     tipo(1) | contador(8) | ChaCha20-Poly1305(claro) con etiqueta(16)
 *
 * El nonce son 4 ceros y el contador; el AAD, tipo ‖ contador ‖ id_llamada.
 * Cada sentido tiene su clave y su contador, así que un par clave/nonce no se
 * repite nunca mientras el contador no dé la vuelta (2^64 mensajes). El
 * contador, además, deja al receptor tirar duplicados y repeticiones, que es
 * justo lo que necesita el doble camino (§15.4): el mismo mensaje llega por
 * dos circuitos y solo vale el primero.
 */
object CifradoLlamada {

    const val TAG = 16
    const val CABECERA = 1 + 8
    private val INFO = "privchat-llamada-v1".encodeToByteArray()

    /** La etiqueta de dominio de un enlace de sala: su clave no vale nunca como clave de 1:1, ni al reves. */
    private val INFO_SALA = "privchat-sala-v1".encodeToByteArray()
    private val INFO_ETIQUETA = "privchat-sala-etiqueta".encodeToByteArray()

    /** Lo que mide la etiqueta que abre cada camino de un enlace de sala. */
    const val ETIQUETA_BYTES = 8

    /** Las dos claves de una llamada, ya orientadas para este extremo. */
    class Claves(val envio: ByteArray, val recepcion: ByteArray, val idLlamada: ByteArray) {
        init {
            require(envio.size == 32 && recepcion.size == 32) { "claves de llamada de 32 bytes" }
            require(!envio.contentEquals(recepcion)) { "las dos direcciones no pueden compartir clave" }
            // Lección de TerminalPhone 1.1.8 y Zerion 3.0.11: una clave de
            // ceros cifra «sin que nada falle a la vista». Aquí no pasa.
            require(envio.any { it != 0.toByte() } && recepcion.any { it != 0.toByte() }) { "clave de llamada nula" }
        }

        /** Para olvidarlas al colgar. */
        fun borrar() {
            envio.fill(0)
            recepcion.fill(0)
        }
    }

    /**
     * Deriva las claves de la llamada. [compartido] es `X25519(mi_efimera,
     * su_efimera)`; [soyQuienLlama] orienta las dos mitades.
     */
    fun derivar(
        secreto: ByteArray,
        compartido: ByteArray,
        idLlamada: ByteArray,
        onion: String,
        ea: ByteArray,
        eb: ByteArray,
        soyQuienLlama: Boolean,
    ): Claves {
        require(secreto.size == 32) { "secreto de llamada de 32 bytes" }
        require(compartido.size == 32 && compartido.any { it != 0.toByte() }) { "X25519 inválido" }
        require(idLlamada.size == 16) { "id de llamada de 16 bytes" }
        require(ea.size == 32 && eb.size == 32) { "efímeras de 32 bytes" }
        val okm = materia(INFO, secreto, compartido, idLlamada, onion, ea, eb)
        return orientar(okm, idLlamada, soyQuienLlama).also { okm.fill(0) }
    }

    private fun materia(
        dominio: ByteArray,
        secreto: ByteArray,
        compartido: ByteArray,
        id: ByteArray,
        onion: String,
        ea: ByteArray,
        eb: ByteArray,
    ): ByteArray {
        val o = onion.encodeToByteArray()
        val info = EscritorBytes(dominio.size + o.size + 64).put(dominio).put(o).put(ea).put(eb).array()
        return CryptoPrimitives.hkdf(secreto + compartido, id, info, 64)
    }

    private fun orientar(okm: ByteArray, id: ByteArray, soyElPrimero: Boolean): Claves {
        val delPrimero = okm.copyOfRange(0, 32)
        val delSegundo = okm.copyOfRange(32, 64)
        return if (soyElPrimero) Claves(delPrimero, delSegundo, id.copyOf()) else Claves(delSegundo, delPrimero, id.copyOf())
    }

    /** Las claves de un enlace de sala y la etiqueta con la que se reconoce cada uno de sus caminos. */
    class ClavesSala(val claves: Claves, val etiqueta: ByteArray)

    /**
     * La clave de **un enlace** de una sala (docs/diseno-llamadas-grupo-y-directos.md
     * §5.3): como la de una llamada 1:1, con otra etiqueta de dominio.
     *
     *     K = HKDF-SHA256(ikm  = secreto ‖ X25519(ea, eb),
     *                     salt = id_sala,
     *                     info = "privchat-sala-v1" ‖ onion_del_que_atiende ‖ ea ‖ eb)
     *
     * `secreto` y `ea` viajaron en el `SALA_ENTRO` de quien entra y `eb` en el
     * `SALA_VALE` de quien ya estaba, los dos dentro del ratchet de **ese
     * par**. No hay clave de sala: cada enlace tiene la suya, y la de uno no
     * abre otro. La mitad de [soyQuienEntra] cifra lo que manda quien entra.
     *
     * La **etiqueta** (§5.4) son 8 bytes, `HKDF(K, "privchat-sala-etiqueta")`:
     * va delante del primer mensaje de cada camino para que quien atiende un
     * onion con varios pares sepa de que enlace es sin probar todas las
     * claves. A quien no tenga K no le dice nada.
     */
    fun derivarSala(
        secreto: ByteArray,
        compartido: ByteArray,
        idSala: ByteArray,
        onionDelQueAtiende: String,
        ea: ByteArray,
        eb: ByteArray,
        soyQuienEntra: Boolean,
    ): ClavesSala {
        require(secreto.size == 32) { "secreto de sala de 32 bytes" }
        require(compartido.size == 32 && compartido.any { it != 0.toByte() }) { "X25519 inválido" }
        require(idSala.size == 16) { "id de sala de 16 bytes" }
        require(ea.size == 32 && eb.size == 32) { "efímeras de 32 bytes" }
        val okm = materia(INFO_SALA, secreto, compartido, idSala, onionDelQueAtiende, ea, eb)
        val etiqueta = CryptoPrimitives.hkdf(okm, idSala, INFO_ETIQUETA, ETIQUETA_BYTES)
        return ClavesSala(orientar(okm, idSala, soyQuienEntra), etiqueta).also { okm.fill(0) }
    }

    private fun nonce(contador: Long): ByteArray =
        EscritorBytes(12).put(ByteArray(4)).putLong(contador).array()

    private fun aad(tipo: Byte, contador: Long, id: ByteArray): ByteArray =
        EscritorBytes(1 + 8 + id.size).put(tipo).putLong(contador).put(id).array()

    /** Un mensaje descifrado. */
    class Trama(val tipo: Byte, val contador: Long, val claro: ByteArray)

    /**
     * El canal de un extremo: cifra lo que sale con su contador y descifra lo
     * que entra, tirando lo repetido. Seguro entre hilos: el envío y la
     * recepción tienen cada uno su cerrojo (por los dos caminos puede llegar a
     * la vez el mismo mensaje).
     */
    class Canal(private val claves: Claves) {
        private val cerrojoEnvio = Cerrojo()
        private val cerrojoRecepcion = Cerrojo()
        private var siguiente = 0L
        private val ventana = VentanaRepeticion()

        /** El mensaje entero que va al flujo (sin el prefijo de longitud). */
        fun cifrar(tipo: Byte, claro: ByteArray): ByteArray {
            val c = bloqueado(cerrojoEnvio) { siguiente++ }
            check(c >= 0) { "contador de llamada agotado" }
            val sellado = CryptoPrimitives.aeadCifrarConNonce(claves.envio, nonce(c), aad(tipo, c, claves.idLlamada), claro)
            return EscritorBytes(CABECERA + sellado.size).put(tipo).putLong(c).put(sellado).array()
        }

        /**
         * Lo que llegó del flujo. Null si no autentica, si es un duplicado
         * (el mismo mensaje por el otro camino) o si es tan viejo que ya no
         * cabe en la ventana. Nunca lanza.
         */
        fun descifrar(mensaje: ByteArray): Trama? {
            if (mensaje.size < CABECERA + TAG) return null
            val tipo = mensaje[0]
            var c = 0L
            for (i in 1..8) c = (c shl 8) or (mensaje[i].toLong() and 0xff)
            if (c < 0) return null
            // Antes de gastar el AEAD: un duplicado evidente se tira ya.
            if (bloqueado(cerrojoRecepcion) { ventana.visto(c) }) return null
            val claro = runCatching {
                CryptoPrimitives.aeadDescifrarConNonce(
                    claves.recepcion, nonce(c), aad(tipo, c, claves.idLlamada),
                    mensaje.copyOfRange(CABECERA, mensaje.size),
                )
            }.getOrNull() ?: return null
            // Solo cuenta como visto lo que autentica: si no, un tercero
            // podría «quemar» contadores con basura.
            val nuevo = bloqueado(cerrojoRecepcion) { ventana.marcar(c) }
            return if (nuevo) Trama(tipo, c, claro) else null
        }
    }

    /**
     * Qué contadores han llegado ya: el mayor visto y un mapa de bits de los
     * [TAM] anteriores. Más viejo que eso, se tira (a 4 mensajes por segundo,
     * 1 024 son más de cuatro minutos: nada útil llega tan tarde).
     */
    internal class VentanaRepeticion {
        companion object {
            const val TAM = 1024
        }

        private var mayor = -1L
        private val bits = LongArray(TAM / 64)

        private fun indice(c: Long) = (c % TAM).toInt()
        private fun leer(c: Long) = bits[indice(c) / 64] and (1L shl (indice(c) % 64)) != 0L
        private fun poner(c: Long, v: Boolean) {
            val i = indice(c)
            bits[i / 64] = if (v) bits[i / 64] or (1L shl (i % 64)) else bits[i / 64] and (1L shl (i % 64)).inv()
        }

        /** Si [c] ya llegó o es demasiado viejo (sin marcarlo). */
        fun visto(c: Long): Boolean = when {
            mayor < 0 || c > mayor -> false
            mayor - c >= TAM -> true
            else -> leer(c)
        }

        /** Lo marca como llegado. False si ya lo estaba (o es demasiado viejo). */
        fun marcar(c: Long): Boolean {
            if (visto(c)) return false
            if (c > mayor) {
                // Lo que queda entre el mayor anterior y este no ha llegado aún.
                val desde = maxOf(mayor + 1, c - TAM + 1)
                var k = desde
                while (k < c) {
                    poner(k, false)
                    k++
                }
                mayor = c
            }
            poner(c, true)
            return true
        }
    }
}
