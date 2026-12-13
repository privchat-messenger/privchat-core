package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes

/**
 * Señalización de una llamada (docs/diseno-videollamadas.md §15.2), tal como
 * viaja dentro del ratchet en un paquete [MsgType.LLAMADA]:
 *
 *   version(1)=1 | subtipo(1) | id(16) | resto según el subtipo
 *     OFERTA     (quien llama)    marcas(1) | secreto(32) | ea(32) | onion(56)
 *     TIMBRE     (quien recibe)   sin más: ha llegado y está sonando
 *     RESPUESTA  (quien recibe)   marcas(1) | eb(32)
 *     RECHAZO    (quien recibe)   sin más
 *     OCUPADO    (quien recibe)   sin más: ya está en otra llamada
 *     COLGAR     (cualquiera)     motivo(1)
 *     CAMARA     (cualquiera)     encendida(1)
 *     AVISO      (cualquiera)     activa(1) | marca(8)
 *     CAPACIDADES (cualquiera)    mapa(8)
 *
 * [id] lo pone quien llama y lo repite todo lo demás: un mensaje de otra
 * llamada (o repetido) no se confunde con el de la vigente.
 *
 * `onion` son los 56 caracteres base32 del servicio onion **de esta llamada**
 * (§15.4), sin «.onion»: lo publica quien llama al marcar, con clave al azar,
 * y nunca es el de la identidad. `secreto` y los X25519 efímeros `ea`/`eb`
 * son la materia de la clave de la llamada (§15.3, [es.secureaudit.p2pmsg.llamada.CifradoLlamada]).
 *
 * La mayor carga, la OFERTA, son 2 + 16 + 1 + 32 + 32 + 56 = 139 B: cabe en el
 * bucket TEXT y en el cable no aparece ninguna forma nueva.
 *
 * AVISO es la disponibilidad por chat (docs/diseno-videollamadas.md,
 * «Disponibilidad por chat»): «acepto llamadas tuyas» o «ya no». `marca` son
 * los milisegundos del reloj de quien lo manda: el receptor se queda con el
 * más nuevo, así que un aviso retrasado no pisa a uno posterior. Un cliente
 * 2.27.x no conoce este subtipo: [decode] le da null y lo confirma y lo tira.
 *
 * CAPACIDADES (16) no es de ninguna llamada: es el mapa de 64 bits de
 * [Capacidades] (docs/diseno-llamadas-grupo-y-directos.md §13.2), que viaja
 * por aquí porque `AVISO` no se puede ampliar (su `decode` exige el tamaño
 * exacto) y porque un cliente anterior confirma y tira un subtipo que no
 * conoce. Solo se manda a quien ha enseñado `FLAG_CAPACIDADES` en un texto.
 * Los subtipos 9–15 quedan para la sala (§5.2). **No es un [Mensaje]** a
 * propósito: no le toca a `GestorLlamadas`, así que tiene su par
 * [encodeCapacidades]/[decodeCapacidades] y [decode] le sigue dando null,
 * como en la 2.31.
 *
 * [decode] **nunca lanza**: ante una carga que no cuadra devuelve null, y el
 * receptor la confirma y la ignora.
 */
object LlamadaPayload {

    const val VERSION: Byte = 1
    const val OFERTA: Byte = 1
    const val TIMBRE: Byte = 2
    const val RESPUESTA: Byte = 3
    const val RECHAZO: Byte = 4
    const val OCUPADO: Byte = 5
    const val COLGAR: Byte = 6
    const val CAMARA: Byte = 7
    const val AVISO: Byte = 8
    const val CAPACIDADES: Byte = 16

    const val ID_BYTES = 16
    const val SECRETO_BYTES = 32
    const val X25519_BYTES = 32
    const val ONION_CARACTERES = 56

    /** Marca de la oferta y la respuesta: la llamada lleva (o acepta) vídeo. */
    const val MARCA_VIDEO = 0x01

    /** Por qué se cuelga (solo informativo: la llamada se acaba igual). */
    const val MOTIVO_NORMAL: Byte = 0
    const val MOTIVO_SIN_AUDIO: Byte = 1
    const val MOTIVO_SIN_RESPUESTA: Byte = 2
    const val MOTIVO_ERROR: Byte = 3
    const val MOTIVO_CANCELADA: Byte = 4

    sealed class Mensaje {
        abstract val id: ByteArray
    }

    class Oferta(
        override val id: ByteArray,
        val conVideo: Boolean,
        val secreto: ByteArray,
        val ea: ByteArray,
        val onion: String,
    ) : Mensaje()

    class Timbre(override val id: ByteArray) : Mensaje()
    class Respuesta(override val id: ByteArray, val conVideo: Boolean, val eb: ByteArray) : Mensaje()
    class Rechazo(override val id: ByteArray) : Mensaje()
    class Ocupado(override val id: ByteArray) : Mensaje()
    class Colgar(override val id: ByteArray, val motivo: Byte) : Mensaje()
    class Camara(override val id: ByteArray, val encendida: Boolean) : Mensaje()

    /** [id] es el de la oferta a la que contesta, o uno al azar si no contesta a ninguna. */
    class Aviso(override val id: ByteArray, val activa: Boolean, val marcaMs: Long) : Mensaje()

    /** Los 56 caracteres de un onion v3, sin el sufijo. */
    fun onionValido(s: String): Boolean =
        s.length == ONION_CARACTERES && s.all { it in 'a'..'z' || it in '2'..'7' }

    fun encode(m: Mensaje): ByteArray {
        require(m.id.size == ID_BYTES) { "id de llamada inválido" }
        return when (m) {
            is Oferta -> {
                require(m.secreto.size == SECRETO_BYTES) { "secreto inválido" }
                require(m.ea.size == X25519_BYTES) { "clave efímera inválida" }
                require(onionValido(m.onion)) { "onion de llamada inválido" }
                cabecera(OFERTA, m.id, 1 + SECRETO_BYTES + X25519_BYTES + ONION_CARACTERES)
                    .put(if (m.conVideo) MARCA_VIDEO.toByte() else 0)
                    .put(m.secreto)
                    .put(m.ea)
                    .put(m.onion.encodeToByteArray())
                    .array()
            }
            is Timbre -> cabecera(TIMBRE, m.id, 0).array()
            is Respuesta -> {
                require(m.eb.size == X25519_BYTES) { "clave efímera inválida" }
                cabecera(RESPUESTA, m.id, 1 + X25519_BYTES)
                    .put(if (m.conVideo) MARCA_VIDEO.toByte() else 0)
                    .put(m.eb)
                    .array()
            }
            is Rechazo -> cabecera(RECHAZO, m.id, 0).array()
            is Ocupado -> cabecera(OCUPADO, m.id, 0).array()
            is Colgar -> cabecera(COLGAR, m.id, 1).put(m.motivo).array()
            is Camara -> cabecera(CAMARA, m.id, 1).put(if (m.encendida) 1 else 0).array()
            is Aviso -> {
                require(m.marcaMs > 0) { "marca de aviso inválida" }
                cabecera(AVISO, m.id, 1 + 8).put(if (m.activa) 1 else 0).putLong(m.marcaMs).array()
            }
        }
    }

    private fun cabecera(subtipo: Byte, id: ByteArray, resto: Int): EscritorBytes =
        EscritorBytes(2 + ID_BYTES + resto).put(VERSION).put(subtipo).put(id)

    fun decode(bytes: ByteArray): Mensaje? = runCatching {
        if (bytes.size < 2 + ID_BYTES || bytes[0] != VERSION) return null
        val l = LectorBytes(bytes, 0, bytes.size)
        l.get()
        val subtipo = l.get()
        val id = l.bytes(ID_BYTES)
        val m: Mensaje = when (subtipo) {
            OFERTA -> {
                val marcas = l.get().toInt() and 0xff
                val secreto = l.bytes(SECRETO_BYTES)
                val ea = l.bytes(X25519_BYTES)
                val onion = l.bytes(ONION_CARACTERES).decodeToString()
                if (!onionValido(onion)) return null
                Oferta(id, marcas and MARCA_VIDEO != 0, secreto, ea, onion)
            }
            TIMBRE -> Timbre(id)
            RESPUESTA -> {
                val marcas = l.get().toInt() and 0xff
                Respuesta(id, marcas and MARCA_VIDEO != 0, l.bytes(X25519_BYTES))
            }
            RECHAZO -> Rechazo(id)
            OCUPADO -> Ocupado(id)
            COLGAR -> Colgar(id, l.get())
            CAMARA -> {
                val v = l.get().toInt()
                if (v != 0 && v != 1) return null
                Camara(id, v == 1)
            }
            AVISO -> {
                val v = l.get().toInt()
                val marca = l.bytes(8).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xff) }
                if ((v != 0 && v != 1) || marca <= 0) return null
                Aviso(id, v == 1, marca)
            }
            else -> return null
        }
        if (l.hasRemaining()) return null
        m
    }.getOrNull()

    // ---------------- CAPACIDADES (docs/diseno-llamadas-grupo-y-directos.md §13.2) ----------------

    /** `version | CAPACIDADES | id(16) | mapa(8)`. [id] es uno al azar: no contesta a nada. */
    fun encodeCapacidades(id: ByteArray, mapa: Long): ByteArray {
        require(id.size == ID_BYTES) { "id inválido" }
        return cabecera(CAPACIDADES, id, 8).putLong(mapa).array()
    }

    /**
     * El mapa de [Capacidades] si [bytes] es un CAPACIDADES bien formado; null
     * si es otra cosa. Cualquier mapa vale: un bit que no se conoce se guarda
     * y se ignora. Nunca lanza.
     */
    fun decodeCapacidades(bytes: ByteArray): Long? {
        if (bytes.size != 2 + ID_BYTES + 8 || bytes[0] != VERSION || bytes[1] != CAPACIDADES) return null
        var mapa = 0L
        for (i in 2 + ID_BYTES until bytes.size) mapa = (mapa shl 8) or (bytes[i].toLong() and 0xff)
        return mapa
    }
}
