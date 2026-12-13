package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.aHex

/**
 * Las historias del perfil (2.9.0, docs/diseno-reels.md): un clip de video
 * corto que el autor publica a sus contactos, que se encadena con los
 * siguientes del mismo dia y que caduca a las 24 h.
 *
 * En el cable NO hay nada nuevo: un clip es el adjunto de siempre, en un
 * fragmento de 1 MB, con la **cola v3** de [AttachmentPayload], que lleva
 * este bloque de 34 bytes delante de las banderas:
 *
 *   reel_id(16) | indice(2) | publicado_en(8) | caduca_en(8)
 *
 * - `reel_id` agrupa los clips de una cadena; nace con el primero del dia.
 * - `indice` ordena los clips dentro de la cadena, desde 0. No hay total:
 *   la cadena esta abierta mientras el autor pueda añadir.
 * - `publicado_en` y `caduca_en` son epoch en ms, reloj del autor. Van
 *   explicitos para que el receptor no dependa de una constante y para que
 *   un clip añadido mas tarde caduque mas tarde (cada clip tiene su hora).
 *
 * Los limites viven en [Reels] y son los tres numeros que diferencian una
 * historia de un videomensaje (§3.3 del diseño): 15 s, 480 kbit/s y un
 * fichero que cabe en UN fragmento, garantizado por la grabadora.
 */
data class ReelBloque(
    /** 32 hex: 16 bytes aleatorios que agrupan la cadena. */
    val reelId: String,
    val indice: Int,
    val publicadoEn: Long,
    val caducaEn: Long,
) {
    init {
        require(reelId.length == 32) { "reel_id de 16 bytes" }
        require(indice in 0..0xFFFF) { "indice fuera de rango" }
    }

    fun encode(): ByteArray = EscritorBytes(BYTES)
        .put(hexABytes(reelId))
        .putShort(indice.toShort())
        .putLong(publicadoEn)
        .putLong(caducaEn)
        .array()

    companion object {
        const val BYTES = 16 + 2 + 8 + 8

        private fun hexABytes(hex: String): ByteArray =
            ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

        /** null si no mide lo que tiene que medir. Nunca lanza. */
        fun decode(bytes: ByteArray): ReelBloque? {
            if (bytes.size != BYTES) return null
            val buf = LectorBytes(bytes)
            val id = ByteArray(16).also { buf.get(it) }.aHex()
            val indice = buf.short.toInt() and 0xFFFF
            val publicado = buf.long
            val caduca = buf.long
            return ReelBloque(id, indice, publicado, caduca)
        }
    }
}

/** Los topes de una historia (docs/diseno-reels.md §4.3). */
object Reels {
    /** Duracion maxima de un clip: lo que dura una historia en cualquier app. */
    const val DURACION_MS = 15_000L

    /** Bitrate de video pedido al codificador; el audio va aparte. */
    const val BITRATE_VIDEO = 480_000

    /**
     * Tope de bytes del fichero: un clip = **un fragmento** del bucket de
     * 1 MB (1 048 576) con margen para el nombre, el pie y las cabeceras. La
     * grabadora corta aqui con la salida valida, asi que en el cable un clip
     * mide siempre lo mismo venga de donde venga.
     */
    const val LIMITE_BYTES = 1_000_000L

    /** Clips por cadena: cuatro hacen el minuto del videomensaje. */
    const val MAX_CLIPS = 4

    /** Lo que vive un clip desde que se publica, en el autor y en cada contacto. */
    const val VIDA_MS = 24L * 60 * 60 * 1000

    /**
     * Un clip que llega con `caduca_en` a mas de esto del reloj local se
     * acepta pero caduca a las 24 h de recibirlo: un reloj mal puesto en el
     * autor no puede hacer que una historia viva una semana en mi movil.
     */
    const val TOLERANCIA_RELOJ_MS = 60L * 60 * 1000

    /** Indice mas alto que el receptor acepta; mas que esto se descarta. */
    const val INDICE_MAX = 15

    /** Bytes de un clip en el cable: el bucket entero mas el sobre. */
    const val BYTES_EN_CABLE = 1_048_576L + 200
}
