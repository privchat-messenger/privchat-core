package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes

/**
 * El cuerpo de una nota de voz Codec2 por la malla
 * (docs/diseno-codec2-voip.md §2.3). Va como carga de un paquete
 * [MsgType.VOZ] con bucket [Buckets.EXACTO], así que **no lleva relleno**: solo
 * estos bytes.
 *
 *   "PCV2"(4) | modo(1) | duración_ms(2) | tramas Codec2…
 *
 * - `modo`: [MODO_1300] (por defecto) o [MODO_1200]. Son los que trae el puerto
 *   Rust `codec2` bajo MIT; no hay 700C (docs/diseno-codec2-voip.md §7).
 * - `duración_ms`: para pintar la burbuja sin descodificar. Hasta 65 s caben en
 *   dos bytes; el tope de la nota es 30 s (decisión del usuario, 14-10).
 * - las tramas son lo que devuelve el códec nativo: 7 bytes por trama de 40 ms
 *   en 1300, 6 en 1200.
 *
 * El códec en sí vive en el módulo nativo `privchat_codec2` y lo llama cada
 * plataforma (como Opus: MediaCodec en Android, Concentus en el PC,
 * AVFoundation en iOS). Aquí solo se arma y se lee el sobre; `:nucleo` no toca
 * audio.
 */
object VozMalla {

    private val MAGIA = "PCV2".encodeToByteArray()
    const val MODO_1300: Int = 0
    const val MODO_1200: Int = 1

    /** Cabecera fija: marca(4) + modo(1) + duración_ms(2). */
    const val CABECERA = 4 + 1 + 2

    /** El tope de la nota, en milisegundos (30 s, decisión del usuario). */
    const val MAX_MS = 30_000

    data class Nota(val modo: Int, val duracionMs: Int, val tramas: ByteArray)

    /** Arma el cuerpo PCV2 a partir del modo, la duración y las tramas Codec2. */
    fun encode(modo: Int, duracionMs: Int, tramas: ByteArray): ByteArray {
        require(modo == MODO_1300 || modo == MODO_1200) { "modo de voz desconocido: $modo" }
        require(duracionMs in 0..0xFFFF) { "duración fuera de rango: $duracionMs" }
        return EscritorBytes(CABECERA + tramas.size)
            .put(MAGIA)
            .put(modo.toByte())
            .putShort(duracionMs.toShort())
            .put(tramas)
            .array()
    }

    /**
     * Lee un cuerpo PCV2. Devuelve null si no empieza por la marca o es más
     * corto que la cabecera: nunca lanza, para que un cuerpo raro se trate como
     * «no es una nota de voz» y no tumbe la recepción.
     */
    fun decode(payload: ByteArray): Nota? {
        if (payload.size < CABECERA) return null
        for (i in MAGIA.indices) if (payload[i] != MAGIA[i]) return null
        val modo = payload[4].toInt() and 0xFF
        if (modo != MODO_1300 && modo != MODO_1200) return null
        val duracionMs = ((payload[5].toInt() and 0xFF) shl 8) or (payload[6].toInt() and 0xFF)
        val tramas = payload.copyOfRange(CABECERA, payload.size)
        return Nota(modo, duracionMs, tramas)
    }

    /** El nombre de fichero con el que se guarda la nota recibida, como las Opus. */
    fun nombre(marca: String): String = "nota-voz-$marca.c2"

    /** Si un nombre de adjunto es una nota de voz Codec2 (recibida por la malla). */
    fun esNotaCodec2(nombre: String): Boolean =
        nombre.startsWith("nota-voz-") && nombre.endsWith(".c2")
}
