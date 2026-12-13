package es.secureaudit.p2pmsg.protocol
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.LectorBytes


/**
 * Un adjunto viaja como un solo objeto lógico —nombre y contenido— que
 * después se corta en fragmentos del bucket de 1 MB (§7 del documento).
 *
 *   name_len(2) | name(UTF-8) | content
 *
 * El nombre va DENTRO de lo que se cifra, no en la cabecera del sobre: es
 * metadato del usuario y no debe ser legible por el transporte.
 *
 * **v2 (1.12.1): el pie de una foto.** Va al final, como cola del contenido:
 *
 *   name_len(2) | name | content | pie(UTF-8) | pie_len(2) | "PCPIE" | 0x01
 *
 * Se eligió una cola y no una cabecera nueva por la interoperabilidad: un
 * cliente anterior a la 1.12.1 no sabe de pies y toma todo lo que sigue al
 * nombre como contenido. Con la cola, ese cliente sigue viendo la foto
 * —un decodificador JPEG para en el marcador de fin y no mira lo que hay
 * detrás; es lo mismo que hacen las «fotos con movimiento» de Samsung, que
 * pegan un MP4 tras el JPEG— y solo se pierde el pie. Con un formato nuevo
 * por delante habría dejado de ver la foto. Por eso mismo el pie **solo se
 * pone en JPEG**: en un Ogg, un MP4 o un ZIP unos bytes de más al final
 * pueden romper la lectura en un cliente viejo; la interfaz solo lo ofrece
 * para fotos y el motor no lo comprueba (no sabe de formatos).
 *
 * Al decodificar, una cola que no cuadra (sin marca, o pie_len mayor que lo
 * que hay) se ignora y todo queda como contenido: nunca se lanza por el pie.
 *
 * **Cola v2 (1.16.0): la foto de un solo uso.** Un byte de banderas delante
 * de la marca, y versión 0x02:
 *
 *   ... | content | pie | pie_len(2) | flags(1) | "PCPIE" | 0x02
 *
 * Solo se emite cuando hace falta una bandera; una foto normal, con o sin
 * pie, sale byte a byte como en la 1.15.0. Un cliente anterior, ante la
 * v2, no ve el 0x01 y toma todo como contenido: vería la foto **y se la
 * quedaría**, así que la v2 nunca se manda a quien no ha enseñado el bit
 * `FLAG_UNAVEZ` de `TextPayload` (docs/diseno-foto-un-solo-uso.md §1-2).
 *
 * **Cola v3 (2.9.0): la historia del perfil** (docs/diseno-reels.md §4.1).
 * El bloque de [ReelBloque] (34 bytes) delante de las banderas, y version
 * 0x03:
 *
 *   ... | content | pie | pie_len(2) | reel(34) | flags(1) | "PCPIE" | 0x03
 *
 * Solo se emite cuando el adjunto es un clip de historia. Un cliente
 * anterior (≤ 2.8.4) no ve el 0x01 ni el 0x02 y toma todo como contenido:
 * un MP4 con 46 bytes de cola que puede no abrir. Por eso la v3 **nunca se
 * manda a quien no ha enseñado `FLAG_REELS`** en un texto: a un cliente
 * viejo una historia no le llega, que es la degradacion mas limpia.
 */
object AttachmentPayload {

    private val MARCA = "PCPIE".encodeToByteArray()
    private const val VERSION_PIE: Byte = 0x01
    private const val VERSION_COLA_2: Byte = 0x02
    private const val VERSION_COLA_3: Byte = 0x03

    /** Bandera de la cola v2: la foto se abre una vez y se borra. */
    private const val FLAG_UNA_VEZ = 0x01

    /** Bandera de la cola v3: el adjunto es un clip de historia (lleva [ReelBloque]). */
    private const val FLAG_REEL = 0x02

    /** Bytes de la cola fija: pie_len(2) + marca(5) + versión(1). */
    private val COLA_FIJA = 2 + MARCA.size + 1

    /** Cola v2: pie_len(2) + flags(1) + marca(5) + versión(1). */
    private val COLA_FIJA_2 = 2 + 1 + MARCA.size + 1

    /** Cola v3: pie_len(2) + reel(34) + flags(1) + marca(5) + versión(1). */
    private val COLA_FIJA_3 = 2 + ReelBloque.BYTES + 1 + MARCA.size + 1

    /** Tope del pie en bytes UTF-8; la interfaz corta antes, en caracteres. */
    const val PIE_MAX_BYTES = 4096

    fun encode(name: String, content: ByteArray, pie: String = "", unaVez: Boolean = false, reel: ReelBloque? = null): ByteArray =
        cabecera(name) + content + cola(pie, unaVez, reel)

    /** `name_len(2) | name`: lo que va delante del contenido. */
    fun cabecera(name: String): ByteArray {
        val nameBytes = name.encodeToByteArray()
        require(nameBytes.size <= 0xFFFF) { "Nombre de adjunto demasiado largo" }
        return EscritorBytes(2 + nameBytes.size).putShort(nameBytes.size.toShort()).put(nameBytes).array()
    }

    /** La cola (v1 con pie, v2 con bandera, v3 con historia) o nada, segun haga falta. */
    fun cola(pie: String = "", unaVez: Boolean = false, reel: ReelBloque? = null): ByteArray {
        val pieBytes = pie.encodeToByteArray()
        require(pieBytes.size <= PIE_MAX_BYTES) { "Pie demasiado largo" }
        return when {
            reel != null -> {
                // Cola v3 solo para una historia: el bloque y la bandera REEL.
                // Una historia nunca es de un solo uso (caduca sola).
                val buf = EscritorBytes(pieBytes.size + COLA_FIJA_3)
                buf.put(pieBytes).putShort(pieBytes.size.toShort()).put(reel.encode())
                    .put(FLAG_REEL.toByte()).put(MARCA).put(VERSION_COLA_3)
                buf.array()
            }
            unaVez -> {
                // Cola v2 solo cuando hay una bandera que poner (§1 del diseño).
                val buf = EscritorBytes(pieBytes.size + COLA_FIJA_2)
                buf.put(pieBytes).putShort(pieBytes.size.toShort()).put(FLAG_UNA_VEZ.toByte()).put(MARCA).put(VERSION_COLA_2)
                buf.array()
            }
            pieBytes.isEmpty() -> ByteArray(0)
            else -> {
                val buf = EscritorBytes(pieBytes.size + COLA_FIJA)
                buf.put(pieBytes).putShort(pieBytes.size.toShort()).put(MARCA).put(VERSION_PIE)
                buf.array()
            }
        }
    }

    /** La cabecera leida: el nombre y cuantos bytes ocupa; null si esta truncada. */
    data class Cabecera(val name: String, val bytes: Int)

    fun leerCabecera(bytes: ByteArray): Cabecera? {
        if (bytes.size < 2) return null
        val nameLength = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
        if (bytes.size < 2 + nameLength) return null
        return Cabecera(bytes.decodeToString(2, 2 + nameLength), 2 + nameLength)
    }

    /**
     * La cola leida del final de un payload (o de sus ultimos bytes, con al
     * menos PIE_MAX_BYTES + COLA_FIJA_2 de ventana): cuantos bytes ocupa (0 si
     * no hay), el pie y la bandera. Nunca lanza: lo que no cuadra es contenido.
     */
    data class Cola(val bytes: Int, val pie: String, val unaVez: Boolean, val reel: ReelBloque? = null)

    fun leerCola(resto: ByteArray): Cola {
        val s = separarPie(resto)
        return Cola(resto.size - s.contenido.size, s.pie, s.unaVez, s.reel)
    }

    /** Ventana de bytes finales que basta para leer cualquier cola (la v3 es la mas larga). */
    const val VENTANA_COLA = PIE_MAX_BYTES + 64

    data class Decoded(
        val name: String,
        val content: ByteArray,
        val pie: String = "",
        /** Cola v2 con la bandera: se abre una vez y se borra (1.16.0). */
        val unaVez: Boolean = false,
        /** Cola v3: el adjunto es un clip de historia (2.9.0). */
        val reel: ReelBloque? = null,
    )

    fun decode(bytes: ByteArray): Decoded {
        try {
            val buf = LectorBytes(bytes)
            val nameLength = buf.short.toInt() and 0xFFFF
            if (buf.remaining() < nameLength) throw PacketError("Adjunto truncado en el nombre")
            val name = ByteArray(nameLength).also { buf.get(it) }
            val resto = ByteArray(buf.remaining()).also { buf.get(it) }
            val s = separarPie(resto)
            return Decoded(name.decodeToString(), s.contenido, s.pie, s.unaVez, s.reel)
        } catch (e: FaltanBytes) {
            throw PacketError("Adjunto truncado")
        }
    }

    private class Separado(val contenido: ByteArray, val pie: String, val unaVez: Boolean, val reel: ReelBloque?)

    /** Separa la cola (v1, v2 o v3) si está y cuadra; si no, todo es contenido. */
    private fun separarPie(resto: ByteArray): Separado {
        val n = resto.size
        val sinCola = Separado(resto, "", false, null)
        if (n < COLA_FIJA) return sinCola
        val version = resto[n - 1]
        if (version != VERSION_PIE && version != VERSION_COLA_2 && version != VERSION_COLA_3) return sinCola
        for (i in MARCA.indices) {
            if (resto[n - 1 - MARCA.size + i] != MARCA[i]) return sinCola
        }
        val fija = when (version) {
            VERSION_COLA_3 -> COLA_FIJA_3
            VERSION_COLA_2 -> COLA_FIJA_2
            else -> COLA_FIJA
        }
        if (n < fija) return sinCola
        val pieLen = ((resto[n - fija].toInt() and 0xFF) shl 8) or (resto[n - fija + 1].toInt() and 0xFF)
        if (pieLen > PIE_MAX_BYTES || pieLen > n - fija) return sinCola
        val flags = if (version == VERSION_PIE) 0 else resto[n - 2 - MARCA.size].toInt() and 0xFF
        val unaVez = version == VERSION_COLA_2 && (flags and FLAG_UNA_VEZ) != 0
        var reel: ReelBloque? = null
        if (version == VERSION_COLA_3) {
            // Una v3 sin la bandera o con un bloque que no cuadra no es una
            // historia: se trata como contenido, que es lo que no rompe nada.
            if (flags and FLAG_REEL == 0) return sinCola
            val inicioBloque = n - 2 - MARCA.size - ReelBloque.BYTES
            reel = ReelBloque.decode(resto.copyOfRange(inicioBloque, inicioBloque + ReelBloque.BYTES)) ?: return sinCola
        }
        val finContenido = n - fija - pieLen
        val pie = resto.decodeToString(finContenido, finContenido + pieLen)
        return Separado(resto.copyOf(finContenido), pie, unaVez, reel)
    }
}

/**
 * Reensambla los fragmentos de un adjunto.
 *
 * Cada fragmento ya viene autenticado individualmente por el AEAD del
 * ratchet, y `msg_id` / `fragment_index` / `total_fragments` viajan dentro
 * de ese AEAD: un fragmento manipulado, reordenado o colado desde otro
 * adjunto no llega hasta aquí.
 *
 * Desviación consciente respecto al §7.1 del documento, que propone cifrar
 * el adjunto entero como un objeto y validar el tag sobre el resultado
 * reensamblado: se sigue el PoC de referencia (retry_queue.py), donde cada
 * fragmento es una fila independiente de la cola con su propio ciclo de ack.
 * Eso permite reintentar solo el fragmento que falló —lo que el propio §7.5
 * exige— en vez de retransmitir el adjunto completo.
 */
fun reassembleAttachment(fragments: List<Pair<Int, ByteArray>>, totalFragments: Int): ByteArray? {
    if (fragments.size < totalFragments) return null
    val byIndex = fragments.toMap()
    val ordered = (0 until totalFragments).map { byIndex[it] ?: return null }
    val size = ordered.sumOf { it.size }
    val out = ByteArray(size)
    var offset = 0
    for (chunk in ordered) {
        chunk.copyInto(out, offset)
        offset += chunk.size
    }
    return out
}
