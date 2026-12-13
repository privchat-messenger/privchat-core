package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import kotlin.uuid.Uuid
import kotlin.uuid.ExperimentalUuidApi
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.aHex

/**
 * Capa de framing — port de framing.py. Usa kotlin.uuid.Uuid, estable en
 * Kotlin 2.4.0 (ver https://kotlinlang.org/docs/whatsnew24.html), en vez
 * de java.util.UUID: es la API idiomática ahora que ya no requiere opt-in,
 * y evita atarse a una clase específica de la plataforma JVM si en el
 * futuro se comparte este módulo con Kotlin Multiplatform.
 */

/**
 * 2 desde PrivChat 2.0 (docs/diseno-firmas-postcuanticas.md §4.4): el corte
 * limpio con 1.x, tambien dentro del ratchet. Un 2.0 y un 1.x nunca comparten
 * sesion —sus identidades son distintas—, asi que este byte no decide nada en
 * la practica; se sube para que el formato diga la verdad.
 */
const val PROTOCOL_VERSION: Byte = 2

/**
 * La version de paquete de 1.x. Solo la usa la despedida de la migracion
 * (docs/diseno-firmas-postcuanticas.md §6.1). Se queda mientras exista la
 * despedida, que se decidio conservar en la 2.1.
 */
const val PROTOCOL_VERSION_1X: Byte = 1

enum class MsgType(val value: Byte) {
    MESSAGE(0x01),
    ACK(0x02),
    DUMMY(0x03),
    ATTACHMENT_FRAGMENT(0x04),

    /**
     * Todo el trafico de grupos (mensajes y control) viaja bajo un unico tipo;
     * el detalle va en el subtipo de [Grupo], dentro del AEAD. Un cliente 1.x
     * que reciba esto lanza aqui NoSuchElementException, que muere en el
     * catch de onWire: descarta el sobre sin caerse y sin confirmar — la
     * degradacion que el diseño exige (docs/diseno-grupos.md §7).
     */
    GRUPO(0x05),

    /**
     * Foto de perfil (1.13.0, docs/diseno-foto-perfil.md): el cuerpo es un
     * [PerfilPayload]. Un cliente 1.x lo descarta sin confirmar, como el
     * GRUPO; por eso solo se manda a quien ha enseñado el bit
     * TextPayload.FLAG_PERFIL, y a un cliente viejo no le llega nunca.
     */
    PERFIL(0x06),

    /**
     * Lo que se dicen un teléfono y su propio Buzón por Tor
     * (docs/diseno-buzon.md §6): la misma sincronización que por la red de
     * casa. Solo va entre esos dos, que son siempre de la misma versión: a
     * ningún otro contacto le llega nunca.
     */
    BUZON(0x07),

    /**
     * Nota de voz Codec2 por la malla (docs/diseno-codec2-voip.md §2). El
     * cuerpo es un sobre `PCV2` (modo, duración y las tramas Codec2), y el
     * paquete va con el bucket [Buckets.EXACTO]: **sin relleno a cuanto**, al
     * tamaño real de la voz, para que la malla lo trocee sin inflarlo a 16 KB.
     * Por eso **solo viaja por la malla**: un tamaño que no es uno de los
     * cuatro cuantos sería una fuga de P2 por Tor (el enrutador lo impide,
     * `RoutingTransport`). Aditivo como GRUPO/PERFIL/BUZON: un cliente que no
     * lo conozca lanza aquí «tipo desconocido», que muere en el catch de
     * onWire y descarta el sobre sin caerse y sin confirmar; y, como la foto
     * de perfil, solo se envía a quien ha anunciado que lo entiende.
     */
    VOZ(0x08),

    /**
     * El paquete de prekeys vigente del remitente, dentro del ratchet
     * (2.24.0, C-4; docs/diseno-recuperacion-invisible.md §3.2). El cuerpo es
     * un [PaqueteClaves] de 4599 bytes (cuanto TEXT_LARGE): lo que firma una
     * invitación v5, verificado con la identidad que ya se tiene guardada del
     * contacto. Se confirma con ACK y no se pinta. Una versión que no lo
     * conoce lo confirma y lo tira (`PacketError` desde la auditoría 2026-09,
     * A-3): nunca cuenta como fallo de sesión.
     */
    CLAVES(0x09),

    /**
     * Enviar Monero a un contacto desde el chat (docs/diseno-monedero-monero.md
     * §6.1): el cuerpo es un [PagoPayload] (pedir dirección, dirección,
     * enviado, no disponible), dentro del ratchet y en el bucket TEXT, así que
     * en el cable es un texto más. Solo se manda a quien anunció
     * `TextPayload.FLAG_MONERO`: a un cliente que no lo conoce no le llega
     * nunca, y si le llegara lo confirmaría y lo tiraría como `CLAVES`.
     */
    PAGO(0x0A),

    /**
     * Señalización de una llamada de voz o vídeo (docs/diseno-videollamadas.md
     * §15.2): el cuerpo es un [LlamadaPayload] (oferta, timbre, respuesta,
     * rechazo, ocupado, colgar, cámara), dentro del ratchet y en el bucket
     * TEXT: en el cable es un texto más. La voz no va por aquí, sino por el
     * flujo cifrado con la clave que entrega la oferta (§15.3). Solo se manda
     * a quien anunció `TextPayload.FLAG_LLAMADAS`; si le llegara a un cliente
     * que no lo conoce, lo confirmaría y lo tiraría como `PAGO`.
     */
    LLAMADA(0x0B);

    companion object {
        // Un tipo que este cliente no conoce es un error de paquete previsto,
        // no un NoSuchElementException que nadie espera (auditoria 2026-09, A-3).
        fun fromByte(b: Byte): MsgType = entries.firstOrNull { it.value == b }
            ?: throw PacketError("Tipo de mensaje desconocido: $b")
    }
}

object Buckets {
    const val TEXT = 1 * 1024
    const val TEXT_LARGE = 16 * 1024
    const val ATTACHMENT_SMALL = 256 * 1024
    const val ATTACHMENT_FRAGMENT = 1024 * 1024

    val ORDER = listOf("TEXT", "TEXT_LARGE", "ATTACHMENT_SMALL", "ATTACHMENT_FRAGMENT")
    val SIZES = mapOf(
        "TEXT" to TEXT,
        "TEXT_LARGE" to TEXT_LARGE,
        "ATTACHMENT_SMALL" to ATTACHMENT_SMALL,
        "ATTACHMENT_FRAGMENT" to ATTACHMENT_FRAGMENT,
    )

    /**
     * El bucket «sin cuanto»: el sobre mide **exactamente** cabecera + carga,
     * sin relleno (docs/diseno-codec2-voip.md §2.2). Solo lo usa la nota de voz
     * por la malla ([MsgType.VOZ]), y **solo por la malla**, donde ya no hay
     * relleno y los tamaños se ven; por Tor sería una fuga de P2 y el enrutador
     * no lo deja salir. No está en [ORDER] ni en [SIZES] a propósito: no es un
     * cuanto, y `pickBucket` nunca lo elige.
     */
    const val EXACTO = "EXACTO"

    /**
     * El id del bucket exacto en el byte de la cabecera cifrada del ratchet.
     * 255 (0xFF), fuera del rango de índices de [ORDER] (0–3), así que un valor
     * de un cliente que no lo conozca no choca con un cuanto real. El formato
     * de la cabecera no cambia: ese byte ya era de 0 a 255.
     */
    const val EXACTO_ID = 255

    /** El id que va en la cabecera para [bucket]: índice en [ORDER], o [EXACTO_ID]. */
    fun idDe(bucket: String): Int = if (bucket == EXACTO) EXACTO_ID else ORDER.indexOf(bucket)

    /** El bucket que corresponde a un id de la cabecera, o null si no se conoce. */
    fun deId(id: Int): String? = if (id == EXACTO_ID) EXACTO else ORDER.getOrNull(id)
}

// version(1) + type(1) + msg_id(16) + fragment_index(2) + total_fragments(2) + payload_len(4)
const val HEADER_SIZE = 1 + 1 + 16 + 2 + 2 + 4

/**
 * Un paquete que no se puede leer. [msgId] va cuando la cabecera de framing
 * ya se habia leido (tipo desconocido, `payload_len` fuera del bucket): el
 * receptor puede confirmarlo para que el emisor deje de reintentar contra un
 * cliente que no lo va a entender nunca (auditoria 2026-09, M-1).
 */
class PacketError(message: String, val msgId: ByteArray? = null) : Exception(message)

fun pickBucket(payloadLen: Int): String {
    val needed = payloadLen + HEADER_SIZE
    for (name in Buckets.ORDER) {
        if (needed <= Buckets.SIZES.getValue(name)) return name
    }
    throw PacketError(
        "Payload de $payloadLen bytes excede el bucket máximo " +
            "(${Buckets.SIZES.getValue(Buckets.ORDER.last())} bytes) — debe fragmentarse antes"
    )
}

private fun ByteArray.toHexString(): String = aHex()

data class Packet(
    val msgType: MsgType,
    val msgId: ByteArray, // 16 bytes
    val fragmentIndex: Int,
    val totalFragments: Int,
    val payload: ByteArray,
    val bucket: String,
) {
    /**
     * Serializa header + payload + [remolque] + padding aleatorio hasta
     * completar el bucket. [version] solo lo cambia la despedida de la
     * migracion.
     *
     * El remolque (2.1.0, docs/diseno-ratchet-postcuantico.md §4.2) es el
     * material del ratchet post-cuantico y va **donde antes solo habia
     * relleno**: justo despues de la carga. Un cliente 2.0.x lee `len` bytes
     * de carga y no mira mas alla, asi que para el sigue siendo relleno; y el
     * bucket lo sigue decidiendo la carga, asi que ningun sobre cambia de
     * tamano.
     *
     * La [cola] de «En persona» (docs/diseno-sin-internet.md §6.5) va al
     * otro extremo del mismo hueco: los ultimos bytes del bucket. Tampoco
     * cambia ningun tamano.
     */
    fun toPlaintext(version: Byte = PROTOCOL_VERSION, remolque: ByteArray = ByteArray(0), cola: ByteArray = ByteArray(0)): ByteArray {
        val buf = EscritorBytes(HEADER_SIZE + payload.size)
        buf.put(version)
        buf.put(msgType.value)
        buf.put(msgId)
        buf.putShort(fragmentIndex.toShort())
        buf.putShort(totalFragments.toShort())
        buf.putInt(payload.size)
        buf.put(payload)
        val body = buf.array()
        // El bucket EXACTO no tiene tamaño fijo: el sobre mide justo lo que
        // ocupan la cabecera, la carga y lo que se le añada (remolque/cola).
        // Sin relleno. Solo la nota de voz por la malla lo usa (§2.2).
        val targetSize = if (bucket == Buckets.EXACTO) body.size + remolque.size + cola.size else Buckets.SIZES.getValue(bucket)
        if (body.size > targetSize) throw PacketError("El contenido no entra en el bucket seleccionado")
        if (body.size + remolque.size + cola.size > targetSize) throw PacketError("El remolque no entra en el hueco del bucket")
        val padding = CryptoPrimitives.randomBytes(targetSize - body.size - remolque.size - cola.size)
        return body + remolque + padding + cola
    }

    companion object {
        fun fromPlaintext(plaintext: ByteArray, bucket: String): Packet {
            val buf = LectorBytes(plaintext)
            val version = buf.get()
            if (version != PROTOCOL_VERSION) throw PacketError("Versión de protocolo no soportada: $version")
            val msgTypeByte = buf.get()
            val msgId = ByteArray(16).also { buf.get(it) }
            val fragIdx = buf.short.toInt() and 0xFFFF
            val totFrag = buf.short.toInt() and 0xFFFF
            val payloadLen = buf.int
            // Viene dentro del AEAD, asi que lo escribe un peer con sesion; aun
            // asi no se le cree: un negativo o un valor mayor que el bucket
            // reservaba hasta 1 GiB antes de fallar (auditoria 2026-09, A-3).
            if (payloadLen < 0 || payloadLen > buf.remaining()) {
                throw PacketError("payload_len de $payloadLen fuera del bucket", msgId)
            }
            val payload = ByteArray(payloadLen).also { buf.get(it) }
            val tipo = try {
                MsgType.fromByte(msgTypeByte)
            } catch (e: PacketError) {
                throw PacketError(e.message ?: "tipo desconocido", msgId)
            }
            return Packet(tipo, msgId, fragIdx, totFrag, payload, bucket)
        }

        /**
         * El hueco entre la carga y el final del bucket, donde vive el
         * remolque del ratchet post-cuantico (o relleno aleatorio, si el
         * paquete es de un 2.0.x). Vacio si la cabecera no cuadra: quien lo
         * pide ya ha leido el paquete con [fromPlaintext], asi que esto no
         * es un error que haya que lanzar dos veces.
         */
        fun restoTrasLaCarga(plaintext: ByteArray): ByteArray {
            if (plaintext.size < HEADER_SIZE) return ByteArray(0)
            val payloadLen = LectorBytes(plaintext, HEADER_SIZE - 4, 4).int
            val desde = HEADER_SIZE + payloadLen
            if (payloadLen < 0 || desde > plaintext.size) return ByteArray(0)
            return plaintext.copyOfRange(desde, plaintext.size)
        }

        @OptIn(ExperimentalUuidApi::class)
        fun newMessage(payload: ByteArray, msgType: MsgType = MsgType.MESSAGE): Packet {
            val bucket = pickBucket(payload.size)
            return Packet(msgType, Uuid.random().toByteArray(), 0, 0, payload, bucket)
        }

        /**
         * Una nota de voz Codec2 para la malla (docs/diseno-codec2-voip.md §2):
         * tipo [MsgType.VOZ], bucket [Buckets.EXACTO] (sin relleno), un solo
         * sobre. El cuerpo es el `PCV2` (ver `VozMalla`). Va **solo por la
         * malla**: el enrutador no lo deja salir por Tor (fuga de P2).
         */
        @OptIn(ExperimentalUuidApi::class)
        fun voz(payload: ByteArray, msgId: ByteArray? = null): Packet =
            Packet(MsgType.VOZ, msgId ?: Uuid.random().toByteArray(), 0, 1, payload, Buckets.EXACTO)

        /**
         * El ack usa el msg_id original como payload. Si confirma un
         * fragmento (varios fragmentos comparten msg_id por diseño), el
         * fragment_index se añade al payload -- si no, todos los acks de
         * un mismo adjunto serían indistinguibles entre sí.
         */
        @OptIn(ExperimentalUuidApi::class)
        fun newAck(originalMsgId: ByteArray, fragmentIndex: Int? = null): Packet {
            val payload = if (fragmentIndex != null) {
                val buf = EscritorBytes(18)
                buf.put(originalMsgId)
                buf.putShort(fragmentIndex.toShort())
                buf.array()
            } else {
                originalMsgId
            }
            return Packet(MsgType.ACK, Uuid.random().toByteArray(), 0, 0, payload, "TEXT")
        }

        /** Inverso de newAck: devuelve storage_id listo para storage.markAcked(). */
        fun parseAckPayload(payload: ByteArray): String {
            return when (payload.size) {
                16 -> payload.toHexString()
                18 -> {
                    val msgId = payload.copyOfRange(0, 16)
                    val fragIdx = ((payload[16].toInt() and 0xFF) shl 8) or (payload[17].toInt() and 0xFF)
                    "${msgId.toHexString()}-$fragIdx"
                }
                else -> throw PacketError("Payload de ack con longitud inesperada: ${payload.size}")
            }
        }

        /**
         * Paquete de relleno. El bucket NO se elige de forma uniforme: el
         * documento de diseño (§6.2) pide que los dummies se distribuyan
         * "con proporciones similares al trafico real", y el trafico real es
         * casi todo texto corto. Repartirlos uniforme haria justo lo
         * contrario de lo que se busca: un observador veria muchos mas
         * paquetes de 1 MB cuando NO hay adjuntos que cuando los hay.
         */
        @OptIn(ExperimentalUuidApi::class)
        fun newDummy(bucket: String = weightedRandomBucket()): Packet {
            val maxPayload = Buckets.SIZES.getValue(bucket) - HEADER_SIZE
            // Lo que decide el tamano y la forma del relleno lo ve la red: va
            // con un generador criptografico (auditoria 2026-09, B-4).
            val fakeLen = CryptoPrimitives.randomInt(maxPayload + 1)
            return Packet(MsgType.DUMMY, Uuid.random().toByteArray(), 0, 0, CryptoPrimitives.randomBytes(fakeLen), bucket)
        }

        private fun weightedRandomBucket(): String {
            val roll = CryptoPrimitives.randomInt(100) + 1
            return when {
                roll <= 80 -> "TEXT"
                roll <= 95 -> "TEXT_LARGE"
                roll <= 99 -> "ATTACHMENT_SMALL"
                else -> "ATTACHMENT_FRAGMENT"
            }
        }
    }
}

/**
 * Corta un adjunto grande en fragmentos del bucket ATTACHMENT_FRAGMENT (1MB).
 * Todos comparten el mismo msg_id; el receptor reensambla por
 * (msg_id, fragment_index) hasta completar total_fragments.
 */
@OptIn(ExperimentalUuidApi::class)
fun fragmentAttachment(data: ByteArray, msgId: ByteArray? = null): List<Packet> {
    val id = msgId ?: Uuid.random().toByteArray()
    val maxPayload = Buckets.ATTACHMENT_FRAGMENT - HEADER_SIZE
    val chunks = if (data.isEmpty()) {
        listOf(ByteArray(0))
    } else {
        val result = mutableListOf<ByteArray>()
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + maxPayload, data.size)
            result.add(data.copyOfRange(offset, end))
            offset = end
        }
        result
    }
    val total = chunks.size
    return chunks.mapIndexed { idx, chunk ->
        Packet(MsgType.ATTACHMENT_FRAGMENT, id, idx, total, chunk, "ATTACHMENT_FRAGMENT")
    }
}

fun wireSize(bucket: String): Int = Buckets.SIZES.getValue(bucket) + 12 + 16 // + nonce(12) + tag(16) del AEAD

/** Carga maxima (payload) que cabe en [bucket] junto a la cabecera del paquete. */
fun capacidadBucket(bucket: String): Int = Buckets.SIZES.getValue(bucket) - HEADER_SIZE

/**
 * Un adjunto que cabe entero en UN paquete, en el bucket MINIMO que lo
 * contenga (docs/diseno-videollamadas.md §7.3).
 *
 * Mismo tipo, mismo indice (0) y mismo total (1) que devolveria
 * [fragmentAttachment] para un adjunto de un solo trozo; lo unico distinto es
 * el bucket: el minimo que lo contenga, en vez del FRAGMENT fijo de 1 MB. El
 * receptor reensambla por (indice, total) y recupera el bucket de la cabecera
 * cifrada del ratchet, asi que un cliente 1.x lo acepta tal cual: en el cable
 * no hay nada nuevo, solo un cuanto mas pequeño.
 *
 * Nacio para las notas de voz cortas: 8 s de Opus pesan ~13 KB, y viajar
 * en el cuanto de 16 KB —el que emite el 15 % del relleno— en vez de en el de
 * 1 MB —el 1 %— es la diferencia entre parecerse al trafico de fondo o
 * destacar sobre el. Quien llama comprueba antes con [capacidadBucket] que la
 * carga cabe en TEXT_LARGE; si no, [fragmentAttachment] es el camino de
 * siempre.
 */
@OptIn(ExperimentalUuidApi::class)
fun singleFragmentAttachment(data: ByteArray, msgId: ByteArray? = null): Packet =
    Packet(
        MsgType.ATTACHMENT_FRAGMENT,
        msgId ?: Uuid.random().toByteArray(),
        0,
        1,
        data,
        pickBucket(data.size),
    )

