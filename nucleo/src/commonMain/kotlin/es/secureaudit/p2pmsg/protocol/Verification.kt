package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.PublicIdentity
import es.secureaudit.p2pmsg.comun.Base64Url
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante

/**
 * Código de verificación: el compromiso de las claves públicas de identidad
 * de un peer, para compararlo fuera de banda.
 *
 * Cierra el agujero que dejaba la invitación. Quien escanea una invitación sabe
 * exactamente a quién añade, porque el ancla le ha llegado por la cámara y no
 * por la red. El escaneado, en cambio, solo sabe que le escribe *alguien que
 * usó la invitación que le dio a Ana*: si un atacante interceptara ese código
 * antes de llegar a Ana, quedaría en medio de la conversación sin que el
 * escaneado tuviera forma de notarlo. Con un segundo escaneo en sentido
 * contrario, ambos han visto las claves del otro por un canal que la red no
 * toca, y la suplantación exigiría estar delante de los dos móviles a la vez.
 *
 * Es lo mismo que comparar la huella a voz, pero sin equivocarse leyendo
 * treinta dígitos ni dar por bueno un "sí, coincide" a medio mirar.
 *
 *   "PCV"(3) | version(1)=2 | id_hash(32)
 *
 * **Version 2 (PrivChat 2.0)**: viaja el hash de las **tres** claves
 * (`PublicIdentity.idHash`) y no las claves. La v1 llevaba Ed25519 y X25519
 * enteras para que nadie pudiera conservar la Ed25519 —de la que salía el
 * peer_id— y sustituir la X25519. Ahora el hash cubre las tres, incluida la
 * ML-DSA, así que comparar 32 bytes es comparar las claves. Y el código cabe
 * en un QR minúsculo.
 *
 * No lleva nada secreto. Tampoco lleva nombre ni dirección: quién es lo decide
 * la conversación desde la que se abre la verificación, no el propio código,
 * para que nadie pueda hacerse pasar por otro contacto con solo cambiar la
 * etiqueta.
 */
object Verification {

    private val MAGIC = "PCV".encodeToByteArray()
    private const val VERSION: Byte = 2
    private const val HASH_BYTES = 32

    class InvalidCode(message: String, cause: Throwable? = null) : Exception(message, cause)

    fun encode(identity: PublicIdentity): String = encodeHash(identity.idHash)

    fun encodeHash(idHash: ByteArray): String {
        require(idHash.size == HASH_BYTES) { "id_hash de ${idHash.size} bytes" }
        val buf = EscritorBytes(MAGIC.size + 1 + HASH_BYTES)
        buf.put(MAGIC)
        buf.put(VERSION)
        buf.put(idHash)
        return Base64Url.codificar(buf.array())
    }

    /** El id_hash que trae el código. El peer_id sale de él ([PublicIdentity.peerIdDeHash]). */
    fun decode(text: String): ByteArray {
        val raw = try {
            Base64Url.descodificar(text.trim())
        } catch (e: Exception) {
            throw InvalidCode("El texto no es un código de verificación", e)
        }

        // Se distingue de una invitación a propósito: si alguien escanea el QR
        // que no toca, el mensaje tiene que decirle cuál ha escaneado.
        if (raw.size >= 3 && raw[0] == 'P'.code.toByte() && raw[1] == 'C'.code.toByte() &&
            (raw[2] == 'I'.code.toByte() || raw[2] == 'K'.code.toByte())
        ) {
            throw InvalidCode("Eso es una invitación, no un código de verificación")
        }

        if (raw.size < MAGIC.size + 1) throw InvalidCode("El código de verificación está incompleto")
        val buf = LectorBytes(raw)
        val magic = ByteArray(MAGIC.size).also { buf.get(it) }
        if (!magic.contentEquals(MAGIC)) {
            throw InvalidCode("Eso no es un código de verificación de PrivChat")
        }
        val version = buf.get()
        if (version == 1.toByte()) {
            throw InvalidCode("Código de verificación de PrivChat 1.x: esa identidad ya no vale")
        }
        if (version != VERSION) {
            throw InvalidCode("Versión de código de verificación no soportada: $version")
        }
        if (raw.size != MAGIC.size + 1 + HASH_BYTES) {
            throw InvalidCode("El código de verificación está incompleto")
        }
        return ByteArray(HASH_BYTES).also { buf.get(it) }
    }

    /**
     * true si el codigo escaneado es exactamente la identidad que la app tiene
     * guardada para ese contacto, es decir, la que esta usando de verdad para
     * cifrar. Comparacion en tiempo constante, aunque nada de esto es secreto.
     *
     * Que hacer cuando no coincide no se decide aqui: hace falta la lista de
     * contactos para saber si es que el usuario ha escaneado a otra persona o
     * si de verdad hay alguien en medio. Eso vive en la capa de chat.
     */
    fun coincide(esperado: PublicIdentity, escaneadoIdHash: ByteArray): Boolean =
        igualesTiempoConstante(esperado.idHash, escaneadoIdHash)
}
