package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * Las claves y los sellos de «En persona» (docs/diseno-sin-internet.md §6).
 *
 * Dos contactos necesitan reconocerse por radio o por la red local sin
 * decirle a nadie quiénes son, y necesitan un secreto común **sin
 * intercambiar nada**: si hubiera que intercambiarlo, sería un cambio de
 * cable. Lo hay: cada uno tiene su X25519 de identidad privada y la pública
 * del otro (viaja en la invitación). De ese acuerdo sale [claveDelPar], y de
 * ella todo lo demás: el sello que se anuncia, la clave del enlace y la del
 * paquete.
 *
 * La rebaja, dicha entera en el diseño (§6.1): esta clave no es
 * post-cuántica ni tiene secreto hacia delante. Lo que protege es un
 * metadato de encuentro físico, no contenido. Desde la fase 2 (§6.5) se
 * renueva: [claveDelParV2] sale de una semilla aleatoria que viaja dentro
 * del ratchet y se cambia cada día, y la de identidad solo queda para quien
 * todavía no la tiene.
 *
 * El sello (§6.2) son 16 bytes derivados de la clave y del periodo de diez
 * minutos. Un escáner ve bytes aleatorios que cambian cada periodo desde
 * una dirección aleatoria: no sabe de quién son, no puede seguir a la
 * persona al periodo siguiente y no puede enlazarlos con ningún onion. Se
 * aceptan el periodo anterior, el actual y el siguiente, como el BTP de
 * Briar, para tolerar relojes con hasta diez minutos de diferencia sin
 * reloj de red, que es justo el caso sin internet.
 */
object Cerca {
    /** Diez minutos. */
    const val PERIODO_MS = 10 * 60 * 1000L
    const val SELLO_BYTES = 16
    const val VERSION: Byte = 1

    private val INFO_CLAVE = "privchat-cerca-v1".encodeToByteArray()
    private val INFO_SELLO = "privchat-cerca-sello-v1".encodeToByteArray()
    private val INFO_INVITACION = "privchat-cerca-invitacion-v1".encodeToByteArray()
    private val INFO_ENLACE = "privchat-cerca-enlace-v1".encodeToByteArray()
    private val INFO_PAQUETE = "privchat-paquete-v1".encodeToByteArray()
    private val INFO_CLAVE_V2 = "privchat-cerca-v2".encodeToByteArray()
    private val SIN_SAL = ByteArray(0)

    /**
     * El secreto del par: `HKDF(X25519(mi_identidad, identidad_del_contacto),
     * "privchat-cerca-v1" ‖ min(peer) ‖ max(peer))`. Los dos calculan lo
     * mismo; no se guarda, se deriva al encender el modo.
     */
    fun claveDelPar(
        miPrivada: ClavePrivadaX25519,
        suPublica: ByteArray,
        miPeerId: String,
        suPeerId: String,
    ): ByteArray {
        val dh = CryptoPrimitives.x25519Agree(miPrivada, suPublica)
        val (a, b) = if (miPeerId < suPeerId) miPeerId to suPeerId else suPeerId to miPeerId
        return CryptoPrimitives.hkdf(dh, SIN_SAL, INFO_CLAVE + a.encodeToByteArray() + b.encodeToByteArray(), 32)
    }

    /**
     * La clave del par renovada (§6.5): de una [semilla] de 32 bytes que
     * viaja dentro del ratchet (secreto hacia delante y post-cuántica) y se
     * borra al cambiarla. De ella salen el sello, el enlace y el paquete con
     * las mismas funciones que de la v1.
     */
    fun claveDelParV2(semilla: ByteArray, miPeerId: String, suPeerId: String): ByteArray {
        val (a, b) = if (miPeerId < suPeerId) miPeerId to suPeerId else suPeerId to miPeerId
        return CryptoPrimitives.hkdf(semilla, SIN_SAL, INFO_CLAVE_V2 + a.encodeToByteArray() + b.encodeToByteArray(), 32)
    }

    /**
     * Las claves del par con un contacto en un momento dado: con la que se
     * anuncia (y se sella el paquete) y todas las que se reconocen, esa
     * incluida. Con un contacto que aún no tiene la v2, las dos son la v1.
     */
    class ClavesDelPar(val anuncio: ByteArray, aceptadas: List<ByteArray>) {
        val aceptadas: List<ByteArray> =
            (listOf(anuncio) + aceptadas).fold(mutableListOf<ByteArray>()) { l, k -> if (l.none { it.contentEquals(k) }) l.add(k); l }

        companion object {
            fun solo(clave: ByteArray) = ClavesDelPar(clave, emptyList())
        }
    }

    /**
     * El secreto temporal de una invitación compacta (§6.4): sale del
     * `invite_id`, que los dos ven en el QR. Es de un solo uso y ya está en
     * claro en la pantalla que los dos miran, así que no expone nada nuevo.
     */
    fun claveDeInvitacion(inviteId: String): ByteArray =
        CryptoPrimitives.hkdf(inviteId.encodeToByteArray(), SIN_SAL, INFO_INVITACION, 32)

    fun periodo(ahoraMs: Long): Long = ahoraMs / PERIODO_MS

    /** Los 16 bytes que se anuncian en el periodo [periodo]. */
    fun sello(clave: ByteArray, periodo: Long): ByteArray =
        CryptoPrimitives.hkdf(clave, SIN_SAL, INFO_SELLO + int64(periodo), SELLO_BYTES)

    /** El sello que se anuncia ahora mismo. */
    fun selloActual(clave: ByteArray, ahoraMs: Long): ByteArray = sello(clave, periodo(ahoraMs))

    /** Anterior, actual y siguiente: lo que se acepta de un desconocido que dice ser el contacto. */
    fun sellosEsperados(clave: ByteArray, ahoraMs: Long): List<ByteArray> {
        val p = periodo(ahoraMs)
        return listOf(sello(clave, p - 1), sello(clave, p), sello(clave, p + 1))
    }

    /**
     * Las claves del enlace (§5.2), a partir del secreto del par y de los
     * dos nonces del apretón: la de los MAC, la del sentido a→b y la del
     * sentido b→a. 96 bytes de una sola expansión.
     */
    fun clavesDeEnlace(clave: ByteArray, nonceA: ByteArray, nonceB: ByteArray): ClavesEnlace {
        val material = CryptoPrimitives.hkdf(clave, nonceA + nonceB, INFO_ENLACE, 96)
        return ClavesEnlace(
            mac = material.copyOfRange(0, 32),
            aHaciaB = material.copyOfRange(32, 64),
            bHaciaA = material.copyOfRange(64, 96),
        )
    }

    /** La clave de la cabecera del paquete (§11.2). */
    fun claveDePaquete(clave: ByteArray): ByteArray =
        CryptoPrimitives.hkdf(clave, SIN_SAL, INFO_PAQUETE, 32)

    class ClavesEnlace(val mac: ByteArray, val aHaciaB: ByteArray, val bHaciaA: ByteArray)

    private fun int64(v: Long): ByteArray = EscritorBytes(8).putLong(v).array()
}
