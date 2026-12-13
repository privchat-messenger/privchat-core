package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * El toque de sesión AUTENTICADO (2.22.2, C-1; docs/analisis-atribucion-sobres.md
 * §4 H2 y docs/revision-atribucion-sobres.md §2.2).
 *
 * El toque son tres sobres sellados a la identidad del otro cuyo interior,
 * hasta la 2.22.1, era ruido: cualquiera con la X25519 pública del receptor y
 * el peer_id de un contacto suyo podía fabricarlos. Ahora el interior lleva un
 * MAC con una clave que solo pueden calcular los dos:
 *
 *   K   = HKDF(X25519(IK_mía, IK_suya), sal = peer_id menor ‖ peer_id mayor, "privchat-toque-v1")
 *   tag = HMAC-SHA256(K, "privchat-toque-v1" ‖ versión ‖ emisor ‖ receptor ‖ nonce ‖ hora)
 *   interior = nonce(32) ‖ tag(32) ‖ relleno aleatorio
 *
 * **Mismo formato y mismo tamaño en el cable**: desde fuera sigue siendo
 * indistinguible del ruido, y una 2.22.1 lo lee como lo leía (ruido → banda).
 * El emisor y el receptor van en el MAC en su orden, así que un toque no se
 * puede devolver al que lo mandó; la hora (en horas Unix, ±[VENTANA_HORAS])
 * y el nonce, guardado 72 h en la base, acotan la repetición.
 *
 * 2.24.0 (docs/diseno-recuperacion-invisible.md §2.7): la ventana pasa de
 * ±1 h a ±24 h. Con el reloj del teléfono una hora mal, el toque no
 * verificaba y «pedir que rehaga la sesión» no hacía nada sin que nadie lo
 * supiera. El nonce se guarda 72 h, que cubre la ventana con margen.
 *
 * Límite dicho: es autenticación CLÁSICA y con KCI (quien robe mi X25519
 * privada de identidad me fabrica toques «de» cualquiera). Lo más que consigue
 * un toque es la banda de «sesión rota» con su botón, y el freno de 24 h por
 * contacto lo acota.
 */
object ToqueSesion {

    private val INFO = "privchat-toque-v1".encodeToByteArray()
    private const val VERSION: Byte = 1
    const val NONCE = 32
    const val TAG = 32

    /** Horas de desviación del reloj que se toleran a cada lado (§2.7). */
    const val VENTANA_HORAS = 24L

    /** La clave del toque entre los dos, la misma calculada desde cualquiera de los lados. */
    fun clave(miPrivada: ClavePrivadaX25519, suPublica: ByteArray, miPeerId: String, suPeerId: String): ByteArray {
        val dh = CryptoPrimitives.x25519Agree(miPrivada, suPublica)
        val (a, b) = if (miPeerId < suPeerId) miPeerId to suPeerId else suPeerId to miPeerId
        return CryptoPrimitives.hkdf(dh, a.encodeToByteArray() + b.encodeToByteArray(), INFO, 32)
    }

    /** El interior de un toque de [emisor] a [receptor] de [tamano] bytes. */
    fun fabricar(clave: ByteArray, emisor: String, receptor: String, tamano: Int, ahoraSegundos: Long): ByteArray {
        require(tamano >= NONCE + TAG) { "Un toque necesita al menos ${NONCE + TAG} bytes" }
        val nonce = CryptoPrimitives.randomBytes(NONCE)
        val tag = mac(clave, emisor, receptor, nonce, ahoraSegundos / 3600)
        return nonce + tag + CryptoPrimitives.randomBytes(tamano - NONCE - TAG)
    }

    /**
     * El nonce si [interior] es un toque válido de [emisor] para [receptor]
     * hecho dentro de ±[VENTANA_HORAS] de ahora; null si no lo es. La
     * comparación del MAC es en tiempo constante y se recorren siempre todas
     * las horas de la ventana, acierte la que acierte.
     */
    fun verificar(clave: ByteArray, emisor: String, receptor: String, interior: ByteArray, ahoraSegundos: Long): ByteArray? {
        if (interior.size < NONCE + TAG) return null
        val nonce = interior.copyOfRange(0, NONCE)
        val tag = interior.copyOfRange(NONCE, NONCE + TAG)
        val hora = ahoraSegundos / 3600
        var valido = false
        for (h in (hora - VENTANA_HORAS)..(hora + VENTANA_HORAS)) {
            if (igualesEnTiempoConstante(mac(clave, emisor, receptor, nonce, h), tag)) valido = true
        }
        return if (valido) nonce else null
    }

    private fun mac(clave: ByteArray, emisor: String, receptor: String, nonce: ByteArray, hora: Long): ByteArray {
        val horaBytes = ByteArray(8) { i -> (hora ushr (56 - 8 * i)).toByte() }
        return CryptoPrimitives.hmacSha256(
            clave,
            INFO + byteArrayOf(VERSION) + emisor.encodeToByteArray() + receptor.encodeToByteArray() + nonce + horaBytes,
        )
    }

    fun igualesEnTiempoConstante(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var d = 0
        for (i in a.indices) d = d or (a[i].toInt() xor b[i].toInt())
        return d == 0
    }
}
