package es.secureaudit.p2pmsg.crypto
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado


/**
 * Las prekeys propias, con lo que la 2.2 les pide y antes no tenian
 * (docs/diseno-cierre-criptografia.md §5): **generaciones** que rotan y
 * **one-time prekeys de verdad**.
 *
 * Hasta la 2.1 habia una signed prekey, una clave KEM y diez OTP generadas
 * al nacer la identidad y nunca renovadas, y las diez OTP viajaban en todas
 * las invitaciones sin borrarse al usarse. Quien copiara el telefono tenia
 * con que responder todos los handshakes que ese telefono hubiera respondido
 * o fuera a responder. Ahora:
 *
 * - Hay una generacion nueva cada semana y se conservan cuatro; responder un
 *   handshake prueba de la mas nueva a la mas vieja.
 * - Una OTP nace por cada invitacion servida por Tor, se guarda con el
 *   `invite_id`, se **borra al usarse** y caduca a la semana. El texto que se
 *   copia no lleva ninguna: X3DH sin OTP es el modo que Signal documenta
 *   para cuando se agotan, y una OTP compartida no es de un solo uso.
 *
 * La app y el demonio lo implementan con `PrekeyStore` (sellado con el
 * Keystore o la frase de paso); las pruebas de motor, en memoria.
 */
interface AlmacenPrekeys {

    /** La generacion vigente: la que se sirve y la que se copia. */
    fun vigente(): PrekeyBundle.Companion.GeneratedBundle

    /** Todas las conservadas, de la mas nueva a la mas vieja, la vigente incluida. */
    fun generaciones(): List<PrekeyBundle.Companion.GeneratedBundle>

    /** Genera una OTP para una respuesta `PCIF` y la guarda. Devuelve la publica. */
    fun nuevaOtp(inviteId: String): ByteArray

    /** La privada de una OTP servida y aun no consumida, o null. */
    fun otpPrivada(publica: ByteArray): ClavePrivadaX25519?

    /** La OTP se ha usado: se borra. Idempotente. */
    fun consumirOtp(publica: ByteArray)

    /**
     * Rota si toca y caduca las OTP viejas. Barato: mira fechas. true si
     * algo cambio (y por tanto se escribio).
     */
    fun mantenimiento(ahoraMs: Long = ahoraMs()): Boolean

    /**
     * Una generacion nueva **ahora** (docs/diseno-copia-periodica.md §2.6):
     * tras restaurar una copia, toda invitacion anterior deja de valer. Las
     * generaciones de la copia se conservan detras para que quien guardo una
     * invitacion de entonces pueda rehacer la sesion; las OTP se tiran. En
     * memoria no hace nada.
     */
    fun rotarAhora(): Boolean

    /**
     * Cero sobre el material privado en memoria al cerrar (lote de endurecimiento,
     * punto 5). Se llama `olvidar` y no `borrar` porque [PrekeyStore.borrar] ya
     * existe y es otra cosa: tritura el fichero. Esto no toca el disco.
     */
    fun olvidarClaves()
}

/**
 * Prekeys en memoria, para las pruebas de motor y el peer de prueba: una
 * sola generacion y las OTP que pida, sin fichero.
 */
class PrekeysEnMemoria(private val generacion: PrekeyBundle.Companion.GeneratedBundle) : AlmacenPrekeys {

    private val otps = LinkedHashMap<String, ClavePrivadaX25519>()
    private val cerrojo = Cerrojo()

    override fun vigente() = generacion
    override fun generaciones() = listOf(generacion)

    override fun nuevaOtp(inviteId: String): ByteArray {
        val par = CryptoPrimitives.generateX25519()
        bloqueado(cerrojo) { otps[par.publicKey.toHex()] = par.jcaPrivate }
        return par.publicKey
    }

    override fun otpPrivada(publica: ByteArray): ClavePrivadaX25519? = bloqueado(cerrojo) {
        otps[publica.toHex()] ?: generacion.oneTimePrekeysPrivate[publica.toHex()]
    }

    override fun consumirOtp(publica: ByteArray) {
        bloqueado(cerrojo) { otps.remove(publica.toHex()) }
    }

    override fun mantenimiento(ahoraMs: Long): Boolean = false
    override fun rotarAhora(): Boolean = false

    override fun olvidarClaves() {
        generacion.borrar()
        bloqueado(cerrojo) { otps.clear() }
    }
}
