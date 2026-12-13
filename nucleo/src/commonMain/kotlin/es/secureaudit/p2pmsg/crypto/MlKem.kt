package es.secureaudit.p2pmsg.crypto

/**
 * ML-KEM-768 (FIPS 203), el mecanismo de encapsulado post-cuantico de PQXDH.
 *
 * Sirve para lo que X25519 no puede: X25519 lo rompe el algoritmo de Shor, asi
 * que quien grabe el trafico de hoy podria derivar el secreto raiz el dia que
 * exista un ordenador cuantico util. Como ese secreto raiz **sala toda la
 * cadena** del Double Ratchet (ver `hkdfRootStep`), recuperarlo no descifra un
 * mensaje: descifra la conversacion entera, en ambos sentidos, para siempre.
 *
 * Mezclando ademas un secreto de ML-KEM en el material de X3DH, romper X25519
 * deja de bastar: harian falta las dos cosas. Es exactamente el planteamiento
 * de PQXDH.
 *
 * La implementacion es de la plataforma ([MlKemNativo]): en la JVM, la API de
 * bajo nivel de Bouncy Castle y no la de JCA a proposito, porque la de JCA
 * para PQC ha cambiado de nombres varias veces entre versiones, y aqui
 * interesa que actualizar la libreria no rompa el formato del bundle, que va
 * dentro de invitaciones que ya estan por ahi en forma de QR.
 *
 * **768 y no 512 ni 1024.** 768 es lo que despliega Signal, da unos 192 bits
 * de seguridad clasica equivalente, y su clave publica de 1184 bytes es lo que
 * marca el tamano del QR de invitacion — ver la medicion de capacidad en la §7
 * del documento de implementacion. Con 1024 el QR se queda sin margen de
 * lectura; con 512 se ahorran 384 bytes que no hacen falta.
 */
object MlKem {

    /** Clave de encapsulado, lo que viaja en el bundle de prekeys. */
    const val PUBLIC_KEY_BYTES = 1184

    /** Texto cifrado del encapsulado, lo que viaja en el handshake. */
    const val CIPHERTEXT_BYTES = 1088

    const val SHARED_SECRET_BYTES = 32

    /**
     * La privada como **semilla** (FIPS 203 §3.3, `d ‖ z`): 64 bytes de los
     * que se reexpande la clave entera. Es la forma que persiste el ratchet
     * post-cuantico (docs/diseno-ratchet-postcuantico.md §8): el estado se
     * escribe en cada mensaje, y 64 bytes frente a 2400 es la diferencia
     * entre un campo mas y un cuarto del JSON. Reexpandir cuesta 0,2 ms en
     * ART, medido.
     */
    const val SEMILLA_BYTES = 64

    /**
     * @param publicKey los [PUBLIC_KEY_BYTES] que se publican.
     * @param privateKey forma serializada, para guardar en el almacen cifrado.
     */
    class KeyPair(val publicKey: ByteArray, val privateKey: ByteArray)

    /** Un par cuya privada se guarda como semilla de [SEMILLA_BYTES]. */
    class ParConSemilla(val semilla: ByteArray, val publicKey: ByteArray)

    /** Genera un par y devuelve la privada como semilla, no expandida. */
    fun generarConSemilla(): ParConSemilla {
        val par = MlKemNativo.generarConSemilla()
        require(par.semilla.size == SEMILLA_BYTES) { "semilla ML-KEM de ${par.semilla.size} bytes" }
        return par
    }

    /** La publica que corresponde a una semilla: la misma que salio de [generarConSemilla]. */
    fun publicaDeSemilla(semilla: ByteArray): ByteArray {
        require(semilla.size == SEMILLA_BYTES) { "semilla ML-KEM de ${semilla.size} bytes" }
        return MlKemNativo.publicaDeSemilla(semilla)
    }

    /** Como [decapsulate], con la privada en forma de semilla. */
    fun decapsulateConSemilla(semilla: ByteArray, ciphertext: ByteArray): ByteArray {
        require(semilla.size == SEMILLA_BYTES) { "semilla ML-KEM de ${semilla.size} bytes" }
        require(ciphertext.size == CIPHERTEXT_BYTES) {
            "encapsulado de ${ciphertext.size} bytes, se esperaban $CIPHERTEXT_BYTES"
        }
        return MlKemNativo.decapsulateConSemilla(semilla, ciphertext)
    }

    /**
     * @param sharedSecret el secreto que entra en el material de X3DH.
     * @param ciphertext lo que hay que enviarle al otro para que derive el
     *   mismo secreto. **No** es secreto: puede ir en claro.
     */
    class Encapsulation(val sharedSecret: ByteArray, val ciphertext: ByteArray)

    fun generateKeyPair(): KeyPair = MlKemNativo.generateKeyPair()

    /** Genera un secreto nuevo contra la clave publica del destinatario. */
    fun encapsulate(peerPublicKey: ByteArray): Encapsulation {
        require(peerPublicKey.size == PUBLIC_KEY_BYTES) {
            "clave ML-KEM de ${peerPublicKey.size} bytes, se esperaban $PUBLIC_KEY_BYTES"
        }
        return MlKemNativo.encapsulate(peerPublicKey)
    }

    /**
     * Recupera el mismo secreto desde el texto cifrado.
     *
     * ML-KEM no falla con una entrada invalida: por diseno devuelve un secreto
     * *distinto pero valido* (rechazo implicito), para no filtrar por canal
     * lateral si el texto cifrado era legitimo. Eso significa que un
     * ciphertext manipulado **no** lanza aqui: se detecta mas tarde, cuando el
     * material de X3DH no cuadra y el primer mensaje no descifra.
     */
    fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size == CIPHERTEXT_BYTES) {
            "encapsulado de ${ciphertext.size} bytes, se esperaban $CIPHERTEXT_BYTES"
        }
        return MlKemNativo.decapsulate(privateKey, ciphertext)
    }
}

/** La implementacion de ML-KEM-768 de cada plataforma. Las tallas ya vienen comprobadas. */
internal expect object MlKemNativo {
    fun generarConSemilla(): MlKem.ParConSemilla
    fun publicaDeSemilla(semilla: ByteArray): ByteArray
    fun decapsulateConSemilla(semilla: ByteArray, ciphertext: ByteArray): ByteArray
    fun generateKeyPair(): MlKem.KeyPair
    fun encapsulate(peerPublicKey: ByteArray): MlKem.Encapsulation
    fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray
}
