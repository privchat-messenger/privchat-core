package es.secureaudit.p2pmsg.crypto

import es.secureaudit.p2pmsg.comun.ExcepcionDeSeguridad

/**
 * Handshake inicial — PQXDH: X3DH mas un encapsulado ML-KEM-768.
 *
 * La parte X3DH es un port directo de x3dh.py; ver ese archivo para la
 * explicacion completa de los 4 DH combinados.
 *
 * ## Por que se anadio la parte post-cuantica
 *
 * Los cuatro DH son X25519, que rompe el algoritmo de Shor. Y el secreto que
 * sale de aqui no protege un mensaje: **sala toda la cadena** del Double
 * Ratchet, porque cada paso hace `hkdf(dhOutput, salt = rootKey)`. Es decir,
 * quien grabe el trafico de hoy y derive este secreto el dia que exista un
 * ordenador cuantico util no descifra un mensaje — descifra la conversacion
 * entera, en ambos sentidos, para toda su vida.
 *
 * Mezclando ademas un secreto de ML-KEM, romper X25519 deja de bastar.
 *
 * ## Lo que esto NO da
 *
 * Protege el **acuerdo inicial**, no la curacion posterior. El ratchet DH que
 * da seguridad post-compromiso sigue siendo X25519, asi que un adversario
 * cuantico que ademas comprometa el estado del dispositivo rompe la
 * recuperacion. Cubrirlo requiere trabajo aparte sobre el ratchet.
 */

private val F_PADDING = ByteArray(32) { 0xFF.toByte() }

/**
 * Lo que sale del handshake: la raiz del ratchet **y** las dos claves de
 * cabecera iniciales.
 *
 * Las de cabecera existen porque el Double Ratchet cifra tambien su cabecera
 * (ver DoubleRatchet.kt). Ese cifrado necesita que ambos extremos arranquen
 * compartiendo dos claves *antes* del primer paso DH, y el unico sitio donde
 * los dos calculan lo mismo a la vez es aqui.
 *
 * @property rootKey raiz del ratchet.
 * @property headerKeyIniciador primera clave de cabecera del que inicia
 *   (`shared_hka` en la especificacion de Signal).
 * @property headerKeyReceptor primera clave de cabecera del que responde
 *   (`shared_nhkb`).
 */
data class SessionSecrets(
    val rootKey: ByteArray,
    val headerKeyIniciador: ByteArray,
    val headerKeyReceptor: ByteArray,
    /**
     * Las dos claves de **sobre** iniciales (2.2.0,
     * docs/diseno-cierre-criptografia.md §3.2): con la que el iniciador
     * sella sus sobres hasta su primer paso DH, y la del receptor. Salen de
     * aqui por el mismo motivo que las de cabecera: hacen falta antes de que
     * el ratchet haya dado ningun paso. Nulas en una sesion heredada de la
     * 2.1, que las deriva en su primer paso DH tras actualizar.
     */
    val sobreIniciador: ByteArray? = null,
    val sobreReceptor: ByteArray? = null,
)

private fun kdfRoot(material: ByteArray): SessionSecrets {
    // "pqxdh" y no "x3dh": separacion de dominio. Si algun dia convivieran las
    // dos construcciones, dos materiales distintos no pueden poder derivar la
    // misma raiz por accidente.
    //
    // El sufijo "-he" separa ademas de la version anterior, que derivaba solo
    // 32 bytes sin claves de cabecera: un peer viejo y uno nuevo no derivan por
    // accidente una raiz que casi coincide.
    //
    // 160 bytes y no 96 desde la 2.2: los dos bloques nuevos son las claves
    // de sobre. HKDF-Expand da los mismos 96 primeros bytes pidiendo mas, asi
    // que la raiz y las claves de cabecera son byte a byte las de la 2.0.
    val out = CryptoPrimitives.hkdf(
        material, salt = ByteArray(32), info = "pqxdh-root-key-he".encodeToByteArray(), length = 160,
    )
    return SessionSecrets(
        rootKey = out.copyOfRange(0, 32),
        headerKeyIniciador = out.copyOfRange(32, 64),
        headerKeyReceptor = out.copyOfRange(64, 96),
        sobreIniciador = out.copyOfRange(96, 128),
        sobreReceptor = out.copyOfRange(128, 160),
    )
}

data class X3DHInitialMessage(
    val senderIdentity: PublicIdentity,
    val senderEphemeralPublic: ByteArray,
    val usedOneTimePrekey: ByteArray?,
    /**
     * Encapsulado ML-KEM contra la clave del destinatario (1088 bytes).
     *
     * No es secreto —solo el destinatario puede abrirlo— pero es obligatorio:
     * sin el, el receptor no puede derivar la mitad post-cuantica y el
     * handshake no cuadra.
     */
    val kemCiphertext: ByteArray,
)

object X3DH {

    /** Ejecutado por el iniciador (A) contra el bundle público de B.
     * Devuelve (secretos de sesion, mensajeParaEnviarAB). */
    fun initiate(myIdentity: IdentityKeyPair, peerBundle: PrekeyBundle): Pair<SessionSecrets, X3DHInitialMessage> {
        if (!peerBundle.verify()) {
            throw ExcepcionDeSeguridad("La signed prekey del peer no verifica su firma — posible MITM")
        }

        val ek = CryptoPrimitives.generateX25519() // clave efímera de A para este handshake

        val dh1 = CryptoPrimitives.x25519Agree(myIdentity.x25519.jcaPrivate, peerBundle.signedPrekeyPublic)
        val dh2 = CryptoPrimitives.x25519Agree(ek.jcaPrivate, peerBundle.identity.x25519Public)
        val dh3 = CryptoPrimitives.x25519Agree(ek.jcaPrivate, peerBundle.signedPrekeyPublic)

        var material = F_PADDING + dh1 + dh2 + dh3

        var usedOtp: ByteArray? = null
        if (peerBundle.oneTimePrekeysPublic.isNotEmpty()) {
            // Al azar, no siempre la primera: una invitacion es una foto fija
            // que puede acabar en varias manos, y si todos los iniciadores
            // cogiesen la misma prekey dejaria de ser "de un solo uso".
            usedOtp = peerBundle.oneTimePrekeysPublic.random()
            val dh4 = CryptoPrimitives.x25519Agree(ek.jcaPrivate, usedOtp)
            material += dh4
        }

        // La mitad post-cuantica, al final del material. `verify()` de arriba
        // ya comprobo que esta clave ML-KEM viene firmada por la identidad del
        // peer: sin esa comprobacion, encapsular contra una clave sustituida
        // daria un secreto que el atacante tambien conoce.
        val kem = MlKem.encapsulate(peerBundle.kemPublic)
        material += kem.sharedSecret

        val secretos = kdfRoot(material)
        val msg = X3DHInitialMessage(myIdentity.publicBundle(), ek.publicKey, usedOtp, kem.ciphertext)
        return secretos to msg
    }

    /** Ejecutado por el receptor (B) al recibir el mensaje inicial de A.
     * Devuelve los mismos secretos que calculó A. */
    fun respond(
        mySignedPrekeyPrivate: ClavePrivadaX25519,
        myOneTimePrekeysPrivate: Map<String, ClavePrivadaX25519>, // hex(pub) -> priv
        myIdentity: IdentityKeyPair,
        initialMessage: X3DHInitialMessage,
        /** Privada de ML-KEM, la que se genero junto al bundle. */
        myKemPrivate: ByteArray,
    ): SessionSecrets {
        val dh1 = CryptoPrimitives.x25519Agree(mySignedPrekeyPrivate, initialMessage.senderIdentity.x25519Public)
        val dh2 = CryptoPrimitives.x25519Agree(myIdentity.x25519.jcaPrivate, initialMessage.senderEphemeralPublic)
        val dh3 = CryptoPrimitives.x25519Agree(mySignedPrekeyPrivate, initialMessage.senderEphemeralPublic)

        var material = F_PADDING + dh1 + dh2 + dh3

        if (initialMessage.usedOneTimePrekey != null) {
            val otpPriv = myOneTimePrekeysPrivate[initialMessage.usedOneTimePrekey.toHex()]
                ?: throw IllegalStateException("OTP referenciada por el mensaje inicial no encontrada localmente")
            val dh4 = CryptoPrimitives.x25519Agree(otpPriv, initialMessage.senderEphemeralPublic)
            material += dh4
        }

        // ML-KEM no lanza con un encapsulado manipulado: devuelve un secreto
        // distinto pero valido (rechazo implicito, para no filtrar por canal
        // lateral). Asi que aqui no hay nada que comprobar — si el encapsulado
        // no era legitimo, el material no cuadra, la raiz sale distinta y el
        // primer mensaje simplemente no descifra. Que es el comportamiento
        // correcto: falla cerrado.
        material += MlKem.decapsulate(myKemPrivate, initialMessage.kemCiphertext)

        return kdfRoot(material)
    }
}
