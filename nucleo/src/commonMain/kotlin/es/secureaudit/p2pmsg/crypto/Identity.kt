package es.secureaudit.p2pmsg.crypto

import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.decimalDeHex
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante

/**
 * Capa de identidad de PrivChat 2.0 (docs/diseno-firmas-postcuanticas.md §3.3).
 *
 * Tres pares de claves, y los tres son la identidad:
 *
 * - **Ed25519**: la firma clasica.
 * - **ML-DSA-65**: la firma post-cuantica. No cuelga de la Ed25519, **forma
 *   parte** de lo que identifica a la persona: `peer_id` y huella salen del
 *   hash de las tres claves. Asi, quien rompa Ed25519 no puede certificar una
 *   ML-DSA suya y colarse en el primer contacto — la grieta que tenia la
 *   alternativa conservadora de certificar la PQ con la clasica.
 * - **X25519**: el Diffie-Hellman del handshake y del sobre sellado.
 *
 * Sin registro en ningun servidor, como siempre: el `peer_id` es un hash y la
 * huella se compara en persona.
 */

class IdentityKeyPair private constructor(
    val ed25519Public: ByteArray,
    val ed25519PrivateJca: ClavePrivadaEd25519,
    val ed25519PublicJca: ClavePublicaEd25519,
    val mlDsaPublic: ByteArray,
    /** La privada ML-DSA, como semilla de 32 bytes. Jamas sale de aqui. */
    val mlDsaSemilla: ByteArray,
    val x25519: CryptoPrimitives.X25519KeyPair,
) {
    private val publica: PublicIdentity by lazy { PublicIdentity(ed25519Public, mlDsaPublic, x25519.publicKey) }

    val peerId: String get() = publica.peerId

    fun publicBundle(): PublicIdentity = publica

    /** La firma hibrida (Ed25519 ‖ ML-DSA-65) sobre [data]. Quien llama pone la etiqueta de dominio delante. */
    fun sign(data: ByteArray): ByteArray = FirmaHibrida.firmar(ed25519PrivateJca, mlDsaSemilla, data)

    /**
     * Cero sobre el material privado que vive en arrays: la semilla ML-DSA y
     * la X25519 serializada (lote de endurecimiento, punto 5). Lo que NO se
     * puede borrar, y por que: [ed25519PrivateJca] y [x25519.jcaPrivate] son
     * objetos de clave de la plataforma (en la JVM, `PrivateKey` de
     * BouncyCastle), inmutables y sin un `destroy()` que haga nada; su copia
     * interna vive hasta que el recolector la recoja. Tras esto la identidad
     * ya no firma ni acuerda nada: se llama al cerrar el motor y nunca antes.
     */
    fun borrar() {
        mlDsaSemilla.fill(0)
        x25519.privateKeyRaw.fill(0)
    }

    companion object {
        /**
         * Tres pares independientes. La Ed25519 y la X25519 no se derivan una
         * de otra por la razon de siempre: la conversion de curva no tiene
         * equivalente estable en JCA y hacerla a mano es una forma silenciosa
         * de equivocarse. La ML-DSA es otra matematica y no podria derivarse
         * de ninguna de las dos aunque se quisiera.
         */
        fun generate(): IdentityKeyPair {
            val ed = CryptoPrimitives.generateEd25519()
            val pq = MlDsa.generar()
            val x = CryptoPrimitives.generateX25519()
            return IdentityKeyPair(ed.publicKeyRaw, ed.jcaPrivate, ed.jcaPublic, pq.publica, pq.semilla, x)
        }

        /**
         * Reconstruye una identidad ya existente a partir del material
         * persistido. Es el camino normal en todos los arranques salvo el
         * primero: el peer_id que ven los contactos es un hash de las claves
         * publicas, asi que generar en vez de restaurar equivale a volverse
         * un peer distinto y desconocido para todos ellos.
         *
         * La publica ML-DSA guardada se contrasta con la que sale de la
         * semilla: si no cuadran, el fichero esta corrupto y es mejor no
         * arrancar que firmar con una clave y anunciar otra.
         */
        fun restore(
            ed25519PublicRaw: ByteArray,
            ed25519PublicX509: ByteArray,
            ed25519PrivatePkcs8: ByteArray,
            x25519PublicRaw: ByteArray,
            x25519PrivatePkcs8: ByteArray,
            mlDsaPublic: ByteArray,
            mlDsaSemilla: ByteArray,
        ): IdentityKeyPair {
            require(ed25519PublicRaw.size == 32) { "Clave publica Ed25519 raw debe ser de 32 bytes" }
            require(x25519PublicRaw.size == 32) { "Clave publica X25519 raw debe ser de 32 bytes" }
            require(mlDsaPublic.size == MlDsa.PUBLIC_KEY_BYTES) { "Clave publica ML-DSA de ${mlDsaPublic.size} bytes" }
            require(mlDsaSemilla.size == MlDsa.SEED_BYTES) { "Semilla ML-DSA de ${mlDsaSemilla.size} bytes" }
            require(igualesTiempoConstante(MlDsa.publicaDe(mlDsaSemilla), mlDsaPublic)) {
                "La clave publica ML-DSA guardada no es la de su semilla"
            }
            return IdentityKeyPair(
                ed25519Public = ed25519PublicRaw,
                ed25519PrivateJca = CryptoPrimitives.ed25519PrivateFromPkcs8(ed25519PrivatePkcs8),
                ed25519PublicJca = CryptoPrimitives.ed25519PublicFromX509(ed25519PublicX509),
                mlDsaPublic = mlDsaPublic,
                mlDsaSemilla = mlDsaSemilla,
                x25519 = CryptoPrimitives.X25519KeyPair(
                    publicKey = x25519PublicRaw,
                    privateKeyRaw = x25519PrivatePkcs8,
                    jcaPrivate = CryptoPrimitives.x25519PrivateFromPkcs8(x25519PrivatePkcs8),
                ),
            )
        }
    }
}

/**
 * Las tres claves publicas de alguien, en el orden en que se hashean:
 * `ed25519 ‖ ml_dsa ‖ x25519`.
 */
data class PublicIdentity(
    val ed25519Public: ByteArray,
    val mlDsaPublic: ByteArray,
    val x25519Public: ByteArray,
) {
    init {
        require(ed25519Public.size == 32) { "Clave Ed25519 de ${ed25519Public.size} bytes" }
        require(mlDsaPublic.size == MlDsa.PUBLIC_KEY_BYTES) { "Clave ML-DSA de ${mlDsaPublic.size} bytes" }
        require(x25519Public.size == 32) { "Clave X25519 de ${x25519Public.size} bytes" }
    }

    /** La identidad serializada: lo que viaja en la invitacion y en el handshake. */
    val bytes: ByteArray get() = ed25519Public + mlDsaPublic + x25519Public

    /**
     * El compromiso de las tres claves. Es lo que lleva el QR compacto, el
     * codigo de verificacion, y de lo que sale el peer_id: 256 bits atan lo
     * mismo que llevar las claves enteras.
     */
    val idHash: ByteArray by lazy { sha256(ETIQUETA_ID + bytes) }

    val peerId: String by lazy { peerIdDeHash(idHash) }

    /**
     * Huella para verificacion fuera de banda, formato tipo Signal: digitos
     * agrupados de a 5, faciles de comparar en persona.
     *
     * Sale del **id_hash** y no directamente de las claves, a proposito: asi
     * quien escanea un QR compacto —que solo lleva el id_hash— puede comparar
     * la huella en el acto, antes de pedir las claves. Y con OTRA etiqueta
     * que el peer_id: el peer_id viaja en cada sobre sellado y en cada lista
     * de grupo; la huella se compara en voz alta. Los 16 bytes del peer_id
     * no dan la huella (hace falta el id_hash entero) ni la huella da el
     * peer_id (es un hash mas por encima).
     */
    fun fingerprint(): String = fingerprintDeHash(idHash)

    /** Verifica una firma hibrida de esta identidad sobre [data]. Nunca lanza. */
    fun verify(data: ByteArray, firma: ByteArray): Boolean = FirmaHibrida.verificar(this, data, firma)

    override fun equals(other: Any?): Boolean =
        other is PublicIdentity && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        const val BYTES = 32 + MlDsa.PUBLIC_KEY_BYTES + 32

        private val ETIQUETA_ID = "privchat-identidad-v2".encodeToByteArray()
        private val ETIQUETA_HUELLA = "privchat-huella-v2".encodeToByteArray()

        fun fromBytes(b: ByteArray): PublicIdentity {
            require(b.size == BYTES) { "Identidad de ${b.size} bytes, se esperaban $BYTES" }
            return PublicIdentity(
                b.copyOfRange(0, 32),
                b.copyOfRange(32, 32 + MlDsa.PUBLIC_KEY_BYTES),
                b.copyOfRange(32 + MlDsa.PUBLIC_KEY_BYTES, BYTES),
            )
        }

        /** El peer_id que corresponde a un id_hash: los 16 primeros bytes, en hex. */
        fun peerIdDeHash(idHash: ByteArray): String {
            require(idHash.size == 32) { "id_hash de ${idHash.size} bytes" }
            return idHash.copyOf(16).toHex()
        }

        /** La huella que corresponde a un id_hash (ver [fingerprint]). */
        fun fingerprintDeHash(idHash: ByteArray): String {
            require(idHash.size == 32) { "id_hash de ${idHash.size} bytes" }
            val h = sha256(ETIQUETA_HUELLA + idHash).toHex()
            // Lo que daba `BigInteger(h, 16).toString()`, sin traer enteros grandes al codigo comun.
            val digits = decimalDeHex(h).take(30).padStart(30, '0')
            return digits.chunked(5).joinToString(" ")
        }
    }
}

/**
 * Paquete de prekeys que un peer publica en el primer contacto directo
 * (sin servidor propio para publicarlas de antemano, a diferencia de
 * Signal real).
 *
 * **Una firma, combinada, sobre `id_hash ‖ spk ‖ kem`.** En la 1.x eran dos
 * firmas separadas, y eso permitia combinar la signed prekey de un paquete
 * con la clave ML-KEM de otro de la misma identidad sin que nada fallase.
 * Con la firma conjunta las dos claves quedan atadas entre si, y ademas se
 * ahorran 3373 bytes en cada invitacion.
 */
class PrekeyBundle(
    val identity: PublicIdentity,
    val signedPrekeyPublic: ByteArray,
    val oneTimePrekeysPublic: List<ByteArray>,
    /**
     * Clave de encapsulado ML-KEM-768 (PQXDH). 1184 bytes.
     *
     * Es lo que hace que romper X25519 no baste para derivar el secreto raiz
     * de la conversacion. Ver [MlKem].
     */
    val kemPublic: ByteArray,
    /**
     * Firma hibrida de la identidad sobre la spk y la kem juntas.
     *
     * No es opcional ni ceremonia: sin ella, un intermediario que pudiera
     * alterar la invitacion sustituiria la clave ML-KEM por una suya, sabria
     * el secreto post-cuantico, y la parte PQ del handshake no protegeria de
     * nada — quedando exactamente igual de expuesta que X3DH a secas, pero
     * dando la apariencia contraria.
     */
    val firma: ByteArray,
    /**
     * 2.2 (docs/diseno-cierre-criptografia.md §4.3, §8.3): lo que sabe hacer
     * quien publica estas prekeys (bit 0 = abre el primer sobre hibrido, v4)
     * y el dia Unix en que dejan de valer. Van **dentro** de [firmaV3]: si
     * viajaran sin firmar, quitar el byte seria rebajar el primer sobre a
     * clasico sin que nadie lo notara.
     */
    val capacidades: Int = 0,
    val caduca: Int = 0,
    /**
     * La firma hibrida de la 2.2 sobre spk, kem, capacidades y caducidad. Es
     * una segunda firma y no la unica porque la invitacion v4, la que lee
     * una 2.1, tiene que seguir verificando con [firma]; un paquete de
     * prekeys lleva las dos y cada version de invitacion usa la suya.
     */
    val firmaV3: ByteArray? = null,
) {
    /**
     * Que las prekeys son de esta identidad, por cualquiera de las dos firmas:
     * la v2 (invitacion v4) o la v3 (invitacion v5, que ademas ata
     * capacidades y caducidad). Una v5 leida del cable solo trae la v3.
     */
    fun verify(): Boolean = verifyV2() || verifyV3()

    fun verifyV2(): Boolean =
        signedPrekeyPublic.size == 32 &&
            kemPublic.size == MlKem.PUBLIC_KEY_BYTES &&
            firma.size == FirmaHibrida.BYTES &&
            identity.verify(mensajeFirmado(identity, signedPrekeyPublic, kemPublic), firma)

    /** La comprobacion de una invitacion v5: la firma v3 cubre tambien capacidades y caducidad. */
    fun verifyV3(): Boolean {
        val f = firmaV3 ?: return false
        return signedPrekeyPublic.size == 32 &&
            kemPublic.size == MlKem.PUBLIC_KEY_BYTES &&
            identity.verify(mensajeFirmadoV3(identity, signedPrekeyPublic, kemPublic, capacidades, caduca), f)
    }

    fun abreSobreHibrido(): Boolean = capacidades and CAP_SOBRE_V4 != 0

    /** true si tiene fecha y ya ha pasado. Una v4 (caduca = 0) no se puede saber. */
    fun caducada(diaUnixHoy: Int = diaUnix()): Boolean = caduca > 0 && diaUnixHoy > caduca

    companion object {
        private val INFO_PREKEYS = "privchat-prekeys-v2".encodeToByteArray()
        private val INFO_PREKEYS_V3 = "privchat-prekeys-v3".encodeToByteArray()

        /** Capacidad: abre el primer sobre hibrido (sobre v4). */
        const val CAP_SOBRE_V4 = 0x01

        /** Cuantos dias vale una generacion de prekeys desde que nace (§5.2: 4 generaciones de 7 dias). */
        const val DIAS_DE_VALIDEZ = 28

        fun diaUnix(ahoraMs: Long = ahoraMs()): Int = (ahoraMs / 86_400_000L).toInt()

        /** Lo que se firma: etiqueta, el compromiso de la identidad, y las dos claves. */
        fun mensajeFirmado(identity: PublicIdentity, spk: ByteArray, kem: ByteArray): ByteArray =
            INFO_PREKEYS + identity.idHash + spk + kem

        /** Lo que firma la v3: lo mismo mas capacidades(1) y caduca(4), big-endian. */
        fun mensajeFirmadoV3(identity: PublicIdentity, spk: ByteArray, kem: ByteArray, capacidades: Int, caduca: Int): ByteArray =
            INFO_PREKEYS_V3 + identity.idHash + spk + kem + byteArrayOf(capacidades.toByte()) +
                byteArrayOf((caduca ushr 24).toByte(), (caduca ushr 16).toByte(), (caduca ushr 8).toByte(), caduca.toByte())

        data class GeneratedBundle(
            val bundle: PrekeyBundle,
            val signedPrekeyPrivateJca: ClavePrivadaX25519,
            val oneTimePrekeysPrivate: Map<String, ClavePrivadaX25519>, // hex(pub) -> priv
            /** Privada de ML-KEM, serializada. Hay que guardarla cifrada. */
            val kemPrivate: ByteArray,
            /** Cuando nacio esta generacion (ms Unix); 0 en una de antes de la 2.2. */
            val creada: Long = 0,
        ) {
            /**
             * Cero sobre la privada ML-KEM (lote de endurecimiento, punto 5).
             * Las X25519 son objetos de clave de la plataforma y no se pueden
             * borrar (ver [IdentityKeyPair.borrar]). Solo al cerrar.
             */
            fun borrar() = kemPrivate.fill(0)
        }

        fun generate(
            identityKp: IdentityKeyPair,
            numOneTime: Int = 10,
            ahoraMs: Long = ahoraMs(),
        ): GeneratedBundle {
            val spk = CryptoPrimitives.generateX25519()
            val otpPairs = (1..numOneTime).map { CryptoPrimitives.generateX25519() }
            val otpPublic = otpPairs.map { it.publicKey }
            val otpPrivate = otpPairs.associate { it.publicKey.toHex() to it.jcaPrivate }
            val kem = MlKem.generateKeyPair()
            val identidad = identityKp.publicBundle()
            val caduca = diaUnix(ahoraMs) + DIAS_DE_VALIDEZ
            val bundle = PrekeyBundle(
                identity = identidad,
                signedPrekeyPublic = spk.publicKey,
                oneTimePrekeysPublic = otpPublic,
                kemPublic = kem.publicKey,
                firma = identityKp.sign(mensajeFirmado(identidad, spk.publicKey, kem.publicKey)),
                capacidades = CAP_SOBRE_V4,
                caduca = caduca,
                firmaV3 = identityKp.sign(mensajeFirmadoV3(identidad, spk.publicKey, kem.publicKey, CAP_SOBRE_V4, caduca)),
            )
            return GeneratedBundle(bundle, spk.jcaPrivate, otpPrivate, kem.privateKey, ahoraMs)
        }
    }
}

// Los tres ayudantes de siempre de este paquete, ahora sobre `comun`: mismo
// nombre y mismos bytes, para que el resto de `crypto` no cambie.
internal fun sha256(data: ByteArray): ByteArray = es.secureaudit.p2pmsg.comun.sha256(data)

internal fun sha256Hex(data: ByteArray): String = sha256(data).toHex()

internal fun ByteArray.toHex(): String = aHex()
