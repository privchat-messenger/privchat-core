package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.MlDsa
import es.secureaudit.p2pmsg.crypto.MlKem
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.aHex

private const val FLAG_HAS_HANDSHAKE = 0x01

/** Etiqueta de dominio del KDF: separa esta clave de cualquier otra del sistema. */
private val SEALED_SENDER_INFO = "privchat-sealed-sender-v1".encodeToByteArray()

/** El primer sobre hibrido (2.2): DH de identidad y ML-KEM contra la KEM de prekey. */
private val SEALED_SENDER_INFO_V2 = "privchat-sealed-sender-v2".encodeToByteArray()

/** El sobre de sesion (2.2): la clave de sobre del ratchet, salada por sobre. */
private val SOBRE_SESION_INFO = "privchat-sobre-sesion-v1".encodeToByteArray()

/**
 * Material publico del X3DH que el iniciador debe retransmitir hasta que el
 * otro extremo conteste. Todo son valores publicos, asi que se puede
 * guardar en la base sin exponer nada que no viaje ya por la red.
 */
data class HandshakeBlock(
    val senderEd25519: ByteArray,
    /**
     * La clave ML-DSA-65 del emisor (1952 bytes). Va aqui porque el receptor
     * deriva el peer_id de las TRES claves y lo compara con el de la
     * cabecera: sin ella no podria saber quien le escribe ni verificar
     * despues ninguna firma suya (listas de grupo, roles). Solo viaja en el
     * primer contacto, como el resto del bloque.
     */
    val senderMlDsa: ByteArray,
    val senderX25519: ByteArray,
    val ephemeralPublic: ByteArray,
    val usedOneTimePrekey: ByteArray?,
    /**
     * Direccion de vuelta del iniciador. Sin esto el receptor puede
     * descifrar el mensaje pero no tiene a donde contestar: en una red p2p
     * no hay servidor que sepa donde encontrar a nadie.
     */
    val senderAddress: String,
    /**
     * Identificador de la invitacion que se uso para iniciar el contacto.
     *
     * Es lo que permite al receptor saber *quien* le escribe la primera vez:
     * el peer_id por si solo es un hash que no ha visto nunca, mientras que
     * este identificador lo emitio el propio receptor al crear la invitacion
     * y lo tiene asociado a un nombre. Va aqui dentro, en la parte sellada del
     * sobre, no en claro.
     */
    val inviteId: String,
    /**
     * Encapsulado ML-KEM de PQXDH (1088 bytes).
     *
     * Va aqui y no en el sobre exterior porque es parte del handshake: solo
     * hace falta mientras el receptor todavia no tiene sesion. Una vez
     * establecida, el handshake deja de adjuntarse y estos 1088 bytes dejan de
     * viajar en cada mensaje.
     */
    val kemCiphertext: ByteArray,
) {
    fun toBytes(): ByteArray {
        val addressBytes = senderAddress.encodeToByteArray()
        require(addressBytes.size <= 0xFFFF) { "Direccion demasiado larga" }
        val inviteIdBytes = inviteId.hexToBytes(Invitation.INVITE_ID_BYTES)
        require(senderMlDsa.size == MlDsa.PUBLIC_KEY_BYTES) { "Clave ML-DSA del emisor con talla invalida" }
        val size = 32 + MlDsa.PUBLIC_KEY_BYTES + 32 + 32 + 1 + (usedOneTimePrekey?.size ?: 0) +
            MlKem.CIPHERTEXT_BYTES + inviteIdBytes.size + 2 + addressBytes.size
        val buf = EscritorBytes(size)
        buf.put(senderEd25519)
        buf.put(senderMlDsa)
        buf.put(senderX25519)
        buf.put(ephemeralPublic)
        buf.put(if (usedOneTimePrekey != null) 1.toByte() else 0.toByte())
        usedOneTimePrekey?.let { buf.put(it) }
        buf.put(kemCiphertext)
        buf.put(inviteIdBytes)
        buf.putShort(addressBytes.size.toShort())
        buf.put(addressBytes)
        return buf.array()
    }

    companion object {
        fun read(buf: LectorBytes): HandshakeBlock {
            val ed = ByteArray(32).also { buf.get(it) }
            val pq = ByteArray(MlDsa.PUBLIC_KEY_BYTES).also { buf.get(it) }
            val x = ByteArray(32).also { buf.get(it) }
            val ephemeral = ByteArray(32).also { buf.get(it) }
            val hasOtp = buf.get().toInt() != 0
            val otp = if (hasOtp) ByteArray(32).also { buf.get(it) } else null
            val kemCiphertext = ByteArray(MlKem.CIPHERTEXT_BYTES).also { buf.get(it) }
            val inviteId = ByteArray(Invitation.INVITE_ID_BYTES).also { buf.get(it) }.toHex()
            val addressLength = buf.short.toInt() and 0xFFFF
            val address = ByteArray(addressLength).also { buf.get(it) }
            return HandshakeBlock(
                senderEd25519 = ed,
                senderMlDsa = pq,
                senderX25519 = x,
                ephemeralPublic = ephemeral,
                usedOneTimePrekey = otp,
                senderAddress = address.decodeToString(),
                inviteId = inviteId,
                kemCiphertext = kemCiphertext,
            )
        }

        fun fromBytes(bytes: ByteArray): HandshakeBlock = read(LectorBytes(bytes))
    }
}

class EnvelopeError(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Sobre exterior con **sealed sender**: lo unico legible sin ser el
 * destinatario es un campo de 32 bytes que cambia en cada sobre.
 *
 *   version(1) | campo(32) | len_cabecera(2) | cabecera_sellada | session_bytes
 *
 * La cabecera sellada contiene quien envia (`sender_peer_id` y, en el primer
 * contacto, el bloque de handshake con sus claves de identidad y su
 * direccion de vuelta).
 *
 * ## Tres formas de sellarla, y el receptor no sabe cual hasta que abre
 *
 * - **A la identidad** (1.x, 2.0, 2.1): `campo` es una X25519 efimera y la
 *   clave es `HKDF(X25519(efimera, identidad_X25519_del_destinatario))`. Es el
 *   camino del **primer sobre** de una relacion (no hay sesion) y el de un
 *   contacto que aun no ha dicho que abre sobres de sesion.
 * - **De sesion** (2.2, docs/diseno-cierre-criptografia.md §3): `campo` es una
 *   sal aleatoria y la clave es `HKDF(clave_de_sobre_del_ratchet, sal)`. La
 *   clave de sobre sale del paso de raiz, asi que la cabecera hereda lo que
 *   la identidad no tiene: secreto hacia delante, curacion y resistencia
 *   cuantica. **Mismo formato y mismo tamano**; la unica diferencia esta en
 *   que hay en los 32 bytes, y desde fuera son igual de aleatorios.
 * - **Hibrida** (2.2, §4; version 4, solo el primer sobre a quien publico
 *   que sabe abrirlo): `campo` es la efimera y detras va un encapsulado
 *   ML-KEM contra la KEM de prekey del destinatario; la clave es
 *   `HKDF(X25519 ‖ ss_kem)`. +1088 bytes en ese unico sobre.
 *
 * Por que importa aunque el transporte sea un servicio onion directo: los
 * circuitos de Tor se negocian con X25519, y quien grabe hoy ese trafico lo
 * abre el dia que exista un ordenador cuantico util. Entonces ve los sobres.
 * Con la cabecera sellada a la identidad, ve tambien **quien escribio a
 * quien**, hacia atras; con la de sesion, no. Y sin secreto hacia delante,
 * quien obtuviera la X25519 de identidad abriria cada cabecera pasada que
 * alguien hubiera conservado.
 *
 * Lo que las tres conservan: dos sobres no se pueden enlazar entre si (el
 * campo de 32 bytes es nuevo en cada uno), y `session_bytes` viaja fuera del
 * sellado —ya va cifrado y autenticado por el Double Ratchet— pero queda
 * atado a la cabecera por el AAD, de modo que nadie puede recortar la
 * cabecera de un sobre y pegarla en otro.
 *
 * Limite que se queda, dicho: la X25519 de identidad sigue abriendo el
 * primer sobre de cada relacion (la version 3) y el metadato de ese sobre
 * no tiene secreto hacia delante. Es uno por relacion.
 */
data class Envelope(
    val senderPeerId: String,
    val handshake: HandshakeBlock?,
    val sessionBytes: ByteArray,
) {
    /**
     * Lo que sale de abrir: el sobre y, si lo abrio la clave de sesion de un
     * contacto, cual. Null en [contacto] = la abrio la identidad (primer
     * sobre, o un contacto que sella a la identidad).
     */
    class Abierto(val sobre: Envelope, val contacto: String?)

    companion object {
        /**
         * 3 desde PrivChat 2.0 (docs/diseno-firmas-postcuanticas.md §4.4). El
         * byte existe para que el corte con 1.x sea limpio: un cliente viejo
         * descarta el sobre aqui, con «version no soportada», en vez de fallar
         * el AEAD y contar el fallo como una sesion rota. La 2.2 **no lo sube**
         * para el sobre de sesion: nadie que no sepa abrirlo lo recibe.
         */
        const val VERSION: Byte = 3

        /** El primer sobre hibrido (2.2, §4.2). Una 2.1 lo descarta por version, y por eso solo se manda a quien publico que lo abre. */
        const val VERSION_HIBRIDO: Byte = 4

        /**
         * La version del sobre de 1.x. Solo la usa la despedida de la
         * migracion (docs/diseno-firmas-postcuanticas.md §6.1): un ultimo
         * mensaje que un cliente 1.x pueda abrir. Se queda mientras exista la
         * despedida, que se decidio conservar en la 2.1 («es muy
         * pronto»); [abrir] la rechaza.
         */
        const val VERSION_1X: Byte = 2
        private const val PEER_ID_BYTES = 16

        /**
         * A la identidad: el sobre de siempre.
         *
         * @param recipientX25519Public clave publica X25519 de identidad del
         *   destinatario, la que viaja en su invitacion.
         */
        fun seal(
            recipientX25519Public: ByteArray,
            senderPeerId: String,
            handshake: HandshakeBlock?,
            sessionBytes: ByteArray,
            /** Solo la despedida de la migracion pasa [VERSION_1X]. */
            version: Byte = VERSION,
        ): ByteArray {
            val ephemeral = CryptoPrimitives.generateX25519()
            val key = deriveKey(
                CryptoPrimitives.x25519Agree(ephemeral.jcaPrivate, recipientX25519Public),
                ephemeral.publicKey,
            )
            return montar(version, ephemeral.publicKey, null, key, senderPeerId, handshake, sessionBytes)
        }

        /**
         * De sesion (2.2): con la clave de sobre de la epoca de envio del
         * ratchet. Sin handshake a proposito: quien tiene clave de sesion ya
         * tiene sesion, y quien no, recibe [seal].
         */
        fun sealConClaveDeSesion(claveSobre: ByteArray, senderPeerId: String, sessionBytes: ByteArray): ByteArray {
            require(claveSobre.size == 32) { "Clave de sobre de ${claveSobre.size} bytes" }
            val sal = CryptoPrimitives.randomBytes(32)
            val key = claveDeSesion(claveSobre, sal)
            return montar(VERSION, sal, null, key, senderPeerId, null, sessionBytes)
        }

        /**
         * Hibrido (2.2, sobre v4): el primer sobre a quien publico en su
         * invitacion (v5) que lo abre. La clave mezcla el DH de identidad y un
         * encapsulado ML-KEM contra su KEM de prekey; sin las dos cosas no se
         * abre, tampoco con un ordenador cuantico.
         */
        fun sealHibrido(
            recipientX25519Public: ByteArray,
            recipientKemPublic: ByteArray,
            senderPeerId: String,
            handshake: HandshakeBlock?,
            sessionBytes: ByteArray,
        ): ByteArray {
            val ephemeral = CryptoPrimitives.generateX25519()
            val dh = CryptoPrimitives.x25519Agree(ephemeral.jcaPrivate, recipientX25519Public)
            val kem = MlKem.encapsulate(recipientKemPublic)
            val key = claveHibrida(dh, kem.sharedSecret, ephemeral.publicKey)
            return montar(VERSION_HIBRIDO, ephemeral.publicKey, kem.ciphertext, key, senderPeerId, handshake, sessionBytes)
        }

        /** Abre solo a la identidad: lo que hacia una 2.1. Lo usan las pruebas y quien no tiene sesiones. */
        fun open(myX25519Private: ClavePrivadaX25519, bytes: ByteArray): Envelope =
            abrir(bytes, emptyList(), myX25519Private, emptyList()).sobre

        /**
         * Abre un sobre venga como venga (2.2, §3.2):
         *
         * 1. Version 3: primero las claves de sesion de cada contacto
         *    ([candidatos], del mas reciente al mas antiguo; cada prueba es un
         *    HKDF y un AEAD de 17 bytes), y si ninguna abre, la X25519 de
         *    identidad como siempre.
         * 2. Version 4: la identidad y cada privada KEM de prekey conservada
         *    ([kemPrivadas], de la generacion mas nueva a la mas vieja).
         *
         * Un sobre abierto con la clave de sesion de un contacto tiene que
         * decir en su cabecera que es de ese contacto: si no, alguien esta
         * reutilizando una clave que no le corresponde y se rechaza.
         */
        fun abrir(
            bytes: ByteArray,
            candidatos: List<Pair<String, List<ByteArray>>>,
            myX25519Private: ClavePrivadaX25519,
            kemPrivadas: List<ByteArray>,
        ): Abierto {
            try {
                val buf = LectorBytes(bytes)
                val version = buf.get()
                if (version != VERSION && version != VERSION_HIBRIDO) throw EnvelopeError("Version de sobre no soportada: $version")

                val campo = ByteArray(32).also { buf.get(it) }
                val kemCt = if (version == VERSION_HIBRIDO) ByteArray(MlKem.CIPHERTEXT_BYTES).also { buf.get(it) } else null
                val sealedLength = buf.short.toInt() and 0xFFFF
                if (buf.remaining() < sealedLength) throw EnvelopeError("Sobre truncado")
                val sealedHeader = ByteArray(sealedLength).also { buf.get(it) }
                val sessionBytes = ByteArray(buf.remaining()).also { buf.get(it) }
                val aad = bindingAad(sessionBytes)

                if (version == VERSION) {
                    for ((contacto, claves) in candidatos) {
                        for (clave in claves) {
                            val header = intentar(claveDeSesion(clave, campo), aad, sealedHeader) ?: continue
                            val sobre = leerCabecera(header, sessionBytes)
                            if (sobre.senderPeerId != contacto) throw EnvelopeError("Sobre de sesion con una cabecera que no es de su contacto")
                            return Abierto(sobre, contacto)
                        }
                    }
                    val key = deriveKey(acordar(myX25519Private, campo), campo)
                    val header = intentar(key, aad, sealedHeader)
                        // O no es para nosotros, o alguien lo ha manipulado. Desde
                        // fuera esos dos casos son indistinguibles, que es justo lo
                        // que se busca.
                        ?: throw EnvelopeError("La cabecera sellada no se pudo abrir")
                    return Abierto(leerCabecera(header, sessionBytes), null)
                }

                val dh = acordar(myX25519Private, campo)
                for (kemPrivada in kemPrivadas) {
                    // ML-KEM no lanza con un encapsulado ajeno: devuelve un secreto
                    // distinto. Lo que decide es el AEAD.
                    val ss = MlKem.decapsulate(kemPrivada, kemCt!!)
                    val header = intentar(claveHibrida(dh, ss, campo), aad, sealedHeader) ?: continue
                    return Abierto(leerCabecera(header, sessionBytes), null)
                }
                throw EnvelopeError("La cabecera sellada (hibrida) no se pudo abrir")
            } catch (e: EnvelopeError) {
                throw e
            } catch (e: FaltanBytes) {
                throw EnvelopeError("Sobre truncado", e)
            }
        }

        private fun montar(
            version: Byte,
            campo: ByteArray,
            kemCt: ByteArray?,
            key: ByteArray,
            senderPeerId: String,
            handshake: HandshakeBlock?,
            sessionBytes: ByteArray,
        ): ByteArray {
            val idBytes = senderPeerId.peerIdToBytes()
            val handshakeBytes = handshake?.toBytes() ?: ByteArray(0)
            val header = EscritorBytes(1 + idBytes.size + handshakeBytes.size).apply {
                put(if (handshake != null) FLAG_HAS_HANDSHAKE.toByte() else 0)
                put(idBytes)
                put(handshakeBytes)
            }.array()

            val sealedHeader = CryptoPrimitives.aeadEncrypt(key, bindingAad(sessionBytes), header)
            require(sealedHeader.size <= 0xFFFF) { "Cabecera sellada demasiado grande" }

            val buf = EscritorBytes(1 + 32 + (kemCt?.size ?: 0) + 2 + sealedHeader.size + sessionBytes.size)
            buf.put(version)
            buf.put(campo)
            kemCt?.let { buf.put(it) }
            buf.putShort(sealedHeader.size.toShort())
            buf.put(sealedHeader)
            buf.put(sessionBytes)
            return buf.array()
        }

        /**
         * El acuerdo X25519 con el campo del sobre. Un punto de orden pequeno
         * (todo ceros, `01 00…`) hace que JCA lance `InvalidKeyException`, que
         * no es ninguna de las excepciones que [abrir] promete; se convierte en
         * un sobre que no abre, que es lo que es (auditoria 2026-09, B-1).
         */
        private fun acordar(priv: ClavePrivadaX25519, campo: ByteArray): ByteArray = try {
            CryptoPrimitives.x25519Agree(priv, campo)
        } catch (e: IllegalArgumentException) {
            // Tambien la InvalidKeyException de JCA: la plataforma la traduce a esta.
            throw EnvelopeError("El campo del sobre no es una clave X25519 valida")
        }

        private fun intentar(key: ByteArray, aad: ByteArray, sealedHeader: ByteArray): ByteArray? =
            try {
                CryptoPrimitives.aeadDecrypt(key, aad, sealedHeader)
            } catch (e: Exception) {
                null
            }

        private fun leerCabecera(header: ByteArray, sessionBytes: ByteArray): Envelope {
            val headerBuf = LectorBytes(header)
            val flags = headerBuf.get().toInt()
            val idBytes = ByteArray(PEER_ID_BYTES).also { headerBuf.get(it) }
            val handshake =
                if (flags and FLAG_HAS_HANDSHAKE != 0) HandshakeBlock.read(headerBuf) else null
            return Envelope(idBytes.aHex(), handshake, sessionBytes)
        }

        private fun deriveKey(sharedSecret: ByteArray, ephemeralPublic: ByteArray): ByteArray =
            CryptoPrimitives.hkdf(
                ikm = sharedSecret,
                salt = ephemeralPublic,
                info = SEALED_SENDER_INFO,
                length = 32,
            )

        private fun claveDeSesion(claveSobre: ByteArray, sal: ByteArray): ByteArray =
            CryptoPrimitives.hkdf(ikm = claveSobre, salt = sal, info = SOBRE_SESION_INFO, length = 32)

        private fun claveHibrida(dh: ByteArray, ssKem: ByteArray, ephemeralPublic: ByteArray): ByteArray =
            CryptoPrimitives.hkdf(ikm = dh + ssKem, salt = ephemeralPublic, info = SEALED_SENDER_INFO_V2, length = 32)

        /**
         * Ata la cabecera a este `session_bytes` concreto. Sin esto, se podria
         * recortar la cabecera de un sobre y pegarla delante del contenido de
         * otro.
         */
        private fun bindingAad(sessionBytes: ByteArray): ByteArray =
            es.secureaudit.p2pmsg.comun.sha256(sessionBytes)

        private fun String.peerIdToBytes(): ByteArray {
            require(length == PEER_ID_BYTES * 2) { "peer_id debe tener ${PEER_ID_BYTES * 2} caracteres hex" }
            return ByteArray(PEER_ID_BYTES) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        }
    }
}

/**
 * AAD de la conversacion: SHA-256 del contexto de sesion, como pide el
 * documento de diseño (§5.3, "el AAD se ata al hash de la sesion").
 *
 * Va autenticada por el AEAD de cada mensaje, asi que ata el paquete a un
 * par concreto de peers y a una version de protocolo: un sobre reenviado a
 * otro destinatario no descifra aunque el atacante conserve el ciphertext
 * intacto.
 *
 * Se usan los peer_id y no las direcciones .onion (que es lo que sugiere el
 * documento) porque la direccion puede cambiar -- un hidden service se
 * republica -- mientras que el peer_id es el hash de la clave de identidad y
 * no cambia nunca. Atar el AAD a algo mutable dejaria indescifrables los
 * mensajes en vuelo cada vez que un peer rotase su direccion.
 */
fun conversationAad(senderPeerId: String, recipientPeerId: String): ByteArray {
    val context = "privchat/v1|$senderPeerId|$recipientPeerId".encodeToByteArray()
    return es.secureaudit.p2pmsg.comun.sha256(context)
}
