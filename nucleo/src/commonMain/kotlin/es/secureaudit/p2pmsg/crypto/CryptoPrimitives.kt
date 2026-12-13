package es.secureaudit.p2pmsg.crypto

/**
 * Una clave privada X25519 **en la forma nativa de la plataforma** (en la
 * JVM, el `PrivateKey` de JCA). Fuera de `crypto` es opaca: se genera, se
 * guarda como PKCS#8 y se le pide un acuerdo; nadie mira dentro. Es lo que
 * permite que el ratchet, X3DH y las prekeys sean codigo comun sin que la
 * JVM asome (docs/diseno-multiplataforma.md §4.2, «el tipo opaco de clave»).
 */
expect class ClavePrivadaX25519

expect class ClavePrivadaEd25519

expect class ClavePublicaEd25519

/**
 * Lo que cada plataforma implementa de verdad: la curva, la firma, el AEAD,
 * el HMAC y el generador. En la JVM es JCA con BouncyCastle
 * (`Primitivas.jvm.kt`, el mismo codigo que habia en este fichero hasta la
 * 2.8); en iOS sera Rust por FFI con los mismos vectores de prueba.
 */
internal expect object Primitivas {
    fun generateX25519(): CryptoPrimitives.X25519KeyPair
    fun x25519Agree(privateKey: ClavePrivadaX25519, peerPublicRaw: ByteArray): ByteArray
    fun x25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaX25519
    fun x25519PrivateToPkcs8(clave: ClavePrivadaX25519): ByteArray
    /** La publica X25519 (32 bytes) de una privada dada como sus 32 bytes crudos (la clave de copia, derivada de una frase). */
    fun x25519PublicaDe(privadaRaw: ByteArray): ByteArray

    fun generateEd25519(): CryptoPrimitives.Ed25519KeyPair
    fun sign(privateKey: ClavePrivadaEd25519, data: ByteArray): ByteArray
    fun verify(publicKey: ClavePublicaEd25519, data: ByteArray, signature: ByteArray): Boolean
    fun rawToEd25519PublicKey(raw: ByteArray): ClavePublicaEd25519
    fun ed25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaEd25519
    fun ed25519PublicFromX509(x509: ByteArray): ClavePublicaEd25519
    fun ed25519PrivateToPkcs8(clave: ClavePrivadaEd25519): ByteArray
    fun ed25519PublicToX509(clave: ClavePublicaEd25519): ByteArray

    fun hmacSha256(clave: ByteArray, datos: ByteArray): ByteArray

    /** ChaCha20-Poly1305 con nonce de 12 bytes; devuelve ciphertext ‖ tag. */
    fun chacha20Poly1305Cifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray

    /** El inverso. Lanza si la etiqueta no cuadra. */
    fun chacha20Poly1305Descifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray

    /** Bytes aleatorios criptograficos. */
    fun randomBytes(n: Int): ByteArray

    /** Argon2id version 1.3, salida de [longitud] bytes. */
    fun argon2id(frase: CharArray, salt: ByteArray, memoriaKib: Int, iteraciones: Int, paralelismo: Int, longitud: Int): ByteArray
}

/**
 * Capa de primitivas — deliberadamente fina. Lo que hay aqui es la parte que
 * no depende de la plataforma (HKDF sobre HMAC, el formato nonce ‖ ciphertext
 * del AEAD) y la API que usa el resto de `:nucleo`; lo que si depende va en
 * [Primitivas]. Los nombres se conservan tal cual desde la 1.0 porque los
 * usan cuarenta ficheros y las pruebas de la app.
 */
object CryptoPrimitives {

    // ---------------- X25519 (Diffie-Hellman) ----------------

    /**
     * @param privateKeyRaw la privada serializada (PKCS#8), para guardarla.
     * @param jcaPrivate la misma clave en la forma nativa, para usarla. El
     *   nombre es de cuando solo habia JCA; se conserva porque lo usan las
     *   pruebas de la app.
     */
    data class X25519KeyPair(val publicKey: ByteArray, val privateKeyRaw: ByteArray, val jcaPrivate: ClavePrivadaX25519)

    fun generateX25519(): X25519KeyPair = Primitivas.generateX25519()

    /** Equivalente a sodium.crypto_scalarmult(priv, pub). */
    fun x25519Agree(privateKey: ClavePrivadaX25519, peerPublicRaw: ByteArray): ByteArray =
        Primitivas.x25519Agree(privateKey, peerPublicRaw)

    // ---------------- Ed25519 (identidad / firma) ----------------

    data class Ed25519KeyPair(val publicKeyRaw: ByteArray, val jcaPrivate: ClavePrivadaEd25519, val jcaPublic: ClavePublicaEd25519)

    fun generateEd25519(): Ed25519KeyPair = Primitivas.generateEd25519()

    fun sign(privateKey: ClavePrivadaEd25519, data: ByteArray): ByteArray = Primitivas.sign(privateKey, data)

    /** Nunca lanza: una firma que no cuadra, o que ni siquiera tiene forma de firma, es `false`. */
    fun verify(publicKey: ClavePublicaEd25519, data: ByteArray, signature: ByteArray): Boolean =
        Primitivas.verify(publicKey, data, signature)

    /**
     * Reconstruye una clave publica Ed25519 a partir de los 32 bytes raw
     * (formato estandar: coordenada y little-endian con el bit alto del
     * ultimo byte como signo de x) — necesario porque las claves publicas de
     * otros peers llegan como bytes, no como objetos de este proceso.
     */
    fun rawToEd25519PublicKey(raw: ByteArray): ClavePublicaEd25519 {
        require(raw.size == 32) { "Clave pública Ed25519 raw debe ser de 32 bytes" }
        return Primitivas.rawToEd25519PublicKey(raw)
    }

    // ---------------- Reconstruccion de claves persistidas ----------------
    //
    // Las claves privadas propias no viajan por la red, pero si tienen que
    // sobrevivir al cierre de la app (ver storage/IdentityStore). Se
    // guardan en las codificaciones estandar -- PKCS#8 para privadas, X.509
    // (SubjectPublicKeyInfo) para publicas -- porque son las unicas que
    // toda plataforma entiende sin depender de que exponga los 32 bytes raw.

    fun ed25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaEd25519 = Primitivas.ed25519PrivateFromPkcs8(pkcs8)

    fun ed25519PublicFromX509(x509: ByteArray): ClavePublicaEd25519 = Primitivas.ed25519PublicFromX509(x509)

    fun x25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaX25519 = Primitivas.x25519PrivateFromPkcs8(pkcs8)

    fun x25519PrivateToPkcs8(clave: ClavePrivadaX25519): ByteArray = Primitivas.x25519PrivateToPkcs8(clave)

    /** PKCS#8 de una privada X25519 dada en crudo: la cabecera fija de 16 bytes y los 32 de la clave. */
    fun x25519PrivateFromRaw(raw: ByteArray): ClavePrivadaX25519 {
        require(raw.size == 32) { "Clave privada X25519 raw debe ser de 32 bytes" }
        return Primitivas.x25519PrivateFromPkcs8(PKCS8_X25519_PREFIJO + raw)
    }

    /** La publica de una privada X25519 dada en crudo. */
    fun x25519PublicaDe(privadaRaw: ByteArray): ByteArray = Primitivas.x25519PublicaDe(privadaRaw)

    private val PKCS8_X25519_PREFIJO = byteArrayOf(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20)

    fun ed25519PrivateToPkcs8(clave: ClavePrivadaEd25519): ByteArray = Primitivas.ed25519PrivateToPkcs8(clave)

    fun ed25519PublicToX509(clave: ClavePublicaEd25519): ByteArray = Primitivas.ed25519PublicToX509(clave)

    // ---------------- HKDF (RFC 5869) sobre HMAC-SHA256 ----------------
    // Se implementa sobre HMAC, que es exactamente lo que hacen las
    // librerias "de verdad" (incluida la que usa `cryptography` en Python).
    // Es codigo comun: la unica primitiva que necesita es el HMAC.

    private const val HASH_LEN = 32 // SHA-256

    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        return Primitivas.hmacSha256(effectiveSalt, ikm)
    }

    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val n = (length + HASH_LEN - 1) / HASH_LEN
        require(n <= 255) { "HKDF: longitud solicitada demasiado grande" }
        var previous = ByteArray(0)
        val output = ByteArray(n * HASH_LEN)
        for (i in 1..n) {
            previous = Primitivas.hmacSha256(prk, previous + info + byteArrayOf(i.toByte()))
            previous.copyInto(output, (i - 1) * HASH_LEN, 0, HASH_LEN)
        }
        return output.copyOf(length)
    }

    /** HMAC-SHA256 (el toque autenticado, 2.22.2, ToqueSesion). */
    fun hmacSha256(clave: ByteArray, datos: ByteArray): ByteArray = Primitivas.hmacSha256(clave, datos)

    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        return hkdfExpand(hkdfExtract(salt, ikm), info, length)
    }

    // ---------------- AEAD: ChaCha20-Poly1305, nonce ALEATORIO ----------------
    //
    // Nonce de 96 bits generado con el generador criptografico en cada
    // cifrado, y transportado junto al ciphertext (12 bytes de nonce +
    // ciphertext+tag).
    //
    // Nota técnica honesta: como cada `message_key` del Double Ratchet se
    // usa una sola vez, un nonce FIJO ya sería seguro en teoría (no existen
    // dos cifrados bajo la misma combinación clave+nonce). El nonce
    // aleatorio no mejora esa garantía puntual, pero sí da defensa en
    // profundidad real: si algún día una `message_key` se reutilizara por
    // un bug en otra parte del sistema (por ejemplo, un fallo al persistir
    // el avance del ratchet), un nonce fijo revelaría esa reutilización de
    // inmediato (XOR de dos plaintexts recuperable), mientras que un nonce
    // aleatorio la hace mucho más difícil de explotar. El costo es
    // pequeño: 12 bytes extra por paquete, y el riesgo de colisión de
    // nonces de 96 bits al azar es despreciable mientras no se cifren
    // miles de millones de mensajes bajo la misma clave (que nunca ocurre
    // aquí, dado que cada clave es de un solo uso).

    fun aeadEncrypt(messageKey: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = randomBytes(12)
        return nonce + Primitivas.chacha20Poly1305Cifrar(messageKey, nonce, aad, plaintext)
    }

    fun aeadDecrypt(messageKey: ByteArray, aad: ByteArray, nonceAndCiphertext: ByteArray): ByteArray {
        require(nonceAndCiphertext.size > 12) { "Paquete AEAD demasiado corto: falta nonce o ciphertext" }
        val nonce = nonceAndCiphertext.copyOfRange(0, 12)
        val ciphertext = nonceAndCiphertext.copyOfRange(12, nonceAndCiphertext.size)
        return Primitivas.chacha20Poly1305Descifrar(messageKey, nonce, aad, ciphertext)
    }

    /**
     * Argon2id (version 1.3) sobre una frase o PIN: lo que protege el sello del
     * escritorio, el material de la base con PIN y el fichero de mudanza.
     * Los parametros los pone cada uso; la receta es una sola.
     */
    fun argon2id(
        frase: CharArray,
        salt: ByteArray,
        memoriaKib: Int,
        iteraciones: Int,
        paralelismo: Int,
        longitud: Int = 32,
    ): ByteArray {
        require(memoriaKib > 0 && iteraciones > 0 && paralelismo > 0 && longitud > 0)
        return Primitivas.argon2id(frase, salt, memoriaKib, iteraciones, paralelismo, longitud)
    }

    /**
     * ChaCha20-Poly1305 con el nonce puesto por quien llama (ContentVault deriva
     * uno por trozo de una base aleatoria). Devuelve ciphertext ‖ etiqueta.
     */
    fun aeadCifrarConNonce(clave: ByteArray, nonce: ByteArray, aad: ByteArray, claro: ByteArray): ByteArray {
        require(nonce.size == 12) { "nonce de ${nonce.size} bytes" }
        return Primitivas.chacha20Poly1305Cifrar(clave, nonce, aad, claro)
    }

    /** El inverso. Lanza si la etiqueta no cuadra. */
    fun aeadDescifrarConNonce(clave: ByteArray, nonce: ByteArray, aad: ByteArray, cifrado: ByteArray): ByteArray {
        require(nonce.size == 12) { "nonce de ${nonce.size} bytes" }
        return Primitivas.chacha20Poly1305Descifrar(clave, nonce, aad, cifrado)
    }

    /** Bytes aleatorios criptograficos, en la cantidad que sea (ver el `actual`). */
    fun randomBytes(n: Int): ByteArray {
        require(n >= 0) { "No se pueden pedir $n bytes" }
        return Primitivas.randomBytes(n)
    }

    /**
     * Un entero uniforme en `[0, limite)` del generador criptografico, **sin
     * sesgo**: lo que hacia `SecureRandom.nextInt(bound)`. Se descartan los
     * valores de la franja alta que no dividen exacto, en vez de tomar el
     * modulo, porque el modulo favoreceria los valores bajos y esto decide la
     * forma del relleno que ve la red (auditoria 2026-09, B-4).
     */
    fun randomInt(limite: Int): Int {
        require(limite > 0) { "limite $limite" }
        val tope = Int.MAX_VALUE - (Int.MAX_VALUE % limite)
        while (true) {
            val b = Primitivas.randomBytes(4)
            val v = ((b[0].toInt() and 0x7f) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
                ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
            if (v < tope) return v % limite
        }
    }
}
