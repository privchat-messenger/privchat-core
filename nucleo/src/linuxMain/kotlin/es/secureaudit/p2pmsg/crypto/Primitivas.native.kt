package es.secureaudit.p2pmsg.crypto

/* Relleno del objetivo linuxX64 de vigilancia; ver comun/Plataforma.native.kt. */

private const val PENDIENTE = "nativo: pendiente de B1 (iOS)"

actual class ClavePrivadaX25519

actual class ClavePrivadaEd25519

actual class ClavePublicaEd25519

internal actual object Primitivas {
    actual fun generateX25519(): CryptoPrimitives.X25519KeyPair = TODO(PENDIENTE)
    actual fun x25519Agree(privateKey: ClavePrivadaX25519, peerPublicRaw: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun x25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaX25519 = TODO(PENDIENTE)
    actual fun x25519PrivateToPkcs8(clave: ClavePrivadaX25519): ByteArray = TODO(PENDIENTE)
    actual fun x25519PublicaDe(privadaRaw: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun generateEd25519(): CryptoPrimitives.Ed25519KeyPair = TODO(PENDIENTE)
    actual fun sign(privateKey: ClavePrivadaEd25519, data: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun verify(publicKey: ClavePublicaEd25519, data: ByteArray, signature: ByteArray): Boolean = TODO(PENDIENTE)
    actual fun rawToEd25519PublicKey(raw: ByteArray): ClavePublicaEd25519 = TODO(PENDIENTE)
    actual fun ed25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaEd25519 = TODO(PENDIENTE)
    actual fun ed25519PublicFromX509(x509: ByteArray): ClavePublicaEd25519 = TODO(PENDIENTE)
    actual fun ed25519PrivateToPkcs8(clave: ClavePrivadaEd25519): ByteArray = TODO(PENDIENTE)
    actual fun ed25519PublicToX509(clave: ClavePublicaEd25519): ByteArray = TODO(PENDIENTE)
    actual fun hmacSha256(clave: ByteArray, datos: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun chacha20Poly1305Cifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun chacha20Poly1305Descifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun randomBytes(n: Int): ByteArray = TODO(PENDIENTE)
    actual fun argon2id(frase: CharArray, salt: ByteArray, memoriaKib: Int, iteraciones: Int, paralelismo: Int, longitud: Int): ByteArray = TODO(PENDIENTE)
}

internal actual object MlKemNativo {
    actual fun generarConSemilla(): MlKem.ParConSemilla = TODO(PENDIENTE)
    actual fun publicaDeSemilla(semilla: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun decapsulateConSemilla(semilla: ByteArray, ciphertext: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun generateKeyPair(): MlKem.KeyPair = TODO(PENDIENTE)
    actual fun encapsulate(peerPublicKey: ByteArray): MlKem.Encapsulation = TODO(PENDIENTE)
    actual fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray = TODO(PENDIENTE)
}

internal actual object MlDsaNativo {
    actual fun generar(): MlDsa.KeyPair = TODO(PENDIENTE)
    actual fun publicaDe(semilla: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun firmar(semilla: ByteArray, mensaje: ByteArray): ByteArray = TODO(PENDIENTE)
    actual fun verificar(publica: ByteArray, mensaje: ByteArray, firma: ByteArray): Boolean = TODO(PENDIENTE)
}
