@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.crypto

import es.secureaudit.cripto.pc_aead_cifrar
import es.secureaudit.cripto.pc_aead_descifrar
import es.secureaudit.cripto.pc_argon2id
import es.secureaudit.cripto.pc_azar
import es.secureaudit.cripto.pc_ed25519_firmar
import es.secureaudit.cripto.pc_ed25519_publica
import es.secureaudit.cripto.pc_ed25519_verificar
import es.secureaudit.cripto.pc_hmac_sha256
import es.secureaudit.cripto.pc_mldsa_firmar
import es.secureaudit.cripto.pc_mldsa_publica_de_semilla
import es.secureaudit.cripto.pc_mldsa_verificar
import es.secureaudit.cripto.pc_mlkem_decapsular
import es.secureaudit.cripto.pc_mlkem_decapsular_expandida
import es.secureaudit.cripto.pc_mlkem_encapsular
import es.secureaudit.cripto.pc_mlkem_expandida_de_semilla
import es.secureaudit.cripto.pc_mlkem_publica_de_semilla
import es.secureaudit.cripto.pc_x25519_acordar
import es.secureaudit.cripto.pc_x25519_publica
import es.secureaudit.p2pmsg.comun.ExcepcionDeSeguridad
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned

/*
 * Los `actual` de iOS sobre la caja `cripto/` de Rust (docs/diseno-apple.md,
 * B1; implementacion.md §4.77). Las claves privadas se guardan y viajan en
 * las MISMAS codificaciones que en la JVM —PKCS#8 para privadas, X.509 para
 * publicas—, porque un fichero de mudanza hecho en Android tiene que abrirse
 * en un iPhone con los mismos bytes.
 */

/** La privada X25519: los 32 bytes crudos. */
actual class ClavePrivadaX25519(val bytes: ByteArray) {
    init {
        require(bytes.size == 32)
    }
}

/** La semilla Ed25519 (32 bytes), que es la privada. */
actual class ClavePrivadaEd25519(val bytes: ByteArray) {
    init {
        require(bytes.size == 32)
    }
}

actual class ClavePublicaEd25519(val bytes: ByteArray) {
    init {
        require(bytes.size == 32)
    }
}

// PKCS#8 v1 de una clave de 32 bytes: SEQUENCE { INTEGER 0, AlgorithmIdentifier(OID), OCTET STRING { OCTET STRING(32) } }.
private val PKCS8_X25519 = byteArrayOf(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20)
private val PKCS8_ED25519 = byteArrayOf(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20)
private val SPKI_ED25519 = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

/**
 * Los 32 bytes de una privada PKCS#8, venga en v1 (48 B) o en la v2 de
 * BouncyCastle (con la publica como atributo): se busca el `04 22 04 20` que
 * envuelve la clave y se toman los 32 que siguen.
 */
private fun clavePrivadaDePkcs8(pkcs8: ByteArray, oid: Byte): ByteArray {
    require(pkcs8.size >= 48) { "PKCS#8 de ${pkcs8.size} bytes" }
    require(pkcs8[9] == 0x2b.toByte() && pkcs8[10] == 0x65.toByte() && pkcs8[11] == oid) { "PKCS#8 de otro algoritmo" }
    for (i in 12 until pkcs8.size - 35) {
        if (pkcs8[i] == 0x04.toByte() && pkcs8[i + 1] == 0x22.toByte() && pkcs8[i + 2] == 0x04.toByte() && pkcs8[i + 3] == 0x20.toByte()) {
            return pkcs8.copyOfRange(i + 4, i + 36)
        }
    }
    throw IllegalArgumentException("PKCS#8 sin la clave de 32 bytes")
}

/** Llama a una funcion `pc_*` que escribe en un buffer de [capacidad] y devuelve lo escrito. */
internal inline fun salida(capacidad: Int, f: (CPointer<UByteVar>, ULong) -> Int): ByteArray {
    val out = ByteArray(maxOf(capacidad, 1))
    val n = out.usePinned { p -> f(p.addressOf(0).reinterpret(), capacidad.convert()) }
    if (n < 0) throw ExcepcionDeSeguridad("cripto: fallo $n")
    return out.copyOf(n)
}

/** Un array pineado para pasarlo a C; el vacio se pasa como un byte de relleno con longitud 0. */
internal inline fun <T> ByteArray.enC(f: (CPointer<UByteVar>, ULong) -> T): T {
    val real = if (isEmpty()) ByteArray(1) else this
    return real.usePinned { p -> f(p.addressOf(0).reinterpret(), size.convert()) }
}

internal actual object Primitivas {

    actual fun generateX25519(): CryptoPrimitives.X25519KeyPair {
        val privada = randomBytes(32)
        val publica = privada.enC { pp, _ -> salida(32) { o, c -> pc_x25519_publica(pp, o, c) } }
        return CryptoPrimitives.X25519KeyPair(publica, PKCS8_X25519 + privada, ClavePrivadaX25519(privada))
    }

    actual fun x25519Agree(privateKey: ClavePrivadaX25519, peerPublicRaw: ByteArray): ByteArray {
        require(peerPublicRaw.size == 32) { "Clave publica X25519 raw debe ser de 32 bytes" }
        return privateKey.bytes.enC { pp, _ -> peerPublicRaw.enC { qq, _ -> salida(32) { o, c -> pc_x25519_acordar(pp, qq, o, c) } } }
    }

    actual fun x25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaX25519 = ClavePrivadaX25519(clavePrivadaDePkcs8(pkcs8, 0x6e))

    actual fun x25519PrivateToPkcs8(clave: ClavePrivadaX25519): ByteArray = PKCS8_X25519 + clave.bytes

    actual fun x25519PublicaDe(privadaRaw: ByteArray): ByteArray {
        require(privadaRaw.size == 32) { "Clave privada X25519 raw debe ser de 32 bytes" }
        return privadaRaw.enC { pp, _ -> salida(32) { o, c -> pc_x25519_publica(pp, o, c) } }
    }

    actual fun generateEd25519(): CryptoPrimitives.Ed25519KeyPair {
        val semilla = randomBytes(32)
        val publica = semilla.enC { ss, _ -> salida(32) { o, c -> pc_ed25519_publica(ss, o, c) } }
        return CryptoPrimitives.Ed25519KeyPair(publica, ClavePrivadaEd25519(semilla), ClavePublicaEd25519(publica))
    }

    actual fun sign(privateKey: ClavePrivadaEd25519, data: ByteArray): ByteArray =
        privateKey.bytes.enC { ss, _ -> data.enC { dd, nd -> salida(64) { o, c -> pc_ed25519_firmar(ss, dd, nd, o, c) } } }

    actual fun verify(publicKey: ClavePublicaEd25519, data: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != 64) return false
        return publicKey.bytes.enC { pp, _ -> data.enC { dd, nd -> signature.enC { ff, _ -> pc_ed25519_verificar(pp, dd, nd, ff) } } } == 1
    }

    actual fun rawToEd25519PublicKey(raw: ByteArray): ClavePublicaEd25519 = ClavePublicaEd25519(raw.copyOf())

    actual fun ed25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaEd25519 = ClavePrivadaEd25519(clavePrivadaDePkcs8(pkcs8, 0x70))

    actual fun ed25519PublicFromX509(x509: ByteArray): ClavePublicaEd25519 {
        require(x509.size == 44 && x509.copyOf(12).contentEquals(SPKI_ED25519)) { "SubjectPublicKeyInfo Ed25519 de ${x509.size} bytes" }
        return ClavePublicaEd25519(x509.copyOfRange(12, 44))
    }

    actual fun ed25519PrivateToPkcs8(clave: ClavePrivadaEd25519): ByteArray = PKCS8_ED25519 + clave.bytes

    actual fun ed25519PublicToX509(clave: ClavePublicaEd25519): ByteArray = SPKI_ED25519 + clave.bytes

    actual fun hmacSha256(clave: ByteArray, datos: ByteArray): ByteArray =
        clave.enC { kk, nk -> datos.enC { dd, nd -> salida(32) { o, c -> pc_hmac_sha256(kk, nk, dd, nd, o, c) } } }

    actual fun chacha20Poly1305Cifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        require(clave.size == 32 && nonce.size == 12)
        return clave.enC { kk, _ -> nonce.enC { nn, _ -> aad.enC { aa, na -> plaintext.enC { pp, np ->
            salida(plaintext.size + 16) { o, c -> pc_aead_cifrar(kk, nn, aa, na, pp, np, o, c) }
        } } } }
    }

    actual fun chacha20Poly1305Descifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        require(clave.size == 32 && nonce.size == 12)
        if (ciphertext.size < 16) throw ExcepcionDeSeguridad("AEAD: paquete demasiado corto")
        return clave.enC { kk, _ -> nonce.enC { nn, _ -> aad.enC { aa, na -> ciphertext.enC { cc, nc ->
            salida(ciphertext.size - 16) { o, c -> pc_aead_descifrar(kk, nn, aa, na, cc, nc, o, c) }
        } } } }
    }

    actual fun randomBytes(n: Int): ByteArray {
        if (n == 0) return ByteArray(0)
        val out = ByteArray(n)
        val r = out.usePinned { p -> pc_azar(p.addressOf(0).reinterpret(), n.convert()) }
        if (r != n) throw ExcepcionDeSeguridad("sin generador aleatorio: $r")
        return out
    }

    actual fun argon2id(frase: CharArray, salt: ByteArray, memoriaKib: Int, iteraciones: Int, paralelismo: Int, longitud: Int): ByteArray {
        // BouncyCastle convierte la frase a UTF-8 antes de derivar; aqui igual.
        val bytes = frase.concatToString().encodeToByteArray()
        try {
            return bytes.enC { ff, nf -> salt.enC { ss, ns ->
                salida(longitud) { o, c -> pc_argon2id(ff, nf, ss, ns, memoriaKib.convert(), iteraciones.convert(), paralelismo.convert(), longitud.convert(), o, c) }
            } }
        } finally {
            bytes.fill(0)
        }
    }
}

internal actual object MlKemNativo {

    actual fun generarConSemilla(): MlKem.ParConSemilla {
        val semilla = Primitivas.randomBytes(MlKem.SEMILLA_BYTES)
        return MlKem.ParConSemilla(semilla, publicaDeSemilla(semilla))
    }

    actual fun publicaDeSemilla(semilla: ByteArray): ByteArray =
        semilla.enC { ss, _ -> salida(MlKem.PUBLIC_KEY_BYTES) { o, c -> pc_mlkem_publica_de_semilla(ss, o, c) } }

    actual fun decapsulateConSemilla(semilla: ByteArray, ciphertext: ByteArray): ByteArray =
        semilla.enC { ss, _ -> ciphertext.enC { cc, nc -> salida(32) { o, c -> pc_mlkem_decapsular(ss, cc, nc, o, c) } } }

    /** La privada en forma expandida (2400 B), como la de Bouncy Castle. */
    actual fun generateKeyPair(): MlKem.KeyPair {
        val semilla = Primitivas.randomBytes(MlKem.SEMILLA_BYTES)
        val expandida = semilla.enC { ss, _ -> salida(2400) { o, c -> pc_mlkem_expandida_de_semilla(ss, o, c) } }
        return MlKem.KeyPair(publicaDeSemilla(semilla), expandida)
    }

    actual fun encapsulate(peerPublicKey: ByteArray): MlKem.Encapsulation {
        val ct = ByteArray(MlKem.CIPHERTEXT_BYTES)
        val ss = ByteArray(32)
        val r = peerPublicKey.enC { pp, np ->
            ct.usePinned { pc -> ss.usePinned { ps ->
                pc_mlkem_encapsular(pp, np, pc.addressOf(0).reinterpret(), ct.size.convert(), ps.addressOf(0).reinterpret(), ss.size.convert())
            } }
        }
        if (r < 0) throw ExcepcionDeSeguridad("ML-KEM: encapsular $r")
        return MlKem.Encapsulation(ss, ct)
    }

    actual fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray =
        privateKey.enC { dd, nd -> ciphertext.enC { cc, nc -> salida(32) { o, c -> pc_mlkem_decapsular_expandida(dd, nd, cc, nc, o, c) } } }
}

internal actual object MlDsaNativo {

    actual fun generar(): MlDsa.KeyPair {
        val semilla = Primitivas.randomBytes(MlDsa.SEED_BYTES)
        return MlDsa.KeyPair(publicaDe(semilla), semilla)
    }

    actual fun publicaDe(semilla: ByteArray): ByteArray =
        semilla.enC { ss, _ -> salida(MlDsa.PUBLIC_KEY_BYTES) { o, c -> pc_mldsa_publica_de_semilla(ss, o, c) } }

    actual fun firmar(semilla: ByteArray, mensaje: ByteArray): ByteArray =
        semilla.enC { ss, _ -> mensaje.enC { mm, nm -> salida(MlDsa.SIGNATURE_BYTES) { o, c -> pc_mldsa_firmar(ss, mm, nm, o, c) } } }

    actual fun verificar(publica: ByteArray, mensaje: ByteArray, firma: ByteArray): Boolean =
        publica.enC { pp, np -> mensaje.enC { mm, nm -> firma.enC { ff, nf -> pc_mldsa_verificar(pp, np, mm, nm, ff, nf) } } } == 1
}
