package es.secureaudit.p2pmsg.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** El `PrivateKey` de JCA, envuelto para que fuera de aqui sea opaco. */
actual class ClavePrivadaX25519(val jca: PrivateKey)

actual class ClavePrivadaEd25519(val jca: PrivateKey)

actual class ClavePublicaEd25519(val jca: PublicKey)

/**
 * Las primitivas sobre javax.crypto/java.security (JCA). Al usar
 * BouncyCastleProvider, garantizamos que Ed25519 esté disponible
 * independientemente del soporte nativo del dispositivo. Es el codigo que
 * vivia en `CryptoPrimitives.kt` hasta la 2.8, sin mas cambio que el
 * envoltorio de los tipos de clave.
 */
internal actual object Primitivas {

    // SubjectPublicKeyInfo de 44 bytes: SEQUENCE { AlgorithmIdentifier(OID),
    // BIT STRING(clave de 32 bytes) }. La cabecera es fija; solo cambia el OID
    // (1.3.101.112 para Ed25519, 1.3.101.110 para X25519).
    private val ED25519_SPKI_PREFIX =
        byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
    private val X25519_SPKI_PREFIX =
        byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00)

    // ---------------- X25519 ----------------

    actual fun generateX25519(): CryptoPrimitives.X25519KeyPair {
        val kpg = KeyPairGenerator.getInstance("X25519")
        val kp = kpg.generateKeyPair()
        val pubRaw = extractRawXECPublicKey(kp.public)
        val privRaw = extractRawXECPrivateKey(kp.private)
        return CryptoPrimitives.X25519KeyPair(pubRaw, privRaw, ClavePrivadaX25519(kp.private))
    }

    actual fun x25519Agree(privateKey: ClavePrivadaX25519, peerPublicRaw: ByteArray): ByteArray {
        // Un punto de orden pequeno (todo ceros, `01 00…`) hace que JCA lance
        // `InvalidKeyException`; el codigo comun no puede nombrar excepciones de
        // la JVM, asi que aqui se traduce a IllegalArgumentException, que es la
        // otra que `Envelope.acordar` ya trataba (auditoria 2026-09, B-1).
        return try {
            val ka = KeyAgreement.getInstance("X25519")
            ka.init(privateKey.jca)
            ka.doPhase(rawToX25519PublicKey(peerPublicRaw), true)
            ka.generateSecret()
        } catch (e: java.security.GeneralSecurityException) {
            throw IllegalArgumentException("clave X25519 invalida", e)
        }
    }

    /**
     * Reconstruye una clave publica X25519 desde sus 32 bytes raw.
     *
     * Se construye el SubjectPublicKeyInfo (X.509) a mano en vez de usar
     * XECPublicKeySpec porque BouncyCastle -- que la app instala en la
     * posicion 1 de JCA -- no reconoce ese KeySpec y responde "key spec not
     * recognized". El SPKI si lo entienden todos los proveedores, y para
     * X25519 tiene una cabecera fija de 12 bytes seguida de la clave.
     */
    private fun rawToX25519PublicKey(raw: ByteArray): PublicKey {
        require(raw.size == 32) { "Clave publica X25519 raw debe ser de 32 bytes" }
        val kf = KeyFactory.getInstance("X25519")
        return kf.generatePublic(X509EncodedKeySpec(X25519_SPKI_PREFIX + raw))
    }

    private fun extractRawXECPublicKey(pub: PublicKey): ByteArray {
        return try {
            val xecPub = pub as java.security.interfaces.XECPublicKey
            val u = xecPub.u
            val raw = u.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else it }
            val padded = ByteArray(32)
            System.arraycopy(raw, 0, padded, 32 - raw.size, raw.size)
            padded.reversedArray() // little-endian, formato estándar X25519
        } catch (e: Exception) {
            // Fallback para BouncyCastle
            val getEncoded = pub.javaClass.getMethod("getEncoded")
            val encoded = getEncoded.invoke(pub) as ByteArray
            // En X25519 (XDH), el SPKI suele tener 44 bytes, y la clave raw son los últimos 32.
            if (encoded.size == 44) encoded.copyOfRange(12, 44) else encoded
        }
    }

    private fun extractRawXECPrivateKey(priv: PrivateKey): ByteArray {
        return priv.encoded
    }

    actual fun x25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaX25519 =
        ClavePrivadaX25519(KeyFactory.getInstance("X25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8)))

    actual fun x25519PrivateToPkcs8(clave: ClavePrivadaX25519): ByteArray = clave.jca.encoded

    /** Escalar por el punto base, con la aritmetica de BouncyCastle (RFC 7748): es lo que hace el propio generador. */
    actual fun x25519PublicaDe(privadaRaw: ByteArray): ByteArray {
        require(privadaRaw.size == 32) { "Clave privada X25519 raw debe ser de 32 bytes" }
        val publica = ByteArray(32)
        org.bouncycastle.math.ec.rfc7748.X25519.scalarMultBase(privadaRaw, 0, publica, 0)
        return publica
    }

    // ---------------- Ed25519 ----------------

    actual fun generateEd25519(): CryptoPrimitives.Ed25519KeyPair {
        val kpg = KeyPairGenerator.getInstance("Ed25519")
        val kp = kpg.generateKeyPair()

        // BouncyCastle usa BCEdDSAPublicKey, que no siempre implementa EdECPublicKey
        // de la API 33 dependiendo de cómo se resuelva el classpath.
        // Usaremos sus métodos internos para extraer los bytes.
        val pub = kp.public
        val raw = try {
            val edPub = pub as java.security.interfaces.EdECPublicKey
            val point = edPub.point
            val yBytes = point.y.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else it }
            val padded = ByteArray(32)
            System.arraycopy(yBytes, 0, padded, 32 - yBytes.size, yBytes.size)
            val r = padded.reversedArray()
            if (point.isXOdd) r[31] = (r[31].toInt() or 0x80).toByte()
            r
        } catch (e: Exception) {
            // Fallback para BouncyCastle
            val getEncoded = pub.javaClass.getMethod("getEncoded")
            val encoded = getEncoded.invoke(pub) as ByteArray
            // El encoded de Ed25519 en BC suele ser el SubjectPublicKeyInfo de 44 bytes
            // donde los últimos 32 son la clave raw.
            if (encoded.size == 44) encoded.copyOfRange(12, 44) else encoded
        }

        return CryptoPrimitives.Ed25519KeyPair(raw, ClavePrivadaEd25519(kp.private), ClavePublicaEd25519(kp.public))
    }

    actual fun sign(privateKey: ClavePrivadaEd25519, data: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(privateKey.jca)
        signer.update(data)
        return signer.sign()
    }

    actual fun verify(publicKey: ClavePublicaEd25519, data: ByteArray, signature: ByteArray): Boolean {
        return try {
            val verifier = Signature.getInstance("Ed25519")
            verifier.initVerify(publicKey.jca)
            verifier.update(data)
            verifier.verify(signature)
        } catch (e: Exception) {
            false
        }
    }

    actual fun rawToEd25519PublicKey(raw: ByteArray): ClavePublicaEd25519 {
        // Mismo motivo que en rawToX25519PublicKey: EdECPublicKeySpec no lo
        // acepta BouncyCastle, el SPKI si.
        val kf = KeyFactory.getInstance("Ed25519")
        return ClavePublicaEd25519(kf.generatePublic(X509EncodedKeySpec(ED25519_SPKI_PREFIX + raw)))
    }

    actual fun ed25519PrivateFromPkcs8(pkcs8: ByteArray): ClavePrivadaEd25519 =
        ClavePrivadaEd25519(KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8)))

    actual fun ed25519PublicFromX509(x509: ByteArray): ClavePublicaEd25519 =
        ClavePublicaEd25519(KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(x509)))

    actual fun ed25519PrivateToPkcs8(clave: ClavePrivadaEd25519): ByteArray = clave.jca.encoded

    actual fun ed25519PublicToX509(clave: ClavePublicaEd25519): ByteArray = clave.jca.encoded

    // ---------------- HMAC-SHA256, AEAD y azar ----------------

    actual fun hmacSha256(clave: ByteArray, datos: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(clave, "HmacSHA256"))
        return mac.doFinal(datos)
    }

    actual fun chacha20Poly1305Cifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(clave, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    actual fun chacha20Poly1305Descifrar(clave: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(clave, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    /**
     * Bytes aleatorios criptograficos.
     *
     * Se pide en trozos porque el DRBG de BouncyCastle -- que la app instala
     * en la posicion 1 de JCA -- rechaza peticiones de mas de 262144 bits
     * (32 KB) con "Number of bits per request limited to 262144". El padding
     * de los buckets grandes (256 KB y 1 MB) supera ese limite de largo, asi
     * que sin trocear, enviar un adjunto o un dummy grande falla en el
     * dispositivo aunque funcione en la JVM de los tests.
     *
     * El SecureRandom se reutiliza: instanciar un DRBG por llamada es caro y
     * no aporta entropia adicional.
     */
    actual fun randomBytes(n: Int): ByteArray {
        val out = ByteArray(n)
        val chunk = ByteArray(minOf(n, MAX_RANDOM_CHUNK))
        var offset = 0
        while (offset < n) {
            val size = minOf(MAX_RANDOM_CHUNK, n - offset)
            if (size == chunk.size) {
                secureRandom.nextBytes(chunk)
                System.arraycopy(chunk, 0, out, offset, size)
            } else {
                val tail = ByteArray(size)
                secureRandom.nextBytes(tail)
                System.arraycopy(tail, 0, out, offset, size)
            }
            offset += size
        }
        return out
    }

    actual fun argon2id(frase: CharArray, salt: ByteArray, memoriaKib: Int, iteraciones: Int, paralelismo: Int, longitud: Int): ByteArray {
        val generador = Argon2BytesGenerator()
        generador.init(
            Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(memoriaKib)
                .withIterations(iteraciones)
                .withParallelism(paralelismo)
                .withSalt(salt)
                .build(),
        )
        return ByteArray(longitud).also { generador.generateBytes(frase, it) }
    }

    private const val MAX_RANDOM_CHUNK = 32 * 1024

    private val secureRandom by lazy { SecureRandom() }
}
