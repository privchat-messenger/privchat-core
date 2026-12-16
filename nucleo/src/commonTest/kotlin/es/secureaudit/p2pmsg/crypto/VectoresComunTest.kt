package es.secureaudit.p2pmsg.crypto

import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.deHex
import es.secureaudit.p2pmsg.comun.sha256
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Los vectores de docs/diseno-multiplataforma.md §3.5 contra la API comun:
 * en la JVM salen de BouncyCastle y en iOS de la caja `cripto/` de Rust, y
 * tienen que dar los MISMOS bytes, porque son los bytes que cruzan el cable
 * y los que van en una mudanza. Los de ML-KEM/ML-DSA son los del propio
 * proyecto (`cripto/src/bin/kat.rs`); X25519, HKDF y ChaCha20-Poly1305 son
 * los de sus RFC.
 */
class VectoresComunTest {

    @Test
    fun sha256_de_abc() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sha256("abc".encodeToByteArray()).aHex())
        val h = HashSha256()
        h.update("ab".encodeToByteArray(), 0, 2)
        h.update("xcx".encodeToByteArray(), 1, 1)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", h.digest().aHex())
    }

    @Test
    fun x25519_rfc7748() {
        val a = CryptoPrimitives.x25519PrivateFromPkcs8(
            "302e020100300506032b656e04220420".deHex() + "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".deHex(),
        )
        val bPub = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".deHex()
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", CryptoPrimitives.x25519Agree(a, bPub).aHex())
    }

    @Test
    fun x25519_la_pkcs8_vuelve_igual() {
        val par = CryptoPrimitives.generateX25519()
        val otra = CryptoPrimitives.x25519PrivateFromPkcs8(par.privateKeyRaw)
        assertContentEquals(par.privateKeyRaw, CryptoPrimitives.x25519PrivateToPkcs8(otra))
        val ajena = CryptoPrimitives.generateX25519()
        assertContentEquals(CryptoPrimitives.x25519Agree(par.jcaPrivate, ajena.publicKey), CryptoPrimitives.x25519Agree(ajena.jcaPrivate, par.publicKey))
    }

    @Test
    fun ed25519_rfc8032_vector_1() {
        // Semilla, publica y firma del mensaje vacio (RFC 8032 §7.1, TEST 1).
        val pkcs8 = "302e020100300506032b657004220420".deHex() + "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".deHex()
        val privada = CryptoPrimitives.ed25519PrivateFromPkcs8(pkcs8)
        val publica = CryptoPrimitives.rawToEd25519PublicKey("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".deHex())
        val firma = CryptoPrimitives.sign(privada, ByteArray(0))
        assertEquals(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            firma.aHex(),
        )
        assertTrue(CryptoPrimitives.verify(publica, ByteArray(0), firma))
        assertFalse(CryptoPrimitives.verify(publica, byteArrayOf(1), firma))
        val x509 = CryptoPrimitives.ed25519PublicToX509(publica)
        assertEquals("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", x509.aHex())
        assertTrue(CryptoPrimitives.verify(CryptoPrimitives.ed25519PublicFromX509(x509), ByteArray(0), firma))
        // La PKCS#8 que escribe cada plataforma la lee la otra: aqui, la propia.
        val otra = CryptoPrimitives.ed25519PrivateFromPkcs8(CryptoPrimitives.ed25519PrivateToPkcs8(privada))
        assertContentEquals(firma, CryptoPrimitives.sign(otra, ByteArray(0)))
    }

    @Test
    fun hkdf_rfc5869_caso_1() {
        val okm = CryptoPrimitives.hkdf("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".deHex(), "000102030405060708090a0b0c".deHex(), "f0f1f2f3f4f5f6f7f8f9".deHex(), 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm.aHex())
    }

    @Test
    fun hmac_rfc4231_caso_2() {
        val mac = Primitivas.hmacSha256("Jefe".encodeToByteArray(), "what do ya want for nothing?".encodeToByteArray())
        assertEquals("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", mac.aHex())
    }

    @Test
    fun chacha20poly1305_rfc8439() {
        val clave = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f".deHex()
        val nonce = "070000004041424344454647".deHex()
        val aad = "50515253c0c1c2c3c4c5c6c7".deHex()
        val claro = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".encodeToByteArray()
        val cifrado = CryptoPrimitives.aeadCifrarConNonce(clave, nonce, aad, claro)
        assertEquals("1ae10b594f09e26a7e902ecbd0600691", cifrado.copyOfRange(cifrado.size - 16, cifrado.size).aHex())
        assertContentEquals(claro, CryptoPrimitives.aeadDescifrarConNonce(clave, nonce, aad, cifrado))
        val roto = cifrado.copyOf().also { it[3] = (it[3].toInt() xor 1).toByte() }
        assertTrue(runCatching { CryptoPrimitives.aeadDescifrarConNonce(clave, nonce, aad, roto) }.isFailure)
        // El sobre nonce‖ct de aeadEncrypt se abre con aeadDecrypt.
        val paquete = CryptoPrimitives.aeadEncrypt(clave, aad, claro)
        assertEquals(claro.size + 12 + 16, paquete.size)
        assertContentEquals(claro, CryptoPrimitives.aeadDecrypt(clave, aad, paquete))
    }

    @Test
    fun mlkem_768_semilla_fija() {
        val semilla = ByteArray(64) { it.toByte() } // d‖z = 00 01 02 … 3f, como en §3.5
        val pk = MlKem.publicaDeSemilla(semilla)
        assertEquals(MlKem.PUBLIC_KEY_BYTES, pk.size)
        assertEquals("0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9", sha256(pk).aHex())
        val enc = MlKem.encapsulate(pk)
        assertEquals(MlKem.CIPHERTEXT_BYTES, enc.ciphertext.size)
        assertContentEquals(enc.sharedSecret, MlKem.decapsulateConSemilla(semilla, enc.ciphertext))
        // Un texto cifrado ajeno no decapsula al mismo secreto (rechazo implicito).
        val otro = enc.ciphertext.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        assertFalse(enc.sharedSecret.contentEquals(MlKem.decapsulateConSemilla(semilla, otro)))
    }

    @Test
    fun mlkem_768_la_privada_expandida_de_las_prekeys() {
        val par = MlKem.generateKeyPair()
        assertEquals(MlKem.PUBLIC_KEY_BYTES, par.publicKey.size)
        assertEquals(2400, par.privateKey.size)
        val enc = MlKem.encapsulate(par.publicKey)
        assertContentEquals(enc.sharedSecret, MlKem.decapsulate(par.privateKey, enc.ciphertext))
    }

    @Test
    fun mldsa_65_semilla_fija() {
        val semilla = ByteArray(32) { 0x2a }
        val pk = MlDsa.publicaDe(semilla)
        assertEquals(MlDsa.PUBLIC_KEY_BYTES, pk.size)
        assertEquals("b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66", sha256(pk).aHex())
        val mensaje = "PrivChat vector 1".encodeToByteArray()
        val firma = MlDsa.firmar(semilla, mensaje)
        assertEquals(MlDsa.SIGNATURE_BYTES, firma.size)
        assertTrue(MlDsa.verificar(pk, mensaje, firma))
        assertFalse(MlDsa.verificar(pk, "PrivChat vector 2".encodeToByteArray(), firma))
        val generada = MlDsa.generar()
        assertTrue(MlDsa.verificar(generada.publica, mensaje, MlDsa.firmar(generada.semilla, mensaje)))
    }

    @Test
    fun argon2id_los_parametros_del_pin_y_de_la_mudanza() {
        val salt = ByteArray(16) { 0x11 }
        assertEquals(
            "9c6c9eb6d1294f789b96642f690088e381ad31ece7511f4fb98a9ee93ded2939",
            CryptoPrimitives.argon2id("1234".toCharArray(), salt, 64 * 1024, 3, 2, 32).aHex(),
        )
        assertEquals(
            "f02247a1f5ac6edce4354d5fa6fb7e28484a82c95a87818993cc24fba0781cbd",
            CryptoPrimitives.argon2id("1234".toCharArray(), salt, 128 * 1024, 4, 2, 32).aHex(),
        )
    }

    @Test
    fun azar_no_se_repite() {
        val a = CryptoPrimitives.randomBytes(32)
        val b = CryptoPrimitives.randomBytes(32)
        assertFalse(a.contentEquals(b))
        assertEquals(0, CryptoPrimitives.randomBytes(0).size)
    }
}
