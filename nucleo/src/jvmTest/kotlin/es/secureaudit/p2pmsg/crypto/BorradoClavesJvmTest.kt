package es.secureaudit.p2pmsg.crypto

import es.secureaudit.p2pmsg.storage.DatabaseKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Lote de endurecimiento, punto 5 (idea de Molly §3.6): cada sitio donde se
 * añadió un `borrar()` deja el material de clave a ceros. Una prueba por sitio.
 *
 * Lo que estas pruebas NO afirman, y por qué: las claves privadas de la
 * plataforma (`ClavePrivadaX25519`, `ClavePrivadaEd25519`: `PrivateKey` de
 * JCA) no se pueden borrar y no se tocan; lo dice `IdentityKeyPair.borrar`.
 */
class BorradoClavesJvmTest {

    private fun ceros(b: ByteArray?) = b != null && b.all { it == 0.toByte() }

    @Test
    fun lasClavesDeLaBaseQuedanALimpio() {
        val claves = DatabaseKey.Keys(
            databasePassphrase = "0123456789abcdef".toCharArray(),
            contentKey = CryptoPrimitives.randomBytes(32),
        )
        assertFalse(claves.borrada())
        claves.borrar()
        assertTrue(claves.borrada())
        assertTrue(ceros(claves.contentKey))
        assertEquals(" ".repeat(16), String(claves.databasePassphrase))
    }

    @Test
    fun laIdentidadBorraSuSemillaYLaX25519Serializada() {
        val id = IdentityKeyPair.generate()
        assertFalse(ceros(id.mlDsaSemilla))
        assertFalse(ceros(id.x25519.privateKeyRaw))
        id.borrar()
        assertTrue(ceros(id.mlDsaSemilla))
        assertTrue(ceros(id.x25519.privateKeyRaw))
    }

    @Test
    fun lasPrekeysBorranLaPrivadaMlKem() {
        val id = IdentityKeyPair.generate()
        val gen = PrekeyBundle.generate(id, numOneTime = 2)
        val almacen = PrekeysEnMemoria(gen)
        almacen.nuevaOtp("abcd")
        assertFalse(ceros(gen.kemPrivate))
        almacen.olvidarClaves()
        assertTrue(ceros(gen.kemPrivate))
    }

    @Test
    fun elRatchetEnteroQuedaACeros() {
        // Una sesion recien iniciada: raiz, cadena de envio, claves de cabecera
        // y de sobre de las dos epocas; se le añaden a mano una omitida y los
        // secretos PQ, que en una sesion viva aparecen con el primer paso.
        val secretos = SessionSecrets(
            rootKey = CryptoPrimitives.randomBytes(32),
            headerKeyIniciador = CryptoPrimitives.randomBytes(32),
            headerKeyReceptor = CryptoPrimitives.randomBytes(32),
            sobreIniciador = CryptoPrimitives.randomBytes(32),
            sobreReceptor = CryptoPrimitives.randomBytes(32),
        )
        val b = CryptoPrimitives.generateX25519()
        val a = RatchetState.initSender(secretos, b.publicKey)
        a.skippedKeys += SkippedKey(CryptoPrimitives.randomBytes(32), 1, CryptoPrimitives.randomBytes(32), CryptoPrimitives.randomBytes(32))
        a.pq.mi.semilla = CryptoPrimitives.randomBytes(64)
        a.pq.mi.ssPendiente = CryptoPrimitives.randomBytes(32)
        a.pq.su.ssPendiente = CryptoPrimitives.randomBytes(32)
        assertFalse(ceros(a.rootKey))
        a.borrar()
        assertTrue(ceros(a.rootKey))
        assertTrue(ceros(a.chainKeySend))
        assertTrue(ceros(a.hkSend))
        assertTrue(ceros(a.nhkSend))
        assertTrue(ceros(a.nhkRecv))
        assertTrue(ceros(a.sobreSend))
        assertTrue(ceros(a.nsobreSend))
        assertTrue(ceros(a.nsobreRecv))
        for (k in a.skippedKeys) {
            assertTrue(ceros(k.headerKey))
            assertTrue(ceros(k.messageKey))
            assertTrue(ceros(k.sobreKey))
        }
        assertTrue(ceros(a.pq.mi.semilla))
        assertTrue(ceros(a.pq.mi.ssPendiente))
        assertTrue(ceros(a.pq.su.ssPendiente))
    }
}
