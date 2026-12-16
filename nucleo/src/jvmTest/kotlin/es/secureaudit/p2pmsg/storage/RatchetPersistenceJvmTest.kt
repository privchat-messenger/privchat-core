package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.SessionSecrets
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * `RatchetPersistenceTest` en la JVM. Vivia solo en androidTest porque
 * `RatchetStateCodec` usa `org.json` y el de `android.jar` es un stub; con el
 * nucleo como modulo JVM, `org.json:json` es dependencia de test y el codec
 * del ratchet —la pieza del camino critico que mas tardo en tener un test—
 * corre en segundos sin emulador.
 */
class RatchetPersistenceJvmTest {

    private val aad = "conversacion".toByteArray()

    private fun pareja(): Pair<RatchetState, RatchetState> {
        val secretos = SessionSecrets(
            rootKey = CryptoPrimitives.randomBytes(32),
            headerKeyIniciador = CryptoPrimitives.randomBytes(32),
            headerKeyReceptor = CryptoPrimitives.randomBytes(32),
        )
        val bobDh = CryptoPrimitives.generateX25519()
        return RatchetState.initSender(secretos, bobDh.publicKey) to
            RatchetState.initReceiver(secretos, bobDh.publicKey, bobDh.jcaPrivate)
    }

    private fun RatchetState.porDisco(): RatchetState =
        RatchetStateCodec.decode(RatchetStateCodec.encode(this))

    @Test
    fun elCodecConservaTodosLosCampos() {
        val (a, _) = pareja()
        val copia = a.porDisco()
        assertArrayEquals(a.rootKey, copia.rootKey)
        assertArrayEquals(a.dhSelfPublic, copia.dhSelfPublic)
        assertArrayEquals(a.dhRemotePublic, copia.dhRemotePublic)
        assertArrayEquals(a.chainKeySend, copia.chainKeySend)
        assertArrayEquals(a.hkSend, copia.hkSend)
        assertArrayEquals(a.nhkSend, copia.nhkSend)
        assertArrayEquals(a.nhkRecv, copia.nhkRecv)
        assertEquals(a.nSend, copia.nSend)
        assertEquals(a.nRecv, copia.nRecv)
        assertEquals(a.prevChainLen, copia.prevChainLen)
    }

    @Test
    fun laClavePrivadaSobreviveLoBastanteParaSeguirCifrando() {
        val (a, b) = pareja()
        b.decrypt(a.encrypt("uno".toByteArray(), aad, 0), aad)
        val bResucitado = b.porDisco()
        val respuesta = bResucitado.encrypt("respuesta".toByteArray(), aad, 0)
        assertEquals("respuesta", String(a.decrypt(respuesta, aad).plaintext))
    }

    @Test
    fun laConversacionSobreviveAGuardarYRecargarLosDosLados() {
        var (a, b) = pareja()
        repeat(6) { vuelta ->
            a = a.porDisco()
            val ida = a.encrypt("a->b $vuelta".toByteArray(), aad, 0)
            a = a.porDisco()
            b = b.porDisco()
            assertEquals("a->b $vuelta", String(b.decrypt(ida, aad).plaintext))
            b = b.porDisco()
            val vuelta2 = b.encrypt("b->a $vuelta".toByteArray(), aad, 0)
            b = b.porDisco()
            a = a.porDisco()
            assertEquals("b->a $vuelta", String(a.decrypt(vuelta2, aad).plaintext))
        }
    }

    @Test
    fun lasClavesOmitidasSobrevivenAUnReinicio() {
        val (a, b) = pareja()
        val uno = a.encrypt("uno".toByteArray(), aad, 0)
        val dos = a.encrypt("dos".toByteArray(), aad, 0)
        val tres = a.encrypt("tres".toByteArray(), aad, 0)
        assertEquals("tres", String(b.decrypt(tres, aad).plaintext))
        val bResucitado = b.porDisco()
        assertEquals("uno", String(bResucitado.decrypt(uno, aad).plaintext))
        assertEquals("dos", String(bResucitado.decrypt(dos, aad).plaintext))
    }

    @Test
    fun perdidaMasReinicioNoRompenLaCadena() {
        val (a, b) = pareja()
        b.decrypt(a.encrypt("uno".toByteArray(), aad, 0), aad)
        var bb = b.porDisco()
        val ack = bb.encrypt("ack".toByteArray(), aad, 0)
        bb = bb.porDisco()
        assertEquals("ack", String(a.decrypt(ack, aad).plaintext))
        bb.encrypt("relleno perdido".toByteArray(), aad, 0)
        bb = bb.porDisco()
        val ack2 = bb.encrypt("ack-2".toByteArray(), aad, 0)
        assertEquals("ack-2", String(a.decrypt(ack2, aad).plaintext))
    }

    @Test
    fun elBucketSobreviveAlViaje() {
        val (a, b) = pareja()
        val wire = a.encrypt("con bucket".toByteArray(), aad, 2)
        assertEquals(2, b.decrypt(wire, aad).bucketId)
    }
}
