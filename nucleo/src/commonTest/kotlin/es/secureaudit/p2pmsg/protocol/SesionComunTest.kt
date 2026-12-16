package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.deHex
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.X3DH
import es.secureaudit.p2pmsg.storage.IdentityCodec
import es.secureaudit.p2pmsg.storage.RatchetStateCodec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Una conversacion entera con la API comun: PQXDH, ratchet con remolque
 * post-cuantico, sobres de sesion, y el estado guardado en JSON y vuelto a
 * cargar a mitad. En iOS todo esto corre sobre `iosMain`; en la JVM sobre
 * `jvmMain`. Y una identidad guardada por la JVM (Android) que iOS tiene que
 * abrir tal cual: [VECTOR_IDENTIDAD].
 */
class SesionComunTest {

    private val aad = "conversacion".encodeToByteArray()

    private class Pareja(val alice: IdentityKeyPair, val bob: IdentityKeyPair, val a: RatchetState, val b: RatchetState)

    private fun parejaPqxdh(): Pareja {
        val alice = IdentityKeyPair.generate()
        val bob = IdentityKeyPair.generate()
        val bobGen = PrekeyBundle.generate(bob)
        assertTrue(bobGen.bundle.verify(), "el lote de prekeys de Bob verifica")
        val (secretosA, inicial) = X3DH.initiate(alice, bobGen.bundle)
        val secretosB = X3DH.respond(bobGen.signedPrekeyPrivateJca, bobGen.oneTimePrekeysPrivate, bob, inicial, bobGen.kemPrivate)
        assertContentEquals(secretosA.rootKey, secretosB.rootKey, "los dos derivan la misma raiz")
        val a = RatchetState.initSender(secretosA, bobGen.bundle.signedPrekeyPublic)
        val b = RatchetState.initReceiver(secretosB, bobGen.bundle.signedPrekeyPublic, bobGen.signedPrekeyPrivateJca)
        a.pq.suAbreSobres = true
        b.pq.suAbreSobres = true
        return Pareja(alice, bob, a, b)
    }

    private fun envia(de: RatchetState, texto: String): ByteArray = encryptPacket(de, Packet.newMessage(texto.encodeToByteArray()), aad)
    private fun ack(de: RatchetState): ByteArray = encryptPacket(de, Packet.newAck(ByteArray(16)), aad)
    private fun recibe(en: RatchetState, wire: ByteArray): String = decryptPacket(en, wire, aad).payload.decodeToString()

    @Test
    fun pqxdh_y_ratchet_ida_y_vuelta() {
        val p = parejaPqxdh()
        assertEquals("hola", recibe(p.b, envia(p.a, "hola")))
        decryptPacket(p.a, ack(p.b), aad)
        assertEquals("que tal", recibe(p.a, envia(p.b, "que tal")))
        decryptPacket(p.b, ack(p.a), aad)
        repeat(3) { i ->
            assertEquals("m$i", recibe(p.b, envia(p.a, "m$i")))
            assertEquals("r$i", recibe(p.a, envia(p.b, "r$i")))
        }
    }

    @Test
    fun el_estado_guardado_en_json_sigue_la_conversacion() {
        val p = parejaPqxdh()
        recibe(p.b, envia(p.a, "uno"))
        decryptPacket(p.a, ack(p.b), aad)
        recibe(p.a, envia(p.b, "dos"))
        val jsonA = RatchetStateCodec.encode(p.a)
        val jsonB = RatchetStateCodec.encode(p.b)
        val a2 = RatchetStateCodec.decode(jsonA)
        val b2 = RatchetStateCodec.decode(jsonB)
        assertEquals(jsonA, RatchetStateCodec.encode(a2), "codificar lo cargado da el mismo JSON")
        assertEquals("tres", recibe(b2, envia(a2, "tres")))
        assertEquals("cuatro", recibe(a2, envia(b2, "cuatro")))
    }

    @Test
    fun el_sobre_de_sesion_abre_y_el_de_identidad_tambien() {
        val p = parejaPqxdh()
        recibe(p.b, envia(p.a, "abre"))
        decryptPacket(p.a, ack(p.b), aad)
        val session = envia(p.a, "sellado")
        val clave = assertNotNull(p.a.claveDeSobreParaSellar(), "hay clave de sobre")
        val sobre = Envelope.sealConClaveDeSesion(clave, p.alice.peerId, session)
        val abierto = Envelope.abrir(sobre, listOf(p.alice.peerId to p.b.clavesDeSobreParaAbrir()), p.bob.x25519.jcaPrivate, emptyList())
        assertEquals(p.alice.peerId, abierto.contacto, "lo abrio la clave de sesion de Alice")
        assertEquals("sellado", recibe(p.b, abierto.sobre.sessionBytes))
        val aIdentidad = Envelope.seal(p.bob.publicBundle().x25519Public, p.alice.peerId, null, envia(p.a, "identidad"))
        val abierto2 = Envelope.abrir(aIdentidad, emptyList(), p.bob.x25519.jcaPrivate, emptyList())
        assertNull(abierto2.contacto, "lo abrio la identidad")
        assertEquals("identidad", recibe(p.b, abierto2.sobre.sessionBytes))
    }

    @Test
    fun la_identidad_guardada_vuelve_igual() {
        val id = IdentityKeyPair.generate()
        val blob = IdentityCodec.encode(id)
        val otra = IdentityCodec.decode(blob)
        assertEquals(id.peerId, otra.peerId)
        assertContentEquals(blob, IdentityCodec.encode(otra))
        val firma = otra.sign("hola".encodeToByteArray())
        assertTrue(id.publicBundle().verify("hola".encodeToByteArray(), firma))
    }

    @Test
    fun una_identidad_de_android_se_abre_aqui() {
        val id = IdentityCodec.decode(VECTOR_IDENTIDAD.deHex())
        assertEquals(VECTOR_PEER_ID, id.peerId)
        assertTrue(id.publicBundle().verify("PrivChat".encodeToByteArray(), VECTOR_FIRMA.deHex()), "la firma hecha en la JVM verifica")
        val nueva = id.sign("PrivChat".encodeToByteArray())
        assertTrue(id.publicBundle().verify("PrivChat".encodeToByteArray(), nueva))
        assertContentEquals(VECTOR_IDENTIDAD.deHex(), IdentityCodec.encode(id), "se vuelve a guardar byte a byte")
    }
}
