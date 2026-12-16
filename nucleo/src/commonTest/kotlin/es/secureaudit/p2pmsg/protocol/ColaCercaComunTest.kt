package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.X3DH
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * La cola de «En persona» (docs/diseno-sin-internet.md §6.5): que va en el
 * relleno sin cambiar ni un byte del cable, que un cliente que no la conoce
 * abre los paquetes igual, y que no estorba al remolque post-cuántico, que
 * ocupa el otro extremo del mismo hueco.
 */
class ColaCercaComunTest {

    private val aad = "conversacion".encodeToByteArray()

    private fun pareja(): Pair<RatchetState, RatchetState> {
        val alice = IdentityKeyPair.generate()
        val bob = IdentityKeyPair.generate()
        val bobGen = PrekeyBundle.generate(bob)
        val (secretosA, inicial) = X3DH.initiate(alice, bobGen.bundle)
        val secretosB = X3DH.respond(bobGen.signedPrekeyPrivateJca, bobGen.oneTimePrekeysPrivate, bob, inicial, bobGen.kemPrivate)
        val a = RatchetState.initSender(secretosA, bobGen.bundle.signedPrekeyPublic)
        val b = RatchetState.initReceiver(secretosB, bobGen.bundle.signedPrekeyPublic, bobGen.signedPrekeyPrivateJca)
        a.pq.suAbreSobres = true
        b.pq.suAbreSobres = true
        return a to b
    }

    private fun cola(uso: Int) = ColaCerca.codificar(ColaCerca.Cola(uso, 7, 42, ByteArray(32) { 3 }))

    @Test
    fun ida_y_vuelta_y_el_azar_no_es_una_cola() {
        val leida = assertNotNull(ColaCerca.leer(ByteArray(100) + cola(9)))
        assertEquals(9, leida.uso)
        assertEquals(7, leida.eco)
        assertEquals(42, leida.propuestaId)
        assertContentEquals(ByteArray(32) { 3 }, leida.semilla)
        val sinPropuesta = assertNotNull(ColaCerca.leer(ColaCerca.codificar(ColaCerca.Cola(1, 2))))
        assertNull(sinPropuesta.semilla)
        assertEquals(0, sinPropuesta.propuestaId)
        repeat(200) { assertNull(ColaCerca.leer(CryptoPrimitives.randomBytes(300))) }
        assertNull(ColaCerca.leer(ByteArray(ColaCerca.BYTES - 1)))
    }

    @Test
    fun el_sobre_mide_lo_mismo_con_cola_y_sin_ella() {
        val (a, b) = pareja()
        val con = encryptPacket(a, Packet.newMessage("hola".encodeToByteArray()), aad, cola = cola(1))
        val sin = encryptPacket(a, Packet.newMessage("hola".encodeToByteArray()), aad)
        assertEquals(sin.size, con.size)
        var vista: ColaCerca.Cola? = null
        assertEquals("hola", decryptPacket(b, con, aad) { vista = it }.payload.decodeToString())
        assertEquals(1, vista?.uso)
        // Un cliente que no la conoce: no pasa `alCola` y el paquete abre igual.
        assertEquals("hola", decryptPacket(b, sin, aad).payload.decodeToString())
    }

    @Test
    fun una_carga_que_llena_el_bucket_sale_sin_cola_y_sin_error() {
        val (a, b) = pareja()
        val lleno = ByteArray(Buckets.TEXT - HEADER_SIZE - 10) { 5 }
        val wire = encryptPacket(a, Packet.newMessage(lleno), aad, cola = cola(1))
        var vista: ColaCerca.Cola? = null
        assertContentEquals(lleno, decryptPacket(b, wire, aad) { vista = it }.payload)
        assertNull(vista, "sin sitio no va, y no se inventa")
    }

    @Test
    fun con_la_cola_en_todos_los_paquetes_el_ratchet_post_cuantico_sigue_plegando() {
        val (a, b) = pareja()
        var colasA = 0
        var colasB = 0
        repeat(60) { i ->
            val wa = encryptPacket(a, Packet.newMessage("a$i".encodeToByteArray()), aad, cola = cola(i + 1))
            assertEquals("a$i", decryptPacket(b, wa, aad) { colasB++ }.payload.decodeToString())
            val wb = encryptPacket(b, Packet.newAck(ByteArray(16)), aad, cola = cola(i + 1))
            decryptPacket(a, wb, aad) { colasA++ }
        }
        assertEquals(60, colasA)
        assertEquals(60, colasB)
        assertTrue(a.pq.mi.plegadas > 0 && b.pq.mi.plegadas > 0, "los dos carriles ML-KEM llegan a plegar con la cola ocupando el final del hueco")
    }
}
