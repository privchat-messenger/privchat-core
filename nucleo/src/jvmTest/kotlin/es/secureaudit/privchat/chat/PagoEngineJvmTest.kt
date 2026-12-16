package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.PagoPayload
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Enviar Monero a un contacto desde el chat (docs/diseno-monedero-monero.md
 * §6.1), el cable entre dos motores de verdad, sin monedero: lo que haría el
 * monedero lo hace aquí un gancho [ChatEngine.alPago] de prueba.
 *
 * 1. FLAG_MONERO se aprende de un texto 1:1 y **se retira** cuando el otro lo
 *    apaga (no es pegajosa).
 * 2. Pedir dirección → la contesta el gancho de Bruno → aviso de enviado: Bruno
 *    ve la burbuja con el importe, el txid y las claves; los controles no se
 *    pintan y su fila se borra al confirmarse.
 * 3. Todo sale en sobres de 1 201 B: en el cable es un texto más.
 * 4. Pedir a quien no anunció el monedero no sale.
 * 5. El formato: ida y vuelta, y lo que no cuadra da null sin lanzar.
 */
class PagoEngineJvmTest {

    private val SOBRE_TEXT = 1201

    private class TransporteEspia(private val interior: LoopbackTransport) : Transport {
        val enviados = CopyOnWriteArrayList<ByteArray>()
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            enviados.add(data.copyOf())
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): Pair<ChatEngine, TransporteEspia> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val espia = TransporteEspia(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return engine to espia
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-pago").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)

    private fun emparejar(a: ChatEngine, b: ChatEngine, nombre: String) {
        b.addContactFromInvitation(a.createInvitation(nombre), nombre)
        b.sendText(a.peerId, "hola $nombre")
        espera("el saludo llega") { mensajes(a, b.peerId).any { it.body == "hola $nombre" } }
        a.sendText(b.peerId, "hola a ti")
        espera("la respuesta llega") { mensajes(b, a.peerId).any { it.body == "hola a ti" } }
        espera("confirmada") { mensajes(a, b.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED } }
    }

    private fun id(n: Int) = ByteArray(16) { (it + n).toByte() }

    // Una subdirección de stagenet con la forma de verdad (95 caracteres).
    private val direccion = "7" + "A".repeat(94)

    @Test
    fun elBitSeAprendeYSeRetira() {
        val (ana, _) = motor("ana")
        val (bruno, _) = motor("bruno")
        emparejar(ana, bruno, "b")
        assertFalse("sin anunciar, nada", ana.soportaMonero(bruno.peerId))
        bruno.anunciaMonero = true
        bruno.sendText(ana.peerId, "ya tengo monedero")
        espera("Ana lo aprende") { ana.soportaMonero(bruno.peerId) }
        assertFalse("Ana no lo anuncia", bruno.soportaMonero(ana.peerId))
        bruno.anunciaMonero = false
        bruno.sendText(ana.peerId, "lo he apagado")
        espera("el texto llega") { mensajes(ana, bruno.peerId).any { it.body == "lo he apagado" } }
        assertFalse("se retira con el siguiente texto", ana.soportaMonero(bruno.peerId))
    }

    @Test
    fun pedirContestarYAvisarEntreDosMotores() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, espiaBruno) = motor("bruno")
        emparejar(ana, bruno, "b")
        val llegaAAna = CopyOnWriteArrayList<PagoPayload.Pago>()
        val llegaABruno = CopyOnWriteArrayList<PagoPayload.Pago>()
        // El monedero de Bruno: contesta a una petición con una subdirección nueva,
        // en su propio hilo (abrir el monedero tarda; el gancho no puede bloquear).
        bruno.alPago = { de, pago ->
            llegaABruno += pago
            if (pago is PagoPayload.Pedir) Thread { bruno.enviarPago(de, PagoPayload.Direccion(pago.id, direccion)) }.start()
        }
        ana.alPago = { _, pago -> llegaAAna += pago }

        // Pedir a quien no anunció el monedero no sale.
        try {
            ana.enviarPago(bruno.peerId, PagoPayload.Pedir(id(1)))
            fail("pidió dirección a quien no tiene el monedero")
        } catch (e: IllegalStateException) {
        }

        bruno.anunciaMonero = true
        bruno.sendText(ana.peerId, "pásame")
        espera("Ana aprende el bit") { ana.soportaMonero(bruno.peerId) }
        val antesAna = espiaAna.enviados.size
        val antesBruno = espiaBruno.enviados.size

        ana.enviarPago(bruno.peerId, PagoPayload.Pedir(id(2)))
        espera("la dirección vuelve a Ana") { llegaAAna.any { it is PagoPayload.Direccion } }
        val d = llegaAAna.single { it is PagoPayload.Direccion } as PagoPayload.Direccion
        assertArrayEquals("contesta a esa petición", id(2), d.id)
        assertEquals(direccion, d.direccion)

        val txid = ByteArray(32) { 7 }
        val claves = listOf(ByteArray(32) { 8 }, ByteArray(32) { 9 })
        ana.enviarPago(bruno.peerId, PagoPayload.Enviado(id(2), 500_000_000_000L, txid, claves))
        espera("Bruno ve la burbuja") { mensajes(bruno, ana.peerId).any { it.pago != null } }
        val burbuja = mensajes(bruno, ana.peerId).single { it.pago != null }
        assertEquals(500_000_000_000L, burbuja.pago!!.importe)
        assertEquals(PagoPayload.hex(txid), burbuja.pago!!.txidHex())
        assertEquals(PagoPayload.hex(claves[0]) + PagoPayload.hex(claves[1]), burbuja.pago!!.claveTxHex())
        assertEquals("", burbuja.body)
        assertTrue("el aviso también llega al monedero de Bruno", llegaABruno.any { it is PagoPayload.Enviado })
        // La de Ana, confirmada; los controles, ni se pintan ni se quedan.
        espera("la burbuja de Ana se confirma") { mensajes(ana, bruno.peerId).any { it.pago != null && it.state == MessageState.ACKED } }
        assertEquals(1, mensajes(ana, bruno.peerId).count { it.pago != null })
        assertTrue("ningún control pintado", mensajes(ana, bruno.peerId).none { it.body.isEmpty() && it.pago == null && it.attachment == null })
        assertTrue("ningún control pintado", mensajes(bruno, ana.peerId).none { it.body.isEmpty() && it.pago == null && it.attachment == null })

        // En el cable, un texto más.
        val nuevos = espiaAna.enviados.drop(antesAna) + espiaBruno.enviados.drop(antesBruno)
        assertTrue("salieron sobres", nuevos.size >= 4)
        assertTrue("todos de 1 201 B: ${nuevos.map { it.size }.toSet()}", nuevos.all { it.size == SOBRE_TEXT })
    }

    @Test
    fun formatoIdaYVueltaYCargasMalas() {
        val claves = listOf(ByteArray(32) { 3 })
        val casos = listOf(
            PagoPayload.Pedir(id(0)),
            PagoPayload.NoDisponible(id(1)),
            PagoPayload.Direccion(id(2), direccion),
            PagoPayload.Enviado(id(3), 1L, ByteArray(32) { 4 }, claves),
        )
        for (p in casos) {
            val b = PagoPayload.encode(p)
            assertTrue("cabe en TEXT", b.size < 1100)
            val d = PagoPayload.decode(b)
            assertNotNull(d)
            assertEquals(p::class, d!!::class)
            assertArrayEquals(p.id, d.id)
        }
        val grande = PagoPayload.encode(PagoPayload.Enviado(id(4), Long.MAX_VALUE, ByteArray(32), List(16) { ByteArray(32) }))
        assertEquals("el mayor: 571 B", 571, grande.size)
        // Lo que no cuadra: null, nunca una excepción.
        assertNull(PagoPayload.decode(ByteArray(0)))
        assertNull(PagoPayload.decode(byteArrayOf(2, 1) + ByteArray(16)))
        assertNull(PagoPayload.decode(byteArrayOf(1, 9) + ByteArray(16)))
        assertNull("bytes de más", PagoPayload.decode(PagoPayload.encode(casos[0]) + 0))
        assertNull("dirección con caracteres raros", PagoPayload.decode(byteArrayOf(1, 2) + ByteArray(16) + byteArrayOf(3) + "a\nb".encodeToByteArray()))
        assertNull("importe cero", PagoPayload.decode(byteArrayOf(1, 3) + ByteArray(16) + ByteArray(8) + ByteArray(32) + byteArrayOf(1) + ByteArray(32)))
        assertNull("17 claves", PagoPayload.decode(byteArrayOf(1, 3) + ByteArray(16) + byteArrayOf(0, 0, 0, 0, 0, 0, 0, 1) + ByteArray(32) + byteArrayOf(17) + ByteArray(17 * 32)))
        // El bit de capacidad viaja y se lee; sin él, no.
        assertTrue(TextPayload.decode(TextPayload.encode("x", anunciaMonero = true)).anunciaMonero)
        assertFalse(TextPayload.decode(TextPayload.encode("x")).anunciaMonero)
    }
}
