package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Lote 4 de la 2.24.0 (docs/diagnostico-fluidez-calculadora.md §4.3 y §7.7):
 * la construcción del fallo 114 para todo lo que se envía, entre dos motores
 * de verdad por el bus local.
 *
 * 1. El id que la interfaz elige al pintar la burbuja provisional viaja tal
 *    cual: la fila propia, la del receptor y el ACK llevan ese id.
 * 2. Un id mal formado o ya usado no se acepta: el motor elige otro.
 * 3. `encolarAdjunto` es todo o nada: un fallo a mitad no deja fragmentos en
 *    la cola, ni fila, ni copia local; el ratchet en memoria vuelve al de la
 *    base, y un «Reintentar» con el mismo id llega entero y se lee.
 * 4. Un `refresh()` que no cambia nada no emite estado nuevo aunque haya
 *    fotos (antes cada refresco era un `ChatState` distinto por los
 *    `ByteArray`), y uno que cambia algo sí.
 */
class EnvioConIdDeFueraJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<Pair<ChatEngine, SecureStorage>>()

    private fun motor(etiqueta: String): Pair<ChatEngine, SecureStorage> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        return (engine to storage).also { motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-id-de-fuera").toFile()
    }

    @After
    fun limpiar() {
        for ((m, _) in motores) runCatching { m.close() }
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

    private fun emparejados(): Pair<Pair<ChatEngine, SecureStorage>, Pair<ChatEngine, SecureStorage>> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.first.addContactFromInvitation(ana.first.createInvitation("ana"), "Ana")
        bruno.first.sendText(ana.first.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana.first, bruno.first.peerId).any { it.body == "hola" } }
        ana.first.sendText(bruno.first.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno.first, ana.first.peerId).any { it.body == "hola a ti" } }
        espera("Ana ve su respuesta confirmada") {
            mensajes(ana.first, bruno.first.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED }
        }
        return ana to bruno
    }

    @Test
    fun elIdDeLaBurbujaProvisionalViajaTalCualYSeConfirma() {
        val (ana, bruno) = emparejados()
        val id = nuevoIdDeMensaje()
        val foto = ByteArray(20_000) { (it * 7).toByte() }
        bruno.first.sendAttachment(ana.first.peerId, "foto.jpg", foto, msgId = id)
        assertTrue("la fila propia lleva el id elegido", mensajes(bruno.first, ana.first.peerId).any { it.id == id && it.attachment != null })
        espera("llega a Ana con el mismo id") { mensajes(ana.first, bruno.first.peerId).any { it.id == id && it.attachment?.name == "foto.jpg" } }
        assertArrayEquals(foto, ana.first.readAttachment(id))
        espera("Bruno lo ve confirmado") { mensajes(bruno.first, ana.first.peerId).any { it.id == id && it.state == MessageState.ACKED } }
    }

    @Test
    fun unIdMalFormadoOYaUsadoNoSeAceptaYElMotorEligeOtro() {
        val (ana, bruno) = emparejados()
        val antes = mensajes(bruno.first, ana.first.peerId).map { it.id }.toSet()
        bruno.first.sendAttachment(ana.first.peerId, "a.bin", ByteArray(500) { 1 }, msgId = "no-es-un-id")
        val primero = mensajes(bruno.first, ana.first.peerId).single { it.id !in antes && it.attachment?.name == "a.bin" }
        assertTrue("el motor eligió un id bien formado", esIdDeMensaje(primero.id))
        // El mismo id otra vez (un «Reintentar» cuando la primera sí entró): otro id.
        bruno.first.sendAttachment(ana.first.peerId, "b.bin", ByteArray(500) { 2 }, msgId = primero.id)
        val segundo = mensajes(bruno.first, ana.first.peerId).single { it.attachment?.name == "b.bin" }
        assertNotEquals("un id ya usado no se reutiliza", primero.id, segundo.id)
        espera("los dos llegan a Ana") {
            val nombres = mensajes(ana.first, bruno.first.peerId).mapNotNull { it.attachment?.name }
            "a.bin" in nombres && "b.bin" in nombres
        }
    }

    @Test
    fun unFalloAMitadDeEncolarNoDejaNadaYElReintentoConElMismoIdLlega() {
        val (ana, bruno) = emparejados()
        val id = nuevoIdDeMensaje()
        // Más de 1 MB: varios fragmentos, cada uno avanza el ratchet.
        val grande = ByteArray(1_500_000) { (it % 251).toByte() }
        bruno.first.pruebaCorteEncolarAdjunto = { throw IllegalStateException("corte simulado") }
        try {
            bruno.first.sendAttachment(ana.first.peerId, "grande.bin", grande, msgId = id)
            fail("el corte tenía que salir")
        } catch (e: IllegalStateException) {
            assertEquals("corte simulado", e.message)
        } finally {
            bruno.first.pruebaCorteEncolarAdjunto = null
        }
        assertTrue("ninguna fila ni fragmento con ese id", bruno.second.idDeMensajeLibre(id))
        assertTrue("nada pendiente en la cola", bruno.second.pendingOutgoingIds(ana.first.peerId, incluirEnviados = false).none { it.startsWith(id) })
        assertFalse("ni copia local", File(File(raiz, "att_bruno"), id).exists())
        assertTrue("ni burbuja", mensajes(bruno.first, ana.first.peerId).none { it.id == id })

        // «Reintentar» con el mismo id: el ratchet volvió al de la base, así que
        // lo que sale ahora Ana lo descifra.
        bruno.first.sendAttachment(ana.first.peerId, "grande.bin", grande, msgId = id)
        espera("el reintento llega entero a Ana") {
            mensajes(ana.first, bruno.first.peerId).any { it.id == id && it.attachment?.name == "grande.bin" && it.attachment?.progreso == null }
        }
        assertArrayEquals(grande, ana.first.readAttachment(id))
        // Y la conversación sigue viva en los dos sentidos.
        bruno.first.sendText(ana.first.peerId, "después del corte")
        espera("un texto después también llega") { mensajes(ana.first, bruno.first.peerId).any { it.body == "después del corte" } }
    }

    @Test
    fun unRefrescoQueNoCambiaNadaNoEmiteAunqueHayaFotos() {
        val (ana, bruno) = emparejados()
        ana.first.ponerMiFoto(ByteArray(3_000) { 9 })
        bruno.first.ponerMiFoto(ByteArray(3_000) { 8 })
        ana.first.refresh()
        val antes = ana.first.state.value
        assertTrue("Mis notas lleva la foto", antes.notas?.foto != null)
        ana.first.refresh()
        assertSame("un refresco sin cambios deja el mismo estado (no emite)", antes, ana.first.state.value)
        ana.first.sendText(bruno.first.peerId, "algo nuevo")
        assertNotSame("un cambio sí emite", antes, ana.first.state.value)
        // Ya confirmado (el ACK de Bruno es otro cambio legítimo), dos refrescos
        // seguidos sin nada en medio dan el mismo estado: tampoco emiten.
        espera("el texto confirmado") {
            mensajes(ana.first, bruno.first.peerId).any { it.body == "algo nuevo" && it.state == MessageState.ACKED }
        }
        ana.first.refresh()
        val estable = ana.first.state.value
        ana.first.refresh()
        assertSame("y otra vez sin cambios, sin emitir", estable, ana.first.state.value)
    }
}
