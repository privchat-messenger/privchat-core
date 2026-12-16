package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * El lote A (1.14.0, docs/ideas-clasificadas.md §18) entre dos motores de
 * verdad. Todo es local; lo que se fija aqui es que **no cambia nada en el
 * cable** y que cada marca hace lo que dice:
 *
 * 1. Bloquear: lo que el bloqueado manda no llega ni se confirma; al
 *    desbloquear, su reintento entra. Escribirle lanza [Bloqueado].
 * 2. Programar: el texto no sale hasta su hora; mientras, es PROGRAMADO y
 *    no cuenta como pendiente; «enviar ahora» lo saca; «cancelar» lo borra.
 * 3. Recordatorio: avisa una vez al vencer y se quita solo.
 * 4. Fijado y pendiente: se ven en el modelo y se cuentan en la lista.
 */
class LoteAEngineJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-lote-a").toFile()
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

    private fun emparejados(): Pair<ChatEngine, ChatEngine> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    @Test
    fun bloquearDescartaSinConfirmarYDesbloquearRecupera() {
        val (ana, bruno) = emparejados()
        bruno.setBloqueado(ana.peerId, true)
        assertTrue(bruno.state.value.contacts.first { it.peerId == ana.peerId }.bloqueado)
        ana.sendText(bruno.peerId, "¿estas?")
        Thread.sleep(1_500)
        assertFalse("Bruno no ve nada del bloqueado", mensajes(bruno, ana.peerId).any { it.body == "¿estas?" })
        val enAna = mensajes(ana, bruno.peerId).first { it.body == "¿estas?" }
        assertTrue("y Ana no recibe confirmacion", enAna.state != MessageState.ACKED)
        // Bruno no puede escribirle mientras lo tenga bloqueado.
        var lanzo = false
        try { bruno.sendText(ana.peerId, "no") } catch (e: Bloqueado) { lanzo = true }
        assertTrue("escribir a un bloqueado lanza Bloqueado", lanzo)
        // Desbloquear: el reintento de Ana entra.
        bruno.setBloqueado(ana.peerId, false)
        ana.retryNow(bruno.peerId, todo = true)
        espera("tras desbloquear llega") { mensajes(bruno, ana.peerId).any { it.body == "¿estas?" } }
        espera("y Ana lo ve confirmado") { mensajes(ana, bruno.peerId).first { it.body == "¿estas?" }.state == MessageState.ACKED }
    }

    @Test
    fun programarEsperaSuHoraYNoCuentaComoPendiente() {
        val (ana, bruno) = emparejados()
        // Que no quede nada de antes sin confirmar: lo que se comprueba es el programado.
        espera("el saludo de Ana confirmado") { mensajes(ana, bruno.peerId).all { it.state == MessageState.ACKED } }
        val dentroDe2s = System.currentTimeMillis() / 1000.0 + 2
        ana.sendText(bruno.peerId, "buenos dias", enviarEn = dentroDe2s)
        val programado = mensajes(ana, bruno.peerId).first { it.body == "buenos dias" }
        assertEquals(MessageState.PROGRAMADO, programado.state)
        assertEquals(dentroDe2s, programado.programadoPara!!, 0.001)
        assertFalse("un programado no es «sin confirmar»", ana.state.value.contacts.first { it.peerId == bruno.peerId }.pending)
        ana.processRetryTick()
        Thread.sleep(500)
        assertFalse("antes de la hora no sale", mensajes(bruno, ana.peerId).any { it.body == "buenos dias" })
        Thread.sleep(2_000)
        ana.processRetryTick()
        espera("a su hora llega") { mensajes(bruno, ana.peerId).any { it.body == "buenos dias" } }
        espera("y en Ana ya no es programado") { mensajes(ana, bruno.peerId).none { it.state == MessageState.PROGRAMADO } }
        // Enviar ahora y cancelar.
        ana.sendText(bruno.peerId, "luego", enviarEn = System.currentTimeMillis() / 1000.0 + 3600)
        ana.sendText(bruno.peerId, "nunca", enviarEn = System.currentTimeMillis() / 1000.0 + 3600)
        val luego = mensajes(ana, bruno.peerId).first { it.body == "luego" }
        val nunca = mensajes(ana, bruno.peerId).first { it.body == "nunca" }
        ana.enviarProgramadoAhora(luego.id)
        espera("«enviar ahora» lo saca") { mensajes(bruno, ana.peerId).any { it.body == "luego" } }
        ana.cancelarProgramado(nunca.id)
        assertFalse("«cancelar» lo borra", mensajes(ana, bruno.peerId).any { it.body == "nunca" })
    }

    @Test
    fun recordatorioAvisaUnaVezYSeQuita() {
        val (ana, bruno) = emparejados()
        val avisos = CopyOnWriteArrayList<Pair<String, String>>()
        bruno.onRecordatorio = { chat, texto -> avisos.add(chat to texto) }
        val hola = mensajes(bruno, ana.peerId).first { it.body == "hola a ti" }
        bruno.setRecordatorio(hola.id, System.currentTimeMillis() / 1000.0 + 1)
        assertEquals(1, mensajes(bruno, ana.peerId).count { it.recordatorio != null })
        bruno.processRetryTick()
        assertTrue("antes de la hora no avisa", avisos.isEmpty())
        Thread.sleep(1_300)
        bruno.processRetryTick()
        assertEquals(listOf(ana.peerId to "hola a ti"), avisos.toList())
        assertNull("y el recordatorio se quita solo", mensajes(bruno, ana.peerId).first { it.body == "hola a ti" }.recordatorio)
        bruno.processRetryTick()
        assertEquals("no avisa dos veces", 1, avisos.size)
    }

    @Test
    fun fijadoYPendienteSeVenYSeCuentan() {
        val (ana, bruno) = emparejados()
        val hola = mensajes(bruno, ana.peerId).first { it.body == "hola a ti" }
        bruno.setMensajeFijado(hola.id, true)
        bruno.setMensajePendiente(hola.id, true)
        val marcado = mensajes(bruno, ana.peerId).first { it.id == hola.id }
        assertTrue(marcado.fijado && marcado.pendiente)
        assertEquals(1, bruno.state.value.contacts.first { it.peerId == ana.peerId }.pendientes)
        bruno.setMensajePendiente(hola.id, false)
        assertEquals(0, bruno.state.value.contacts.first { it.peerId == ana.peerId }.pendientes)
        // Nada de esto ha viajado: Ana no ve nada nuevo.
        assertEquals(2, mensajes(ana, bruno.peerId).size)
    }
}
