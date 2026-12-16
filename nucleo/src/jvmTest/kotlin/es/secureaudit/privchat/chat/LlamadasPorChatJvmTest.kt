package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.llamada.DisponibilidadLlamada
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Las llamadas se activan en cada chat (docs/diseno-videollamadas.md,
 * «Disponibilidad por chat»), entre dos motores de verdad y sin Tor. Lo que
 * se vio en dos teléfonos el 09-11: el icono dependía de haber hablado,
 * se quedaba viejo al apagarlo y quien las tenía apagadas podía llamar.
 */
class LlamadasPorChatJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = mutableMapOf<ChatEngine, SecureStorage>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        engine.anunciaLlamadas = true
        almacenes[engine] = storage
        return engine
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-llamadas-chat").toFile()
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
            Thread.sleep(50)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun emparejar(a: ChatEngine, b: ChatEngine) {
        b.addContactFromInvitation(a.createInvitation("A"), "A")
        b.sendText(a.peerId, "hola")
        espera("el saludo llega") { a.state.value.messages(b.peerId).any { it.body == "hola" } }
        a.sendText(b.peerId, "hola a ti")
        espera("la respuesta llega") { b.state.value.messages(a.peerId).any { it.body == "hola a ti" && !it.outgoing } }
    }

    @Test
    fun alEstrenarNoHayNadaActivadoAunqueHayanHablado() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        assertEquals(DisponibilidadLlamada.SIN_ACTIVAR, a.disponibilidadLlamada(b.peerId))
        assertEquals(DisponibilidadLlamada.SIN_ACTIVAR, b.disponibilidadLlamada(a.peerId))
        assertFalse(a.aceptoLlamadasDe(b.peerId))
    }

    @Test
    fun activarAvisaAlMomentoSinEscribirYHacenFaltaLosDos() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)

        a.activarLlamadas(b.peerId, true)
        assertEquals(DisponibilidadLlamada.ESPERANDO, a.disponibilidadLlamada(b.peerId))
        espera("a B le sale la invitación") { b.disponibilidadLlamada(a.peerId) == DisponibilidadLlamada.INVITA }
        assertFalse("B no ha aceptado nada", b.aceptoLlamadasDe(a.peerId))

        b.activarLlamadas(a.peerId, true)
        assertEquals(DisponibilidadLlamada.LISTA, b.disponibilidadLlamada(a.peerId))
        espera("A se entera") { a.disponibilidadLlamada(b.peerId) == DisponibilidadLlamada.LISTA }
    }

    @Test
    fun desactivarAvisaAlMomentoYElAvisoNoSePinta() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        val antes = b.state.value.messages(a.peerId).size
        a.activarLlamadas(b.peerId, true)
        espera("invitación") { b.disponibilidadLlamada(a.peerId) == DisponibilidadLlamada.INVITA }
        b.activarLlamadas(a.peerId, true)
        espera("lista") { a.disponibilidadLlamada(b.peerId) == DisponibilidadLlamada.LISTA }

        a.activarLlamadas(b.peerId, false)
        espera("B ve que ya no está") { b.disponibilidadLlamada(a.peerId) == DisponibilidadLlamada.ESPERANDO }
        assertEquals("los avisos no son mensajes", antes, b.state.value.messages(a.peerId).size)
        espera("las filas de control se borran al confirmarse") {
            a.state.value.messages(b.peerId).none { it.body.contains(":") && it.outgoing }
        }
    }

    @Test
    fun laBanderaSoloVaAQuienTieneLasLlamadasActivadas() {
        val (a, b) = motor("a") to motor("b")
        val c = motor("c")
        emparejar(a, b)
        emparejar(a, c)
        // A activa con B, y B lo aprende también por el aviso. C no sabe nada.
        a.activarLlamadas(b.peerId, true)
        espera("B") { b.soportaLlamadas(a.peerId) }
        a.sendText(c.peerId, "para C")
        espera("C recibe") { c.state.value.messages(a.peerId).any { it.body == "para C" } }
        assertFalse("A no ha activado las llamadas con C", c.soportaLlamadas(a.peerId))
    }

    @Test
    fun unTextoAntiguoNoVuelveAActivarLoQueUnAvisoHaDesactivado() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        val sb = almacenes.getValue(b)
        a.activarLlamadas(b.peerId, true)
        espera("aviso") { b.soportaLlamadas(a.peerId) }
        a.activarLlamadas(b.peerId, false)
        espera("aviso de apagado") { !b.soportaLlamadas(a.peerId) }
        // Lo que haría un texto con la bandera puesta: ya no cuenta quien manda avisos.
        assertTrue(sb.llamadasAvisoMs(a.peerId) > 0)
        a.anunciaLlamadas = true
        almacenes.getValue(a).setLlamadasActivas(b.peerId, true) // el texto sale con FLAG_LLAMADAS
        a.sendText(b.peerId, "con bandera")
        espera("texto") { b.state.value.messages(a.peerId).any { it.body == "con bandera" } }
        assertFalse(b.soportaLlamadas(a.peerId))
    }

    @Test
    fun unAvisoRetrasadoNoPisaAlMasNuevo() {
        val a = motor("a")
        val b = motor("b")
        emparejar(a, b)
        val s = almacenes.getValue(b)
        assertTrue(s.aplicarAvisoLlamadas(a.peerId, true, 2000))
        assertFalse(s.aplicarAvisoLlamadas(a.peerId, false, 1000))
        assertTrue(s.soportaLlamadas(a.peerId))
        assertFalse("la misma marca no se aplica dos veces", s.aplicarAvisoLlamadas(a.peerId, false, 2000))
        assertTrue(s.aplicarAvisoLlamadas(a.peerId, false, 3000))
        assertFalse(s.soportaLlamadas(a.peerId))
    }

    @Test
    fun cerrarLaInvitacionDuraHastaQueInviteDeNuevo() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        a.activarLlamadas(b.peerId, true)
        espera("invitación") { b.disponibilidadLlamada(a.peerId) == DisponibilidadLlamada.INVITA }
        b.ocultarInvitacionLlamadas(a.peerId)
        assertEquals(DisponibilidadLlamada.SIN_ACTIVAR, b.disponibilidadLlamada(a.peerId))
        a.activarLlamadas(b.peerId, false)
        espera("apagada") { !b.soportaLlamadas(a.peerId) }
        a.activarLlamadas(b.peerId, true)
        espera("invita otra vez") { b.disponibilidadLlamada(a.peerId) == DisponibilidadLlamada.INVITA }
    }

    @Test
    fun siDosEstabanEsperandoseElAvisoLoDeshace() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        // Lo que deja restaurar una copia vieja: B cree que A no las tiene.
        almacenes.getValue(a).setLlamadasActivas(b.peerId, true)
        almacenes.getValue(b).setLlamadasActivas(a.peerId, true)
        assertEquals(DisponibilidadLlamada.ESPERANDO, a.disponibilidadLlamada(b.peerId))
        assertEquals(DisponibilidadLlamada.ESPERANDO, b.disponibilidadLlamada(a.peerId))
        a.activarLlamadas(b.peerId, true)
        espera("los dos listos") {
            a.disponibilidadLlamada(b.peerId) == DisponibilidadLlamada.LISTA && b.disponibilidadLlamada(a.peerId) == DisponibilidadLlamada.LISTA
        }
    }

    @Test
    fun elAjusteGeneralApagaTodoYAvisaALosActivados() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        a.activarLlamadas(b.peerId, true)
        espera("aviso") { b.soportaLlamadas(a.peerId) }

        a.ponerLlamadasGeneral(false)
        assertEquals(DisponibilidadLlamada.APAGADAS, a.disponibilidadLlamada(b.peerId))
        assertFalse(a.aceptoLlamadasDe(b.peerId))
        espera("B se entera de que no") { !b.soportaLlamadas(a.peerId) }

        a.ponerLlamadasGeneral(true)
        assertEquals(DisponibilidadLlamada.ESPERANDO, a.disponibilidadLlamada(b.peerId))
        espera("B se entera de que sí") { b.soportaLlamadas(a.peerId) }
    }

    @Test
    fun laMigracionSeHaceUnaVezYRespetaElAjusteDeAntes() {
        val (a, b) = motor("a") to motor("b")
        emparejar(a, b)
        val c = motor("c")
        emparejar(a, c)
        val s = almacenes.getValue(a)

        a.migrarLlamadasPorChat(teniaEncendido = true)
        assertTrue(s.llamadasActivas(b.peerId))
        assertTrue(s.llamadasActivas(c.peerId))

        // Una segunda pasada no vuelve a activar lo que el usuario apagó.
        a.activarLlamadas(b.peerId, false)
        a.migrarLlamadasPorChat(teniaEncendido = true)
        assertFalse(s.llamadasActivas(b.peerId))

        val d = motor("d")
        val e = motor("e")
        emparejar(d, e)
        d.migrarLlamadasPorChat(teniaEncendido = false)
        assertFalse(almacenes.getValue(d).llamadasActivas(e.peerId))
    }

    @Test
    fun elAvisoViajaEnElFormatoYLoQueNoCuadraDaNull() {
        val id = CryptoPrimitives.randomBytes(16)
        val m = LlamadaPayload.decode(LlamadaPayload.encode(LlamadaPayload.Aviso(id, true, 1_762_700_000_123L))) as LlamadaPayload.Aviso
        assertArrayEquals(id, m.id)
        assertTrue(m.activa)
        assertEquals(1_762_700_000_123L, m.marcaMs)
        assertNotNull(LlamadaPayload.decode(LlamadaPayload.encode(LlamadaPayload.Aviso(id, false, 1))))

        val bueno = LlamadaPayload.encode(LlamadaPayload.Aviso(id, true, 5))
        assertNull("sobra un byte", LlamadaPayload.decode(bueno + 0))
        assertNull("falta uno", LlamadaPayload.decode(bueno.copyOf(bueno.size - 1)))
        assertNull("activa imposible", LlamadaPayload.decode(bueno.copyOf().also { it[18] = 2 }))
        assertNull("marca cero", LlamadaPayload.decode(bueno.copyOf().also { it[bueno.size - 1] = 0 }))
        // Lo que ve la 2.27.x: un subtipo que no conoce, descartado sin lanzar.
        assertNull(LlamadaPayload.decode(bueno.copyOf().also { it[1] = 99 }))
    }
}
