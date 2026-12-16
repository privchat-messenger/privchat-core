package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.FALLOS_SESION_ROTA
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * AUDITORIA 2026-09 — el mismo hueco del relleno, pero con los papeles al
 * reves: el que se queda sin poder leer NO es el que guarda la invitacion,
 * asi que el boton «rehacer» no aparece en ninguna de las dos pantallas.
 */
class AuditoriaHueco2Test {

    private lateinit var raiz: File
    private val nodos = mutableListOf<Nodo>()

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        var storage: SecureStorage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()),
        )
        val transporte = LoopbackTransport("loopback://${identity.peerId}")
        val engine: ChatEngine = ChatEngine(
            identity, prekeys, storage, transporte, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 },
        ).also { it.start() }
        val peerId: String get() = identity.peerId
        fun apagarRed() = transporte.stop()
        fun encenderRed() = LoopbackNetwork.register(transporte.myAddress(), engine::onWire)
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before fun preparar() { raiz = Files.createTempDirectory("auditoria-hueco2").toFile() }
    @After fun limpiar() {
        for (n in nodos) n.cerrar(); LoopbackNetwork.unregisterAll(); raiz.deleteRecursively()
    }

    private fun espera(que: String, cond: () -> Boolean) {
        val fin = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < fin) { if (cond()) return; Thread.sleep(50) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private fun mensajes(n: Nodo, p: String) = n.engine.state.value.messages(p)
    private fun contacto(n: Nodo, p: String) = n.engine.state.value.contacts.first { it.peerId == p }

    /**
     * Bruno invita, Ana acepta (Ana guarda la invitacion de Bruno). El que se
     * apaga es Bruno y el que gasta cadena es Ana. Bruno vuelve, no puede
     * leer a Ana, y **no tiene la invitacion de Ana**: su pantalla dice «que
     * lo arregle la otra persona». Y la pantalla de Ana no dice nada, porque
     * ella si puede leer a Bruno.
     */
    /**
     * Desde la 2.3 (C-1a) el hueco del relleno no rompe nada tampoco con los
     * papeles al reves: Bruno invita, Ana acepta y es Bruno el que se apaga;
     * cuando vuelve, lo de Ana llega y ninguno de los dos ve la sesion rota.
     * La senal simetrica (C-1c) se fija aparte, en AuditoriaLoteTest.
     */
    @Test
    fun conLosPapelesAlRevesTampocoSeRompe() {
        val bruno = nodo("bruno3")   // invita
        val ana = nodo("ana3")       // acepta: Ana guarda la invitacion de Bruno
        ana.engine.addContactFromInvitation(bruno.engine.createInvitation("ana"), "Bruno")
        ana.engine.sendText(bruno.peerId, "hola")
        espera("saludo") { mensajes(bruno, ana.peerId).any { it.body == "hola" } }
        bruno.engine.sendText(ana.peerId, "hola a ti")
        espera("respuesta") { mensajes(ana, bruno.peerId).any { it.body == "hola a ti" } }

        bruno.apagarRed()
        repeat(1005) { ana.engine.sendDummy(bruno.peerId) }
        bruno.encenderRed()

        repeat(FALLOS_SESION_ROTA + 1) { i -> ana.engine.sendText(bruno.peerId, "hola? $i") }
        espera("los cuatro llegan") { mensajes(bruno, ana.peerId).count { it.body.startsWith("hola?") } == FALLOS_SESION_ROTA + 1 }
        assertTrue("Bruno no ve la sesion rota", !contacto(bruno, ana.peerId).sesionRota)
        assertTrue("Ana tampoco", !contacto(ana, bruno.peerId).sesionRota)
        bruno.engine.sendText(ana.peerId, "yo te leo bien")
        espera("Bruno->Ana intacto") { mensajes(ana, bruno.peerId).any { it.body == "yo te leo bien" } }
    }
}
