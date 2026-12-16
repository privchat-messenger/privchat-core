package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.FALLOS_SESION_ROTA
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * AUDITORIA 2026-09 — el relleno gasta eslabones de la cadena de envio que
 * NUNCA se reintentan (`ChatEngine.sendDummy`: «No pasa por la cola de
 * reintentos»). Con el otro extremo apagado, cada relleno perdido es un
 * hueco que el receptor tendra que saltar cuando vuelva. `MAX_SKIP` son
 * 1000.
 *
 * Esto mide que pasa cuando ese hueco pasa de 1000.
 */
class AuditoriaHuecoRellenoTest {

    private lateinit var raiz: File
    private val nodos = mutableListOf<Nodo>()

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        var storage: SecureStorage = abrir()
            private set
        val transporte = LoopbackTransport("loopback://${identity.peerId}")
        var engine: ChatEngine = crear()
            private set

        private fun abrir() = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()),
        )

        private fun crear() = ChatEngine(
            identity, prekeys, storage, transporte, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 },
        ).also { it.start() }

        val peerId: String get() = identity.peerId
        fun apagarRed() = transporte.stop()
        fun encenderRed() = engine.let { LoopbackNetwork.register(transporte.myAddress(), it::onWire) }
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before fun preparar() { raiz = Files.createTempDirectory("auditoria-hueco").toFile() }

    @After fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(que: String, cond: () -> Boolean) {
        val fin = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < fin) { if (cond()) return; Thread.sleep(50) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private fun mensajes(n: Nodo, p: String) = n.engine.state.value.messages(p)
    private fun contacto(n: Nodo, p: String) = n.engine.state.value.contacts.first { it.peerId == p }

    /**
     * Desde la 2.3 (lote de la auditoria, C-1): por encima de MAX_SKIP la
     * cadena de recepcion avanza sin guardar las claves que sobran, asi que
     * el mensaje de Ana LLEGA tras 1005 rellenos perdidos y nadie marca la
     * sesion como rota. Antes esta misma prueba demostraba lo contrario.
     */
    @Test
    fun milRellenosPerdidosYaNoMatanLaConversacion() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("saludo") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("respuesta") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }

        // Bruno se va: apagon del movil, sin red, lo que sea.
        bruno.apagarRed()

        // Ana sigue mandando relleno a Bruno, como hace el
        // DummyTrafficScheduler cada 20-90 s. Ninguno llega y ninguno se
        // reintenta, pero TODOS gastan un eslabon de la cadena.
        var enviados = 0
        repeat(1005) { if (!ana.engine.sendDummy(bruno.peerId)) enviados++ }
        println("C1 rellenos que NO se entregaron: $enviados de 1005")

        // Bruno vuelve.
        bruno.encenderRed()
        ana.engine.sendText(bruno.peerId, "sigues ahi?")
        espera("tras 1005 huecos el mensaje de Ana llega") { mensajes(bruno, ana.peerId).any { it.body == "sigues ahi?" } }
        println("C1 tras volver, ¿llega el mensaje de Ana? true")

        // Y el diagnostico que ve el usuario: nada roto, en ningun lado.
        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "otra vez $i") }
        espera("los tres siguientes tambien") { mensajes(bruno, ana.peerId).count { it.body.startsWith("otra vez") } == FALLOS_SESION_ROTA }
        assertFalse("Bruno no marca la sesion como rota", contacto(bruno, ana.peerId).sesionRota)
        assertFalse("Ana tampoco", contacto(ana, bruno.peerId).sesionRota)

        // Y el sentido contrario sigue funcionando, como siempre.
        bruno.engine.sendText(ana.peerId, "yo si te leo")
        espera("Bruno->Ana vivo") { mensajes(ana, bruno.peerId).any { it.body == "yo si te leo" } }

        // Lo que se guardo del hueco: acotado, y **sin crecer con el hueco**.
        //
        // La afirmacion es contra el tope documentado (`TOPE_CLAVES_OMITIDAS`,
        // el techo FIFO), no contra MAX_SKIP: del hueco entran como mucho
        // MAX_SKIP, pero encima de esas se apilan las de la conversacion
        // normal de esta misma prueba, asi que el total puede pasar de 1000
        // por unas pocas. Estuvo escrito como `<= 1000` desde la 2.3.0 y era
        // **inestable**: con el mismo codigo daba 1000, 1000 y 1003 en tres
        // vueltas seguidas, segun cuantos mensajes legitimos cayeran dentro de
        // la ventana. Una prueba de seguridad que a veces falla es peor que no
        // tenerla, porque ensena a volver a lanzarla hasta que salga verde.
        //
        // Lo que de verdad fija C-1 es que esto **no crece con el hueco**: se
        // perdieron 1005 rellenos y no hay 1005 claves guardadas.
        val json = bruno.storage.loadRatchetStateJson(ana.peerId)!!
        val guardadas = org.json.JSONObject(json).getJSONArray("skipped_keys").length()
        println("C1 claves omitidas guardadas tras el hueco: $guardadas")
        assertTrue(
            "por encima del techo FIFO documentado: $guardadas > ${RatchetState.TOPE_CLAVES_OMITIDAS}",
            guardadas <= RatchetState.TOPE_CLAVES_OMITIDAS,
        )
        assertTrue(
            "las claves guardadas crecen con el hueco: $guardadas para $enviados rellenos perdidos",
            guardadas <= 1000 + 50,
        )
    }

    /** Para contrastar: con 900 huecos (por debajo de MAX_SKIP) sí sobrevive. */
    @Test
    fun novecientosHuecosTodaviaSeSalvan() {
        val ana = nodo("ana2")
        val bruno = nodo("bruno2")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("saludo") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("respuesta") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        bruno.apagarRed()
        repeat(900) { ana.engine.sendDummy(bruno.peerId) }
        bruno.encenderRed()
        ana.engine.sendText(bruno.peerId, "sigues ahi?")
        espera("con 900 huecos si llega") { mensajes(bruno, ana.peerId).any { it.body == "sigues ahi?" } }
        val json = bruno.storage.loadRatchetStateJson(ana.peerId)!!
        println("C2 con 900 huecos: ratchet_state de ${json.length / 1024} KiB, que se reescribe en cada mensaje")
    }
}
