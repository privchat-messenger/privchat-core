package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger

/**
 * O190 (29-11-2026): el ACK que no sale a la primera se reintenta solo.
 *
 * Dos motores de verdad sobre el bus en memoria; el transporte de Bruno puede fallar sus envíos (el onion de Ana «no
 * contesta»). Antes, el ACK guardado solo salía con una señal de vida de Ana, al volver la red o con «Ahora»; si
 * ninguno mandaba nada más, Ana veía su mensaje «sin confirmar» para siempre (el experimento de
 * `docs/mediciones/bloque2-2026-11-29/O190-ack/`). Ahora el tick general lo reintenta con la espera de un mensaje.
 *
 * Las esperas de producción (30 s, 1, 5, 15 y 30 min; 24 h de horizonte) se acortan aquí con `esperaDeAcks` y
 * `horizonteDeAcks`.
 */
class AckQueNoSalioJvmTest {

    private class TransporteQueFalla(private val interior: LoopbackTransport) : Transport {
        @Volatile var fallar = false

        /** Lo que tarda en fallar un envío (un circuito que no monta). */
        @Volatile var tardaEnFallarMs = 0L
        val fallados = AtomicInteger()
        val enviados = AtomicInteger()
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            if (fallar) {
                if (tardaEnFallarMs > 0) Thread.sleep(tardaEnFallarMs)
                fallados.incrementAndGet()
                return false
            }
            enviados.incrementAndGet()
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private class Aparato(val motor: ChatEngine, val red: TransporteQueFalla, val base: SecureStorage) {
        val id get() = motor.peerId
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun aparato(etiqueta: String): Aparato {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val t = TransporteQueFalla(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity, prekeys = PrekeyBundle.generate(identity), storage = storage, transport = t,
            displayName = "", attachmentsDir = File(raiz, "att_$etiqueta"), contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return Aparato(engine, t, storage)
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-o190").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(ms: Long, condicion: () -> Boolean): Boolean {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return true
            Thread.sleep(25)
        }
        return condicion()
    }

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)
    private fun estadoEnAna(ana: Aparato, bruno: Aparato, cuerpo: String) = mensajes(ana.motor, bruno.id).first { it.body == cuerpo }.state

    /** Ana y Bruno emparejados, con un mensaje confirmado en cada sentido y todo lo del arranque ya cruzado. */
    private fun emparejados(): Pair<Aparato, Aparato> {
        val ana = aparato("ana")
        val bruno = aparato("bruno")
        bruno.motor.addContactFromInvitation(ana.motor.createInvitation("ana"), "Ana")
        bruno.motor.sendText(ana.id, "hola")
        assertTrue(espera(20_000) { mensajes(ana.motor, bruno.id).any { it.body == "hola" } })
        assertTrue(espera(20_000) { ana.motor.oyeNotaVozGrupo(bruno.id) && bruno.motor.oyeNotaVozGrupo(ana.id) })
        Thread.sleep(700)
        ana.motor.sendText(bruno.id, "hola a ti")
        assertTrue(espera(20_000) { mensajes(ana.motor, bruno.id).any { it.body == "hola a ti" && it.state == MessageState.ACKED } })
        return ana to bruno
    }

    /** Ana escribe [cuerpos] con el onion de Ana sin contestar a Bruno: a Bruno le llegan, y sus ACK se quedan guardados. */
    private fun anaEscribeYLosAckNoSalen(ana: Aparato, bruno: Aparato, vararg cuerpos: String) {
        bruno.red.fallar = true
        for (c in cuerpos) {
            ana.motor.sendText(bruno.id, c)
            assertTrue("«$c» le llega a Bruno", espera(10_000) { mensajes(bruno.motor, ana.id).any { it.body == c } })
        }
        assertTrue(
            "los ${cuerpos.size} ACK quedan guardados: ${bruno.base.acksPendientes(ana.id)}",
            espera(5_000) { bruno.base.acksPendientes(ana.id) == cuerpos.size },
        )
        // Lo que Bruno intentara por su cuenta en ese instante ya ha fallado: se espera a que la cuenta se quede quieta.
        var antes = -1
        espera(3_000) { val ahora = bruno.red.fallados.get(); (ahora == antes).also { antes = ahora; if (!it) Thread.sleep(300) } }
    }

    /** Un tick general de Bruno, y lo que tarda su hilo de ACK en hacer lo suyo. Devuelve cuántos envíos de Bruno han fallado en él. */
    private fun tickDeBruno(bruno: Aparato, esperaMs: Long = 400): Int {
        val antes = bruno.red.fallados.get()
        bruno.motor.processRetryTick()
        Thread.sleep(esperaMs)
        return bruno.red.fallados.get() - antes
    }

    @Test
    fun control_sinFalloElMensajeSeConfirmaEnseguida() {
        val (ana, bruno) = emparejados()
        ana.motor.sendText(bruno.id, "¿te llegó?")
        assertTrue(espera(10_000) { estadoEnAna(ana, bruno, "¿te llegó?") == MessageState.ACKED })
        assertEquals(0, bruno.base.acksPendientes(ana.id))
    }

    @Test
    fun elAckQueNoSalioALaPrimeraSaleSoloConLosTicksDeSiempre() {
        val (ana, bruno) = emparejados()
        bruno.motor.esperaDeAcks = { 0.3 }
        anaEscribeYLosAckNoSalen(ana, bruno, "¿te llegó?")
        // El onion de Ana vuelve a contestar. Nadie escribe nada más, nadie pulsa «Ahora».
        bruno.red.fallar = false
        assertEquals("sin el ACK, Ana lo ve sin confirmar", MessageState.SENT_UNCONFIRMED, estadoEnAna(ana, bruno, "¿te llegó?"))
        // Los ticks generales de los dos, como los da el servicio.
        val confirmado = espera(8_000) {
            bruno.motor.processRetryTick()
            ana.motor.processRetryTick()
            Thread.sleep(150)
            estadoEnAna(ana, bruno, "¿te llegó?") == MessageState.ACKED
        }
        assertTrue("con los ticks de siempre el ACK guardado sale y Ana ve su mensaje confirmado: ${estadoEnAna(ana, bruno, "¿te llegó?")}", confirmado)
        assertEquals("no queda ningún ACK guardado", 0, bruno.base.acksPendientes(ana.id))
    }

    @Test
    fun conTresAckGuardadosYElOnionCaidoSeHaceUnSoloIntentoPorHueco() {
        val (ana, bruno) = emparejados()
        bruno.motor.esperaDeAcks = { 0.6 }
        anaEscribeYLosAckNoSalen(ana, bruno, "uno", "dos", "tres")
        Thread.sleep(700)
        // Toca: un tick, UN intento (no tres), y los tres ACK siguen guardados, en su orden.
        val filasAntes = bruno.base.acksPendientesConFila(ana.id).map { it.first }
        assertEquals("un solo intento de envío con tres ACK guardados", 1, tickDeBruno(bruno))
        assertEquals("los tres siguen guardados, las mismas filas en el mismo orden", filasAntes, bruno.base.acksPendientesConFila(ana.id).map { it.first })
        // Antes de que pase la espera, otro tick no intenta nada.
        assertEquals("dentro de la espera, ningún intento", 0, tickDeBruno(bruno, esperaMs = 100))
        // Pasada, otro hueco: otro intento, uno.
        Thread.sleep(700)
        assertEquals("pasada la espera, un intento más", 1, tickDeBruno(bruno))
        // También por el camino de la señal de vida («Ahora», vuelve la red, Ana habla): el mismo código, un intento.
        val antes = bruno.red.fallados.get()
        bruno.motor.retryNow(ana.id)
        assertEquals("con «reintentar ahora» y el onion caído, un intento, no tres", 1, bruno.red.fallados.get() - antes)
        assertEquals(3, bruno.base.acksPendientes(ana.id))
        // El onion vuelve: salen los tres y Ana ve los tres confirmados.
        bruno.red.fallar = false
        Thread.sleep(700)
        bruno.motor.processRetryTick()
        assertTrue(
            "los tres confirmados: ${listOf("uno", "dos", "tres").map { estadoEnAna(ana, bruno, it) }}",
            espera(8_000) { listOf("uno", "dos", "tres").all { estadoEnAna(ana, bruno, it) == MessageState.ACKED } },
        )
        assertEquals(0, bruno.base.acksPendientes(ana.id))
    }

    @Test
    fun laEsperaCreceYVuelveACeroConUnaSenalDeVida() {
        val (ana, bruno) = emparejados()
        // Primer escalón corto, los siguientes largos.
        bruno.motor.esperaDeAcks = { if (it == 0) 0.4 else 30.0 }
        anaEscribeYLosAckNoSalen(ana, bruno, "¿te llegó?")
        Thread.sleep(500)
        assertEquals("primer reintento a ciegas", 1, tickDeBruno(bruno))
        // El segundo escalón es de 30 s: los ticks de mientras no intentan nada.
        Thread.sleep(600)
        assertEquals("en el segundo escalón todavía no toca", 0, tickDeBruno(bruno, esperaMs = 150))
        assertEquals(0, tickDeBruno(bruno, esperaMs = 150))
        // Una señal de vida de Ana (aquí, «reintentar ahora» hacia ella): se intenta en el acto, y la cuenta vuelve a empezar.
        val antes = bruno.red.fallados.get()
        bruno.motor.retryNow(ana.id)
        assertEquals("con la señal de vida se intenta ya", 1, bruno.red.fallados.get() - antes)
        Thread.sleep(500)
        assertEquals("y la espera ha vuelto al primer escalón, no al tercero", 1, tickDeBruno(bruno))
    }

    @Test
    fun conUnIntentoEnVueloLosTicksNoAmontonanOtros() {
        val (ana, bruno) = emparejados()
        bruno.motor.esperaDeAcks = { if (it == 0) 0.3 else 30.0 }
        anaEscribeYLosAckNoSalen(ana, bruno, "uno", "dos")
        Thread.sleep(400)
        // El onion caído tarda en fallar (un circuito que no monta): mientras, llegan ocho ticks.
        bruno.red.tardaEnFallarMs = 900
        val antes = bruno.red.fallados.get()
        repeat(8) {
            bruno.motor.processRetryTick()
            Thread.sleep(60)
        }
        Thread.sleep(1_500)
        assertEquals("ocho ticks con un intento en vuelo: un solo intento", 1, bruno.red.fallados.get() - antes)
        assertEquals(2, bruno.base.acksPendientes(ana.id))
    }

    @Test
    fun elHorizonteDeLas24HorasCuentaDesdeElAckMasNuevoQueEsperaHaciaEseContacto() {
        val (ana, bruno) = emparejados()
        bruno.motor.esperaDeAcks = { 0.2 }
        anaEscribeYLosAckNoSalen(ana, bruno, "el de ayer", "el de ahora")
        val filas = bruno.base.acksPendientesConFila(ana.id).map { it.first }
        assertEquals(2, filas.size)
        val hace25h = System.currentTimeMillis() / 1000.0 - 25 * 3600
        // Los dos son de hace 25 horas: el tick ya no insiste a ciegas (siguen guardados).
        bruno.base.ejecutarCrudo("UPDATE acks_pendientes SET created_at = ?", arrayOf<Any?>(hace25h))
        Thread.sleep(400)
        assertEquals("con los dos ACK de hace 25 h, ningún intento", 0, tickDeBruno(bruno))
        assertEquals(0, tickDeBruno(bruno))
        assertEquals(2, bruno.base.acksPendientes(ana.id))
        // Uno de hace 25 horas atascado y otro que acaba de fallar: se reintenta (el viejo no deja al nuevo sin reintento).
        bruno.base.ejecutarCrudo("UPDATE acks_pendientes SET created_at = ? WHERE id = ?", arrayOf<Any?>(System.currentTimeMillis() / 1000.0, filas.last()))
        assertEquals("con un ACK de ahora hacia el mismo contacto, se reintenta", 1, tickDeBruno(bruno))
        // Y cuando el onion vuelve salen los dos, el viejo también.
        bruno.red.fallar = false
        Thread.sleep(400)
        bruno.motor.processRetryTick()
        assertTrue(
            "los dos confirmados: ${listOf("el de ayer", "el de ahora").map { estadoEnAna(ana, bruno, it) }}",
            espera(8_000) { listOf("el de ayer", "el de ahora").all { estadoEnAna(ana, bruno, it) == MessageState.ACKED } },
        )
        assertEquals(0, bruno.base.acksPendientes(ana.id))
    }

    @Test
    fun pasadoElHorizonteElTickDejaDeInsistirPeroElAckNoSeTiraYSaleConUnaSenalDeVida() {
        val (ana, bruno) = emparejados()
        bruno.motor.esperaDeAcks = { 0.1 }
        bruno.motor.horizonteDeAcks = 0.6
        anaEscribeYLosAckNoSalen(ana, bruno, "¿te llegó?")
        Thread.sleep(900)
        assertEquals("pasado el horizonte, el tick ya no lo intenta", 0, tickDeBruno(bruno))
        assertEquals(0, tickDeBruno(bruno))
        assertEquals("el ACK no se tira", 1, bruno.base.acksPendientes(ana.id))
        bruno.red.fallar = false
        assertEquals(0, tickDeBruno(bruno).also { Thread.sleep(300) })
        assertEquals("ni con el onion de vuelta lo saca el tick", MessageState.SENT_UNCONFIRMED, estadoEnAna(ana, bruno, "¿te llegó?"))
        bruno.motor.retryNow(ana.id)
        assertTrue("con la señal de vida sale", espera(8_000) { estadoEnAna(ana, bruno, "¿te llegó?") == MessageState.ACKED })
        assertEquals(0, bruno.base.acksPendientes(ana.id))
    }
}
