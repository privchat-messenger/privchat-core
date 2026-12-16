package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.Filas
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Fallo 111 (Android 2.22.0, teléfono real): el mensaje propio no se pintaba
 * al enviar —a veces llegaba antes al otro que a mi pantalla— y el
 * interruptor de «Voz distorsionada» tardaba unos 20 s en reflejarse.
 *
 * La causa es de `ChatEngine`, no de la pantalla: `refresh()` lo llaman a la
 * vez varios hilos (el envío, el tick del servicio, el relleno, la
 * recepción), cada uno lee la base entera y al final **escribía su foto** en
 * `state`. Una foto que empezó ANTES de encolar el mensaje y terminaba
 * DESPUÉS pisaba la buena: el mensaje desaparecía hasta el siguiente
 * refresco (el del final del envío por Tor, o el del siguiente relleno). En
 * un teléfono, con la historia de verdad y grupos grandes, un refresco tarda
 * segundos y la ventana es enorme; en el PC dura milisegundos.
 *
 * Aquí se fabrica esa ventana con un almacén que hace lentas las consultas
 * de mensajes de un hilo concreto (el «refresco lento») y un transporte que
 * tarda en entregar (Tor). Lo que se exige es lo que ve la persona:
 *
 * 1. El mensaje propio está en el estado en cuanto `sendText` lo ha encolado
 *    y **no desaparece** aunque otro refresco más viejo termine después.
 * 2. Lo mismo con el interruptor de voz distorsionada.
 * 3. Con la base lenta para todos (un teléfono cargado), la conversación en
 *    la que se escribe se pinta sin esperar al refresco completo de todas.
 */
class EstadoAlInstanteJvmTest {

    private class AlmacenLento(private val dentro: Almacen) : Almacen {
        @Volatile var lentoMs: Long = 0
        @Volatile var paraTodos: Boolean = false
        override fun ejecutar(sql: String, args: Array<out Any?>) = dentro.ejecutar(sql, args)
        override fun consultar(sql: String, args: Array<out Any?>): Filas {
            val esLento = paraTodos || Thread.currentThread().name.startsWith("refresco-lento")
            if (lentoMs > 0 && esLento && sql.contains("FROM messages")) Thread.sleep(lentoMs)
            return dentro.consultar(sql, args)
        }
        override fun cambiarPassphrase(nueva: CharArray) = dentro.cambiarPassphrase(nueva)
        override fun cerrar() = dentro.cerrar()
    }

    private class TransporteLento(private val interior: LoopbackTransport) : Transport {
        @Volatile var bloqueaMs: Long = 0
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            if (bloqueaMs > 0) Thread.sleep(bloqueaMs)
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private class Motor(val engine: ChatEngine, val almacen: AlmacenLento, val transporte: TransporteLento)

    private fun motor(etiqueta: String): Motor {
        val identity = IdentityKeyPair.generate()
        val almacen = AlmacenLento(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val transporte = TransporteLento(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = SecureStorage(almacen),
            transport = transporte,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return Motor(engine, almacen, transporte)
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-estado").toFile()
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

    private fun emparejar(a: ChatEngine, b: ChatEngine, nombre: String) {
        b.addContactFromInvitation(a.createInvitation(nombre), nombre)
        b.sendText(a.peerId, "hola $nombre")
        espera("el saludo llega") { a.state.value.messages(b.peerId).any { it.body == "hola $nombre" } }
        a.sendText(b.peerId, "hola a ti")
        espera("confirmada") { a.state.value.messages(b.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED } }
    }

    /**
     * Mira [condicion] cada 5 ms durante [duranteMs] y devuelve (ms hasta la
     * primera vez que se cumple, si dejó de cumplirse después).
     */
    private fun vigilar(duranteMs: Long, condicion: () -> Boolean): Pair<Long?, Boolean> {
        val t0 = System.nanoTime()
        var primera: Long? = null
        var perdida = false
        while ((System.nanoTime() - t0) / 1_000_000 < duranteMs) {
            val ok = condicion()
            val ms = (System.nanoTime() - t0) / 1_000_000
            if (ok && primera == null) primera = ms
            if (!ok && primera != null) perdida = true
            Thread.sleep(5)
        }
        return primera to perdida
    }

    @Test
    fun elMensajePropioApareceAlEnviarYNoLoPisaUnRefrescoViejo() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(ana.engine, bruno.engine, "b")
        // Mas conversaciones: el refresco del otro hilo lee los mensajes de cada una.
        for (i in 1..6) emparejar(ana.engine, motor("otro$i").engine, "o$i")
        // Tor tarda en entregar; cada consulta de mensajes del hilo lento, 60 ms
        // (con el cerrojo de la base tomado, como en el telefono).
        ana.transporte.bloqueaMs = 3_000
        ana.almacen.lentoMs = 60
        val lento = Thread({ ana.engine.refresh() }, "refresco-lento").apply { start() }
        Thread.sleep(150)
        Thread({ runCatching { ana.engine.sendText(bruno.engine.peerId, "al instante") } }, "ui").start()
        val (primera, perdida) = vigilar(2_500) {
            ana.engine.state.value.messages(bruno.engine.peerId).any { it.body == "al instante" }
        }
        lento.join()
        println("Mensaje propio: aparece a los $primera ms; desaparece despues: $perdida")
        assertTrue("el mensaje propio no aparecio antes de entregarse (primera=$primera)", primera != null && primera < 400)
        assertTrue("un refresco viejo borro el mensaje propio del estado", !perdida)
    }

    @Test
    fun elInterruptorDeVozSeReflejaAlInstanteYNoVuelveAtras() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(ana.engine, bruno.engine, "b")
        for (i in 1..6) emparejar(ana.engine, motor("otro$i").engine, "o$i")
        ana.almacen.lentoMs = 60
        val lento = Thread({ ana.engine.refresh() }, "refresco-lento").apply { start() }
        Thread.sleep(150)
        Thread({ ana.engine.setVozDistorsionada(bruno.engine.peerId, true) }, "ui").start()
        val (primera, perdida) = vigilar(2_000) {
            ana.engine.state.value.contact(bruno.engine.peerId)?.vozDistorsionada == true
        }
        lento.join()
        println("Interruptor de voz: se refleja a los $primera ms; vuelve atras despues: $perdida")
        assertTrue("el interruptor no se reflejo (primera=$primera)", primera != null && primera < 400)
        assertTrue("un refresco viejo devolvio el interruptor a su valor anterior", !perdida)
    }

    @Test
    fun conLaBaseLentaElChatEnElQueSeEscribeNoEsperaAlRefrescoEntero() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(ana.engine, bruno.engine, "b")
        // Cinco conversaciones más: un refresco completo lee los mensajes de cada una.
        for (i in 1..5) emparejar(ana.engine, motor("otro$i").engine, "o$i")
        ana.transporte.bloqueaMs = 5_000
        ana.almacen.paraTodos = true
        ana.almacen.lentoMs = 100
        // Lo que tarda un refresco completo con esta base, para comparar.
        val t0 = System.nanoTime()
        ana.engine.refresh()
        val completo = (System.nanoTime() - t0) / 1_000_000
        Thread({ runCatching { ana.engine.sendText(bruno.engine.peerId, "deprisa") } }, "ui").start()
        val (primera, _) = vigilar(completo * 2 + 1_000) {
            ana.engine.state.value.messages(bruno.engine.peerId).any { it.body == "deprisa" }
        }
        ana.almacen.lentoMs = 0
        println("Con la base lenta (100 ms por consulta de mensajes, 7 chats): refresco completo $completo ms; el mensaje aparece a los $primera ms")
        assertTrue("el chat espero al refresco completo (primera=$primera, completo=$completo)", primera != null && primera < completo / 2)
    }
}
