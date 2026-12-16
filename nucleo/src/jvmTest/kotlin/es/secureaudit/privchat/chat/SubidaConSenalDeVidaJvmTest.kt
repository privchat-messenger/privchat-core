package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.capacidadBucket
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * O179 (docs/diseno-llamadas-grupo-y-directos.md §19, implementacion.md
 * §4.153): una subida grande se daba por «rendida» —o, peor, llegaba entera
 * con megas cambiados— si algo movia la cola mientras se subia.
 *
 * Lo que pasaba: a `avanzarTransferencias` se llega desde muchos hilos (el de
 * quien pulsa «enviar» en cualquier envio, el diferido con cada señal de vida
 * del contacto y cada ACK, el tick del servicio), no era exclusiva, y todos
 * leian el documento por **el mismo flujo abierto**. Y el recifrado de la cola
 * al rehacer una sesion leia por ese mismo flujo desde otro hilo.
 *
 * Las pruebas «conElFlujoParado» lo fuerzan sin suerte: el documento es de la
 * prueba (por encima del tope de la copia local el motor lee el original), su
 * flujo se queda parado dentro de una lectura y entonces pasa lo otro.
 *
 * Las pruebas «conCopiaLocal» son el caso que se vio en la regresion de la
 * fase 1 (archivo con copia local, leida de la boveda): ahi no hay donde poner
 * una puerta, asi que lo otro pasa muchas veces mientras se sube, y al final
 * se compara el archivo byte a byte.
 */
class SubidaConSenalDeVidaJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = mutableMapOf<String, SecureStorage>()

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
        ).also {
            it.abridorDocumento = AbridorDocumento { origen, desde ->
                File(origen).takeIf { f -> f.exists() }?.inputStream()?.also { e -> e.skip(desde) }
            }
            it.start()
            motores.add(it)
            almacenes[it.peerId] = storage
        }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-o179").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 90, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(50)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    /** [quien] añade a [otro], se escriben, y la conversacion queda en calma. */
    private fun emparejar(quien: ChatEngine, otro: ChatEngine) {
        quien.addContactFromInvitation(otro.createInvitation("otro"), "Otro")
        quien.sendText(otro.peerId, "hola")
        espera("el saludo llega") { mensajes(otro, quien.peerId).any { it.body == "hola" } }
        espera("los mapas de capacidades se cruzan") { otro.oyeNotaVozGrupo(quien.peerId) && quien.oyeNotaVozGrupo(otro.peerId) }
        otro.sendText(quien.peerId, "hola a ti")
        espera("y la respuesta") { mensajes(quien, otro.peerId).any { it.body == "hola a ti" } }
        Thread.sleep(700)
    }

    /** Ana y Bruno: Bruno es quien sube. */
    private fun emparejados(): Pair<ChatEngine, ChatEngine> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(bruno, ana)
        return ana to bruno
    }

    // ---- El documento de la prueba: sabe quien lo esta leyendo ----

    /** @param puertaDesde posicion del documento a partir de la cual la primera lectura se queda parada. */
    private class Vigia(val puertaDesde: Long = 0) {
        val faltas = CopyOnWriteArrayList<String>()
        val primeraLectura = AtomicBoolean(false)
        val hayLector = CountDownLatch(1)
        val puerta = CountDownLatch(1)
        val huboFalta = CountDownLatch(1)

        fun falta(que: String, otro: Thread?) {
            val yo = Thread.currentThread()
            fun pila(t: Thread) = t.stackTrace.filter { it.className.startsWith("es.secureaudit") }
                .joinToString("\n") { "        ${it.className.substringAfterLast('.')}.${it.methodName}:${it.lineNumber}" }
            faltas.add(
                "$que\n    hilo «${yo.name}»:\n${pila(yo)}" +
                    (otro?.let { "\n    hilo «${it.name}»:\n${pila(it)}" } ?: ""),
            )
            huboFalta.countDown()
            puerta.countDown()
        }

        fun sinFaltas() = assertTrue("el flujo del documento se ha usado desde dos hilos:\n" + faltas.joinToString("\n"), faltas.isEmpty())
    }

    /** Un documento sintetico: el byte de cada posicion sale de la posicion. Cada flujo abierto vigila el suyo. */
    private class FlujoVigilado(private val vigia: Vigia, desde: Long, private val total: Long) : InputStream() {
        private var pos = desde
        private val dentro = AtomicInteger(0)
        @Volatile private var lector: Thread? = null
        @Volatile private var cerrado = false

        override fun read(): Int {
            val uno = ByteArray(1)
            return if (read(uno, 0, 1) <= 0) -1 else uno[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val cuantos = dentro.incrementAndGet()
            try {
                if (cuantos > 1) vigia.falta("dos hilos leen a la vez del mismo flujo", lector) else lector = Thread.currentThread()
                if (cerrado) vigia.falta("se lee de un flujo ya cerrado", null)
                // La lectura elegida se queda aqui dentro hasta que la prueba
                // abra la puerta: es el «mientras se esta leyendo un fragmento».
                if (pos >= vigia.puertaDesde && vigia.primeraLectura.compareAndSet(false, true)) {
                    vigia.hayLector.countDown()
                    vigia.puerta.await(60, TimeUnit.SECONDS)
                }
                synchronized(this) {
                    if (pos >= total) return -1
                    val n = minOf(len.toLong(), total - pos).toInt()
                    for (i in 0 until n) b[off + i] = byteEn(pos + i)
                    pos += n
                    return n
                }
            } finally {
                dentro.decrementAndGet()
            }
        }

        override fun close() {
            if (dentro.get() > 0 && lector !== Thread.currentThread()) vigia.falta("se cierra el flujo mientras otro hilo lo lee", lector)
            cerrado = true
        }
    }

    /** Lanza la subida de un documento sin copia local (lo lee el motor del original) en su hilo. */
    private inner class SubidaVigilada(val bruno: ChatEngine, val ana: ChatEngine, val vigia: Vigia) {
        val trozo = capacidadBucket("ATTACHMENT_FRAGMENT")
        // Un fragmento por encima del tope de la copia local.
        val tamano = COPIA_LOCAL_MAX + trozo
        @Volatile var id: String? = null
        @Volatile var error: Throwable? = null
        val hilo: Thread

        init {
            assertTrue("Bruno sabe que Ana recibe archivos grandes", bruno.soportaArchivosGb(ana.peerId))
            bruno.abridorDocumento = AbridorDocumento { origen, desde ->
                if (origen == "doc://grande") FlujoVigilado(vigia, desde, tamano)
                else File(origen).takeIf { f -> f.exists() }?.inputStream()?.also { e -> e.skip(desde) }
            }
            hilo = thread(name = "prueba-quien-pulsa-enviar") {
                runCatching { id = bruno.sendAttachmentStream(ana.peerId, "grande.bin", tamano, "doc://grande") }.onFailure { error = it }
            }
            assertTrue("la subida llega a la lectura donde se para", vigia.hayLector.await(120, TimeUnit.SECONDS))
        }

        fun transferencia() = almacenes[bruno.peerId]!!.transferenciasActivas("outgoing", ana.peerId).firstOrNull()

        /** Abre la puerta y espera a que la ventana se confirme entera (o a que la subida se rinda). */
        fun soltarYTerminarLaVentana() {
            vigia.puerta.countDown()
            hilo.join(120_000)
            assertNull("el envio no lanza", error)
            val almacen = almacenes[bruno.peerId]!!
            espera("la ventana se confirma entera, o la subida se rinde", 180) {
                val t = almacen.transferencia(id!!)
                t == null || t.estado != "activa" || t.confirmados >= VENTANA_FRAGMENTOS
            }
            vigia.sinFaltas()
            assertEquals("la subida sigue viva", "activa", almacen.transferencia(id!!)?.estado)
        }
    }

    // ---- Con el flujo parado: sin suerte ----

    @Test
    fun elFlujoDelDocumentoNoSeUsaDesdeDosHilosALaVez() = subidaConElFlujoParado(contactoEscribe = true)

    /** El control: lo mismo, sin que el contacto diga nada. Tiene que pasar siempre. */
    @Test
    fun sinQueElContactoEscribaElFlujoLoLeeUnSoloHilo() = subidaConElFlujoParado(contactoEscribe = false)

    private fun subidaConElFlujoParado(contactoEscribe: Boolean) {
        val (ana, bruno) = emparejados()
        val vigia = Vigia()
        val subida = SubidaVigilada(bruno, ana, vigia)

        // Quien pulso «enviar» esta dentro de la lectura del fragmento 0.
        if (contactoEscribe) {
            ana.sendText(bruno.peerId, "¿sigues ahi?")
            espera("a Bruno le llega lo de Ana") { mensajes(bruno, ana.peerId).any { it.body == "¿sigues ahi?" } }
        }
        // Margen para que la cola diferida de Bruno llegue a la transferencia
        // (y salga sin entrar, que es lo correcto).
        vigia.huboFalta.await(3, TimeUnit.SECONDS)
        subida.soltarYTerminarLaVentana()
    }

    /**
     * Quien sube un archivo le escribe al mismo contacto: su texto no espera
     * detras de la lectura del otro hilo (sale y llega con la puerta todavia
     * cerrada) y no toca el flujo.
     */
    @Test
    fun quienEscribeDuranteLaSubidaNiEsperaNiTocaElFlujo() {
        val (ana, bruno) = emparejados()
        val vigia = Vigia()
        val subida = SubidaVigilada(bruno, ana, vigia)

        val t0 = System.currentTimeMillis()
        bruno.sendText(ana.peerId, "mientras sube")
        val tardo = System.currentTimeMillis() - t0
        espera("el texto llega con la subida parada", 20) { mensajes(ana, bruno.peerId).any { it.body == "mientras sube" } }
        vigia.sinFaltas()
        assertEquals("la puerta sigue cerrada: el texto no ha esperado a la lectura", 1L, vigia.puerta.count)
        assertTrue("enviar el texto ha tardado $tardo ms con otro hilo leyendo el documento", tardo < 5_000)
        subida.soltarYTerminarLaVentana()
    }

    /**
     * El despertar que no se puede perder. Mientras un hilo avanza (parado
     * dentro de una lectura), Bruno manda OTRO archivo a Carla: su tick sale
     * sin entrar y no cifra nada. Al terminar el primero nadie mas va a mover
     * la cola —Carla no ha recibido nada, asi que no dice nada—: si el que
     * salio sin entrar no deja encargada la pasada, el archivo de Carla no
     * sale nunca.
     */
    @Test
    fun loQueSeQuedoSinAvanzarSaleSoloCuandoElOtroHiloTermina() {
        val (ana, bruno) = emparejados()
        val carla = motor("carla")
        emparejar(bruno, carla)
        val vigia = Vigia()
        val subida = SubidaVigilada(bruno, ana, vigia)
        val almacen = almacenes[bruno.peerId]!!

        val trozo = capacidadBucket("ATTACHMENT_FRAGMENT")
        val datos = ByteArray(trozo * 3) { byteEn(it.toLong()) }
        val doc = File(raiz, "para-carla.bin").also { it.writeBytes(datos) }
        val t0 = System.currentTimeMillis()
        val idCarla = bruno.sendAttachmentStream(carla.peerId, "para-carla.bin", doc.length(), doc.absolutePath)
        val tardo = System.currentTimeMillis() - t0
        vigia.sinFaltas()
        assertEquals("la puerta sigue cerrada", 1L, vigia.puerta.count)
        assertTrue("mandar el segundo archivo ha tardado $tardo ms con otro hilo leyendo", tardo < 10_000)
        Thread.sleep(500)
        assertEquals("con otro hilo avanzando, de lo de Carla no se ha cifrado nada", 0, almacen.transferencia(idCarla)?.siguiente)

        subida.soltarYTerminarLaVentana()
        espera("lo de Carla sale y se confirma sin que nadie toque nada", 60) { almacen.transferencia(idCarla)?.estado == "hecha" }
        espera("Carla lo tiene entero") {
            mensajes(carla, bruno.peerId).any { it.attachment?.name == "para-carla.bin" && it.attachment?.enCurso == false }
        }
        val enCarla = mensajes(carla, bruno.peerId).first { it.attachment?.name == "para-carla.bin" }
        val copia = java.io.ByteArrayOutputStream()
        carla.copiarAdjuntoA(enCarla.id, copia)
        assertArrayEquals("y byte a byte igual", datos, copia.toByteArray())
    }

    /**
     * Rehacer la sesion a mitad de una subida: la cola se recifra, y los
     * fragmentos ya encolados se vuelven a leer del documento por el mismo
     * cursor que el avance tiene a medio leer en otro hilo.
     */
    @Test
    fun rehacerLaSesionAMitadDeUnaLecturaNoTocaElFlujoDelOtroHilo() {
        val (ana, bruno) = emparejados()
        val trozo = capacidadBucket("ATTACHMENT_FRAGMENT")
        // La puerta, a mitad del octavo mega: ya hay fragmentos encolados que recifrar.
        val vigia = Vigia(puertaDesde = 7L * trozo + trozo / 2)
        val subida = SubidaVigilada(bruno, ana, vigia)
        assertTrue("hay fragmentos encolados antes de rehacer", (subida.transferencia()?.siguiente ?: 0) >= 6)

        var rehecha = false
        val rehacer = thread(name = "prueba-quien-rehace") { rehecha = bruno.rehacerSesion(ana.peerId) }
        vigia.huboFalta.await(3, TimeUnit.SECONDS)
        vigia.puerta.countDown()
        rehacer.join(120_000)
        assertTrue("la sesion se rehace", rehecha)
        subida.soltarYTerminarLaVentana()
    }

    // ---- Con copia local: muchas veces, y al final byte a byte ----

    /** Sube un archivo de 25 megas con copia local mientras [molestar] hace lo suyo, y lo compara en el destino. */
    private fun subidaConCopiaLocal(molestar: (ana: ChatEngine, bruno: ChatEngine, existe: () -> Boolean, sigue: () -> Boolean) -> Unit) {
        val (ana, bruno) = emparejados()
        val trozo = capacidadBucket("ATTACHMENT_FRAGMENT")
        val datos = ByteArray(trozo * 25) { byteEn(it.toLong()) }
        val doc = File(raiz, "charla.bin").also { it.writeBytes(datos) }
        val almacen = almacenes[bruno.peerId]!!

        val seguir = AtomicBoolean(true)
        val existe = { almacen.transferenciasActivas("outgoing", ana.peerId).isNotEmpty() }
        var fallo: Throwable? = null
        val molestia = thread(name = "prueba-lo-otro") {
            runCatching { molestar(ana, bruno, existe) { seguir.get() } }.onFailure { fallo = it }
        }
        try {
            Thread.sleep(100)
            val id = bruno.sendAttachmentStream(ana.peerId, "charla.bin", doc.length(), doc.absolutePath)
            espera("la subida termina o se rinde", 240) { almacen.transferencia(id)?.estado != "activa" }
            assertEquals("la subida termina, no se rinde", "hecha", almacen.transferencia(id)?.estado)
            seguir.set(false)
            espera("Ana lo tiene entero") {
                mensajes(ana, bruno.peerId).any { it.attachment?.name == "charla.bin" && it.attachment?.enCurso == false }
            }
            val enAna = mensajes(ana, bruno.peerId).first { it.attachment?.name == "charla.bin" }
            val copia = java.io.ByteArrayOutputStream()
            ana.copiarAdjuntoA(enAna.id, copia)
            assertArrayEquals("y byte a byte igual", datos, copia.toByteArray())
        } finally {
            seguir.set(false)
            molestia.join(20_000)
        }
        assertNull("lo otro no lanza", fallo)
    }

    /** El contacto escribe desde antes de empezar y durante los primeros segundos, y luego calla. */
    @Test
    fun conCopiaLocalAguantaQueElContactoEscribaAlEmpezar() = subidaConCopiaLocal { ana, bruno, existe, sigue ->
        var i = 0
        var hasta = Long.MAX_VALUE
        while (sigue() && System.currentTimeMillis() < hasta) {
            ana.sendText(bruno.peerId, "mensaje ${i++}")
            if (hasta == Long.MAX_VALUE && existe()) hasta = System.currentTimeMillis() + 3_000
            Thread.sleep(20)
        }
    }

    /** Quien sube le sigue escribiendo al mismo contacto durante toda la subida. */
    @Test
    fun conCopiaLocalAguantaQueQuienSubeSigaEscribiendo() = subidaConCopiaLocal { ana, bruno, existe, sigue ->
        while (sigue() && !existe()) Thread.sleep(1)
        var i = 0
        while (sigue() && i < 300) {
            bruno.sendText(ana.peerId, "de bruno ${i++}")
            Thread.sleep(100)
        }
    }

    /** El tick general (el del servicio) salta cada poco durante toda la subida. */
    @Test
    fun conCopiaLocalAguantaElTickDelServicio() = subidaConCopiaLocal { _, bruno, existe, sigue ->
        while (sigue() && !existe()) Thread.sleep(1)
        while (sigue()) {
            bruno.processRetryTick()
            Thread.sleep(20)
        }
    }

    /** La sesion se rehace dos veces a mitad de la subida: la cola se recifra leyendo de la copia local. */
    @Test
    fun conCopiaLocalAguantaRehacerLaSesionAMitad() = subidaConCopiaLocal { ana, bruno, existe, sigue ->
        while (sigue() && !existe()) Thread.sleep(1)
        repeat(2) {
            Thread.sleep(400)
            if (sigue()) assertTrue("la sesion se rehace", bruno.rehacerSesion(ana.peerId))
        }
    }
}

private fun byteEn(pos: Long): Byte = ((pos * 31) xor (pos ushr 7)).toByte()
