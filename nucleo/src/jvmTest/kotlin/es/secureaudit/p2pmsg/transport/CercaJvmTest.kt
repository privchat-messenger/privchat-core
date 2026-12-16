package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.MessageState
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import kotlin.concurrent.thread

/**
 * «En persona» en JVM (docs/diseno-sin-internet.md §5–§7, plan fase 1): el
 * sello, el apretón y las tramas, y dos motores que se hablan por el enlace
 * cercano con el «internet» (el bus en memoria) apagado.
 */
class CercaJvmTest {

    // ---------------- Sellos (§6.2) ----------------

    @Test
    fun losDosExtremosDerivanLaMismaClaveYElMismoSello() {
        val ana = IdentityKeyPair.generate()
        val bruno = IdentityKeyPair.generate()
        val deAna = Cerca.claveDelPar(ana.x25519.jcaPrivate, bruno.x25519.publicKey, ana.peerId, bruno.peerId)
        val deBruno = Cerca.claveDelPar(bruno.x25519.jcaPrivate, ana.x25519.publicKey, bruno.peerId, ana.peerId)
        assertArrayEquals(deAna, deBruno)
        assertEquals(32, deAna.size)
        val t = 1_790_000_000_000L
        assertArrayEquals(Cerca.selloActual(deAna, t), Cerca.selloActual(deBruno, t))
        assertEquals(Cerca.SELLO_BYTES, Cerca.selloActual(deAna, t).size)
        // Otro par, otro sello: no se puede enlazar con nadie.
        val otro = IdentityKeyPair.generate()
        val deOtro = Cerca.claveDelPar(ana.x25519.jcaPrivate, otro.x25519.publicKey, ana.peerId, otro.peerId)
        assertFalse(Cerca.selloActual(deAna, t).contentEquals(Cerca.selloActual(deOtro, t)))
    }

    @Test
    fun elSelloCambiaCadaPeriodoYNoSeParecenEntreSi() {
        val clave = CryptoPrimitives.randomBytes(32)
        // Al principio de un periodo, para que «el mismo periodo» sea el mismo.
        val t = Cerca.periodo(1_790_000_000_000L) * Cerca.PERIODO_MS
        val a = Cerca.selloActual(clave, t)
        val b = Cerca.selloActual(clave, t + Cerca.PERIODO_MS)
        assertFalse(a.contentEquals(b))
        assertArrayEquals(a, Cerca.selloActual(clave, t + Cerca.PERIODO_MS - 1))
    }

    @Test
    fun relojesDesviadosNueveMinutosSeReconocenSiempreYVeinticincoNunca() {
        val clave = CryptoPrimitives.randomBytes(32)
        val base = 1_790_000_000_000L
        for (paso in 0 until 20) {
            val t = base + paso * 37_000L
            val esperados = Cerca.sellosEsperados(clave, t)
            assertEquals(3, esperados.size)
            val nueve = Cerca.selloActual(clave, t + 9 * 60_000L)
            val menosNueve = Cerca.selloActual(clave, t - 9 * 60_000L)
            val veinticinco = Cerca.selloActual(clave, t + 25 * 60_000L)
            assertTrue("+9 min en el paso $paso", esperados.any { it.contentEquals(nueve) })
            assertTrue("-9 min en el paso $paso", esperados.any { it.contentEquals(menosNueve) })
            assertFalse("+25 min en el paso $paso", esperados.any { it.contentEquals(veinticinco) })
        }
    }

    // ---------------- Enlace (§5.2) ----------------

    private class ParDeCanales {
        val servidor = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val cliente = Socket(InetAddress.getLoopbackAddress(), servidor.localPort)
        val aceptado: Socket = servidor.accept()
        val a: CanalCerca = CanalFlujos(cliente.getInputStream(), cliente.getOutputStream(), { cliente.close() }, "a")
        val b: CanalCerca = CanalFlujos(aceptado.getInputStream(), aceptado.getOutputStream(), { aceptado.close() }, "b")
        fun cerrar() {
            runCatching { cliente.close() }
            runCatching { aceptado.close() }
            runCatching { servidor.close() }
        }
    }

    @Test
    fun elApretonConElMismoSecretoAbreYLasTramasVanYVuelven() {
        val clave = CryptoPrimitives.randomBytes(32)
        val par = ParDeCanales()
        try {
            val a = EnlaceCerca(par.a, clave, iniciador = true)
            val b = EnlaceCerca(par.b, clave, iniciador = false)
            var okB = false
            val hiloB = thread {
                val saludo = EnlaceCerca.leerSaludo(par.b)!!
                assertEquals(Cerca.VERSION, saludo.version)
                okB = b.responder(saludo)
            }
            assertTrue(a.apretar(Cerca.selloActual(clave, System.currentTimeMillis())))
            hiloB.join(5_000)
            assertTrue(okB)
            assertTrue(a.abierto && b.abierto)

            val sobre = CryptoPrimitives.randomBytes(1201)
            assertTrue(a.enviarSobre(sobre))
            val trama = b.recibir()!!
            assertEquals(EnlaceCerca.TIPO_SOBRE, trama.tipo)
            assertArrayEquals(sobre, trama.carga)

            val grande = CryptoPrimitives.randomBytes(1_048_753)
            val hiloLector = thread { assertArrayEquals(grande, a.recibir()!!.carga) }
            assertTrue(b.enviarSobre(grande))
            hiloLector.join(10_000)

            assertTrue(b.enviarPeticion(byteArrayOf(1, 2, 3)))
            val peticion = a.recibir()!!
            assertEquals(EnlaceCerca.TIPO_PETICION, peticion.tipo)
            assertArrayEquals(byteArrayOf(1, 2, 3), peticion.carga)

            a.cerrar()
            assertNull(b.recibir())
        } finally {
            par.cerrar()
        }
    }

    @Test
    fun unExtranoSinElSecretoNoAbreElEnlace() {
        val par = ParDeCanales()
        try {
            val a = EnlaceCerca(par.a, CryptoPrimitives.randomBytes(32), iniciador = true)
            val b = EnlaceCerca(par.b, CryptoPrimitives.randomBytes(32), iniciador = false)
            var okB = true
            val hiloB = thread {
                val saludo = EnlaceCerca.leerSaludo(par.b)!!
                okB = b.responder(saludo)
            }
            val okA = a.apretar(CryptoPrimitives.randomBytes(16))
            hiloB.join(5_000)
            assertFalse(okA)
            assertFalse(okB)
            assertFalse(a.abierto)
            assertFalse(b.abierto)
        } finally {
            par.cerrar()
        }
    }

    // ---------------- Un medio que no arranca se dice (fallo 83) ----------------

    @Test
    fun siNingunMedioArrancaElEstadoLoDice() {
        val t = TransporteCerca("aaaa")
        t.anadirMedio(object : MedioCerca {
            override val nombre = "roto"
            override fun activar(
                anuncios: () -> List<ByteArray>,
                alVer: (ByteArray, () -> CanalCerca?) -> Unit,
                alEntrante: (CanalCerca) -> Unit,
            ) = throw IllegalStateException("el puerto lo tiene otro")
            override fun desactivar() {}
        })
        assertTrue(t.tieneMedios)
        assertFalse(t.estado.value.sinMedio)
        t.activarContacto("bbbb", "dir-b", CryptoPrimitives.randomBytes(32), System.currentTimeMillis() + 60_000)
        assertTrue("encendido y sin ningún medio: la interfaz tiene que poder decirlo", t.estado.value.sinMedio)
        t.parar()
        assertFalse(t.estado.value.sinMedio)
        // Y una plataforma sin medios (el iPhone) no ofrece el modo.
        assertFalse(TransporteCerca("cccc").tieneMedios)
    }

    // ---------------- Dos motores por el enlace (§5.3, §5.4) ----------------

    private class Extremo(
        val engine: ChatEngine,
        val loopback: LoopbackTransport,
        val cerca: TransporteCerca,
        val medio: MedioTcpPrueba,
        val identity: IdentityKeyPair,
        val storage: SecureStorage,
    ) {
        val direccion: String get() = loopback.myAddress()
    }

    private lateinit var raiz: File
    private val extremos = mutableListOf<Extremo>()

    private fun extremo(etiqueta: String, latidoMs: Long = TransporteCerca.SILENCIO_LATIDO_MS, muertoMs: Long = TransporteCerca.SILENCIO_MUERTO_MS): Extremo {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val loopback = LoopbackTransport("loopback://${identity.peerId}")
        val cerca = TransporteCerca(identity.peerId, latidoMs, muertoMs)
        val medio = MedioTcpPrueba(etiqueta)
        cerca.anadirMedio(medio)
        val transporte = RoutingTransport(loopback, null, cerca)
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = transporte,
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        return Extremo(engine, loopback, cerca, medio, identity, storage).also { extremos.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-cerca").toFile()
        // Todo el registro del enlace, para leer en el informe que paso por donde.
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (e in extremos) runCatching { e.cerca.parar() }
        for (e in extremos) runCatching { e.engine.close() }
        RedDePrueba.limpiar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 20_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(e: Extremo, peer: String) = e.engine.state.value.messages(peer)

    /** Emparejados por el bus (el «internet») en los dos sentidos. */
    private fun emparejados(): Pair<Extremo, Extremo> {
        val ana = extremo("ana")
        val bruno = extremo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.engine.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.engine.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.engine.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.engine.peerId).any { it.body == "hola a ti" } }
        espera("todo confirmado") {
            mensajes(ana, bruno.engine.peerId).all { it.state == MessageState.ACKED || !it.outgoing } &&
                mensajes(bruno, ana.engine.peerId).all { it.state == MessageState.ACKED || !it.outgoing }
        }
        return ana to bruno
    }

    /** «Sin internet»: el bus deja de entregar a los dos. */
    private fun sinInternet(vararg es: Extremo) {
        for (e in es) LoopbackNetwork.unregister(e.direccion)
    }

    /** Como la app: las claves se piden al motor cada vez (§6.5: la semilla cambia con el modo encendido). */
    private fun activar(a: Extremo, b: Extremo, hastaMs: Long) =
        a.cerca.activarContacto(b.engine.peerId, b.direccion, { a.engine.clavesCercaCon(b.engine.peerId) }, hastaMs)

    private fun enPersona(a: Extremo, b: Extremo, hastaMs: Long = System.currentTimeMillis() + 60 * 60 * 1000L) {
        activar(a, b, hastaMs)
        activar(b, a, hastaMs)
        espera("el enlace entre los dos") { a.cerca.enlaceVivo(b.direccion) && b.cerca.enlaceVivo(a.direccion) }
    }

    @Test
    fun conElInternetApagadoElTextoLlegaPorElEnlaceYVuelveElAck() {
        val (ana, bruno) = emparejados()
        sinInternet(ana, bruno)
        // Sin enlace, nada llega: la cola espera.
        ana.engine.sendText(bruno.engine.peerId, "no llegaré todavía")
        Thread.sleep(1_500)
        assertFalse(mensajes(bruno, ana.engine.peerId).any { it.body == "no llegaré todavía" })

        enPersona(ana, bruno)
        assertEquals(1, ana.cerca.enlacesVivos().size)
        // Lo que esperaba sale en cuanto hay enlace («Ahora»), y lo nuevo también.
        ana.engine.retryNow(bruno.engine.peerId)
        ana.engine.sendText(bruno.engine.peerId, "en persona")
        espera("los dos textos llegan a Bruno por el enlace") {
            mensajes(bruno, ana.engine.peerId).map { it.body }.containsAll(listOf("no llegaré todavía", "en persona"))
        }
        espera("Ana ve los dos confirmados: el ACK volvió por el enlace") {
            mensajes(ana, bruno.engine.peerId).filter { it.outgoing }.all { it.state == MessageState.ACKED }
        }
        // Y en el otro sentido, sin que nadie toque nada.
        bruno.engine.sendText(ana.engine.peerId, "yo también")
        espera("la respuesta llega a Ana") { mensajes(ana, bruno.engine.peerId).any { it.body == "yo también" } }
    }

    @Test
    fun unaFotoDeDosMegasCruzaElEnlaceEntera() {
        val (ana, bruno) = emparejados()
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
        val foto = ByteArray(2 * 1024 * 1024) { (it * 7).toByte() }
        ana.engine.sendAttachment(bruno.engine.peerId, "foto.jpg", foto)
        espera("la foto llega a Bruno", ms = 60_000) {
            mensajes(bruno, ana.engine.peerId).any { it.attachment?.name == "foto.jpg" && it.attachment?.sizeBytes == foto.size.toLong() }
        }
        val recibida = mensajes(bruno, ana.engine.peerId).first { it.attachment?.name == "foto.jpg" }.attachment!!
        assertArrayEquals(foto, bruno.engine.readAttachment(recibida.id))
        espera("Ana ve la foto confirmada", ms = 60_000) {
            mensajes(ana, bruno.engine.peerId).any { it.attachment?.name == "foto.jpg" && it.state == MessageState.ACKED }
        }
    }

    @Test
    fun siElEnlaceCaeAMitadElRestoSigueEnCuantoVuelveElInternet() {
        val (ana, bruno) = emparejados()
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
        val foto = ByteArray(3 * 1024 * 1024) { (it * 13).toByte() }
        // Un enlace lento (unos 300 KB/s), como una radio de verdad: así el corte pilla la foto a medias.
        RedDePrueba.frenoMsPor64KB = 200
        // En otro hilo: sendAttachment empuja la cola en el hilo que llama y
        // por el enlace frenado tardaría lo que tarde la foto entera.
        thread { ana.engine.sendAttachment(bruno.engine.peerId, "grande.bin", foto) }
        // Se aleja: deja de verse el anuncio del otro (si no, se volverían a
        // enlazar en un segundo) y se cortan los sockets con la foto en vuelo.
        Thread.sleep(1_500)
        ana.medio.anuncia = false
        bruno.medio.anuncia = false
        RedDePrueba.cortarTodo()
        RedDePrueba.frenoMsPor64KB = 0
        espera("los dos ven el enlace caído") { !ana.cerca.enlaceVivo(bruno.direccion) && !bruno.cerca.enlaceVivo(ana.direccion) }
        // Sin internet y sin enlace, nada más llega.
        Thread.sleep(1_000)
        // (la interfaz ya enseña el adjunto a medias, con su progreso: lo que no debe haber es el fichero entero)
        assertFalse(
            mensajes(bruno, ana.engine.peerId).any {
                it.attachment?.name == "grande.bin" &&
                    runCatching { bruno.engine.readAttachment(it.attachment!!.id).size == foto.size }.getOrDefault(false)
            },
        )
        // Vuelve el internet: la cola sigue desde donde estaba.
        LoopbackNetwork.register(ana.direccion) { ana.engine.onWire(it) }
        LoopbackNetwork.register(bruno.direccion) { bruno.engine.onWire(it) }
        ana.engine.retryNow(bruno.engine.peerId, todo = true)
        espera("la foto acaba llegando por el bus", ms = 60_000) {
            mensajes(bruno, ana.engine.peerId).any { it.attachment?.name == "grande.bin" && it.attachment?.sizeBytes == foto.size.toLong() }
        }
        assertArrayEquals(foto, bruno.engine.readAttachment(mensajes(bruno, ana.engine.peerId).first { it.attachment?.name == "grande.bin" }.attachment!!.id))
    }

    /**
     * Visto el 27-09: por Bluetooth los textos llegaban y las
     * fotos no. Un fragmento de foto es un sobre de 1 MB; por un enlace lento
     * tarda más en cruzar que el silencio tras el que el enlace se da por
     * muerto, porque mientras se escribe o se lee una trama grande no se
     * contaba como tráfico. Aquí el enlace va a ~100 KB/s y el «silencio
     * muerto» es de 3 s: la foto de 1,5 MB tarda más que eso en cruzar.
     */
    @Test
    fun unaFotoPorUnEnlaceLentoNoSeCortaPorSilencio() {
        val ana = extremo("ana", latidoMs = 1_000, muertoMs = 3_000)
        val bruno = extremo("bruno", latidoMs = 1_000, muertoMs = 3_000)
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.engine.peerId, "hola")
        espera("el saludo") { mensajes(ana, bruno.engine.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.engine.peerId, "hola a ti")
        espera("la respuesta") { mensajes(bruno, ana.engine.peerId).any { it.body == "hola a ti" } }
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
        // El mantenimiento del servicio, más a menudo que en la app para que se note.
        val vivo = java.util.concurrent.atomic.AtomicBoolean(true)
        val tic = thread(isDaemon = true) {
            while (vivo.get()) {
                ana.cerca.mantenimiento()
                bruno.cerca.mantenimiento()
                Thread.sleep(250)
            }
        }
        try {
            RedDePrueba.frenoMsPor64KB = 600 // ~107 KB/s: un fragmento de 1 MB tarda ~10 s
            val foto = ByteArray(1_500_000) { (it * 11).toByte() }
            thread { ana.engine.sendAttachment(bruno.engine.peerId, "lenta.jpg", foto) }
            espera("la foto cruza el enlace lento entera", ms = 90_000) {
                mensajes(bruno, ana.engine.peerId).any { it.attachment?.name == "lenta.jpg" } &&
                    runCatching {
                        bruno.engine.readAttachment(mensajes(bruno, ana.engine.peerId).first { it.attachment?.name == "lenta.jpg" }.attachment!!.id).size == foto.size
                    }.getOrDefault(false)
            }
        } finally {
            vivo.set(false)
            tic.join(2_000)
            RedDePrueba.frenoMsPor64KB = 0
        }
    }

    @Test
    fun elRellenoNuncaSaleporElEnlace() {
        val (ana, bruno) = emparejados()
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
        val antes = bruno.engine.dummyTraffic.value.received
        repeat(5) { ana.engine.sendDummy(bruno.engine.peerId) }
        Thread.sleep(1_000)
        assertEquals("el relleno no debe cruzar el enlace cercano", antes, bruno.engine.dummyTraffic.value.received)
    }

    @Test
    fun unExtranoQueAnunciaSellosNoConsigueNada() {
        val (ana, bruno) = emparejados()
        sinInternet(ana, bruno)
        // Un tercero con el modo encendido «hacia Ana» pero sin su secreto.
        val carlos = extremo("carlos")
        carlos.cerca.activarContacto(ana.engine.peerId, ana.direccion, CryptoPrimitives.randomBytes(32), System.currentTimeMillis() + 60_000)
        activar(ana, bruno, System.currentTimeMillis() + 60_000)
        Thread.sleep(1_500)
        assertTrue(ana.cerca.enlacesVivos().isEmpty())
        assertTrue(carlos.cerca.enlacesVivos().isEmpty())
        // Con Bruno de verdad, sí.
        activar(bruno, ana, System.currentTimeMillis() + 60_000)
        espera("Ana y Bruno se enlazan a pesar de Carlos") { ana.cerca.enlaceVivo(bruno.direccion) }
        assertEquals(setOf(bruno.direccion), ana.cerca.enlacesVivos())
    }

    @Test
    fun alCaducarElPlazoElEnlaceSeCierraYElMedioSeApaga() {
        val (ana, bruno) = emparejados()
        sinInternet(ana, bruno)
        enPersona(ana, bruno, hastaMs = System.currentTimeMillis() + 2_000)
        Thread.sleep(2_200)
        ana.cerca.mantenimiento()
        bruno.cerca.mantenimiento()
        espera("los enlaces cerrados") { ana.cerca.enlacesVivos().isEmpty() && bruno.cerca.enlacesVivos().isEmpty() }
        assertTrue(ana.cerca.objetivosActivos().isEmpty())
        assertFalse("el medio se apaga cuando no queda nadie", ana.medio.activo)
    }

    @Test
    fun laInvitacionCompactaSeCompletaPorElEnlaceSinInternet() {
        val ana = extremo("ana")
        val bruno = extremo("bruno")
        sinInternet(ana, bruno)
        // Ana muestra el QR compacto; Bruno lo escanea. Sin internet, `PCIF` no
        // tiene onion al que ir: va por el enlace de la invitación (§6.4).
        val texto = ana.engine.createInvitation("para bruno")
        val inviteId = ana.engine.state.value.invitations.first().inviteId
        val qr = ana.engine.invitationQrPayload(inviteId)
        ana.cerca.anunciarInvitacion(inviteId, System.currentTimeMillis() + 60_000)
        bruno.cerca.buscarInvitacion(inviteId, ana.direccion, System.currentTimeMillis() + 60_000)
        espera("el enlace de invitación") { bruno.cerca.enlaceVivo(ana.direccion) }
        val peer = bruno.engine.addContactFromInvitation(qr, "Ana")
        assertEquals(ana.engine.peerId, peer)
        // El tick pide el resto por el enlace y el contacto deja de estar pendiente.
        // Como en la app, el tick se repite: con la suite entera (CPU ocupada
        // más de una hora) la primera petición podía agotar su plazo y, con un
        // solo tick, nadie la repetía (falló así una vez el 30-10).
        var ultimoTick = 0L
        espera("Bruno tiene las claves de Ana") {
            if (System.currentTimeMillis() - ultimoTick >= 2_000) { ultimoTick = System.currentTimeMillis(); bruno.engine.processRetryTick() }
            bruno.engine.claveCercaCon(ana.engine.peerId) != null
        }
        // Y Ana, que ya sabe quién es, hace que el enlace responda por su dirección.
        // Desde H8 (2.22.2) solo vale DURANTE la entrega del apretón, que es
        // cuando la app lo hace (PrivChatServices, aviso de contacto nuevo): la
        // llamada de después, desde la prueba, dependía de que en ese instante
        // entrara otro sobre por el enlace (2.23.1: se veía fallar 2 de cada 3).
        val reasignado = java.util.concurrent.atomic.AtomicReference<Boolean?>(null)
        ana.engine.onContactoNuevo = { _, id -> if (id == inviteId) reasignado.set(ana.cerca.reasignarInvitacion(inviteId, bruno.direccion)) }
        // El primer sobre (con handshake) también va por el enlace de la invitación.
        bruno.engine.sendText(ana.engine.peerId, "hola sin internet")
        espera("Ana recibe el saludo") { mensajes(ana, bruno.engine.peerId).any { it.body == "hola sin internet" } }
        espera("el enlace se reasigna") { reasignado.get() != null }
        assertTrue("el enlace de la invitación no se reasignó", reasignado.get() == true)
        ana.engine.sendText(bruno.engine.peerId, "hola a ti")
        espera("Bruno recibe la respuesta") { mensajes(bruno, ana.engine.peerId).any { it.body == "hola a ti" } }
        assertTrue(texto.isNotEmpty())
    }

    // ---------------- La clave del par renovada (§6.5) ----------------

    private fun v1(a: Extremo, b: Extremo): ByteArray =
        Cerca.claveDelPar(a.identity.x25519.jcaPrivate, b.identity.x25519.publicKey, a.engine.peerId, b.engine.peerId)

    /** Los dos anuncian con la misma clave, que no es la de identidad, y ninguno acepta ya la de identidad. */
    private fun enV2(a: Extremo, b: Extremo): Boolean {
        val ka = a.engine.clavesCercaCon(b.engine.peerId) ?: return false
        val kb = b.engine.clavesCercaCon(a.engine.peerId) ?: return false
        val vieja = v1(a, b)
        return ka.anuncio.contentEquals(kb.anuncio) && !ka.anuncio.contentEquals(vieja) &&
            ka.aceptadas.none { it.contentEquals(vieja) } && kb.aceptadas.none { it.contentEquals(vieja) }
    }

    /** Tráfico de fondo por el «internet»: el relleno también lleva la cola. */
    private fun charlar(a: Extremo, b: Extremo) {
        a.engine.sendDummy(b.engine.peerId)
        b.engine.sendDummy(a.engine.peerId)
        Thread.sleep(150)
    }

    private fun esperaV2(a: Extremo, b: Extremo) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite && !enV2(a, b)) charlar(a, b)
        assertTrue("los dos pasan a la clave renovada", enV2(a, b))
    }

    @Test
    fun conElTraficoNormalLosDosPasanALaClaveRenovadaYElEnlaceVaConElla() {
        val (ana, bruno) = emparejados()
        assertArrayEquals("los dos calculan la misma v1", v1(ana, bruno), v1(bruno, ana))
        esperaV2(ana, bruno)
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
        ana.engine.sendText(bruno.engine.peerId, "con la clave nueva")
        espera("llega por el enlace") { mensajes(bruno, ana.engine.peerId).any { it.body == "con la clave nueva" } }
        // El paquete también va con ella, y se abre.
        bruno.cerca.desactivarContacto(ana.direccion)
        ana.cerca.desactivarContacto(bruno.direccion)
        ana.engine.sendText(bruno.engine.peerId, "a mano")
        val paquete = ana.engine.crearPaquete(bruno.engine.peerId)!!
        val abierto = bruno.engine.importarPaquete(paquete.fichero)!!
        assertEquals(ana.engine.peerId, abierto.peerId)
        assertTrue(abierto.abiertos >= 1)
    }

    @Test
    fun laSemillaRotaYSoloSeGuardanLasUltimas() {
        val (ana, bruno) = emparejados()
        esperaV2(ana, bruno)
        val (dueno, otro) = if (ana.engine.peerId < bruno.engine.peerId) ana to bruno else bruno to ana
        val primera = dueno.storage.semillasPar(otro.engine.peerId).first { it.estado == "confirmada" }.id
        es.secureaudit.privchat.chat.ClavesPar.rotarMs = 1
        try {
            val vistas = mutableSetOf(primera)
            val limite = System.currentTimeMillis() + 30_000
            while (System.currentTimeMillis() < limite && vistas.size < 4) {
                charlar(dueno, otro)
                dueno.storage.semillasPar(otro.engine.peerId).filter { it.estado == "confirmada" }.forEach { vistas.add(it.id) }
            }
            assertTrue("rotó varias veces: $vistas", vistas.size >= 4)
            val delDueno = dueno.storage.semillasPar(otro.engine.peerId)
            assertTrue("el dueño guarda como mucho dos confirmadas y una pendiente",
                delDueno.count { it.estado == "confirmada" } <= 2 && delDueno.count { it.estado == "pendiente" } <= 1)
            assertTrue("el otro guarda como mucho tres (más la que usa)", otro.storage.semillasPar(dueno.engine.peerId).size <= 4)
            assertFalse("la primera ya no está en ningún lado",
                (delDueno + otro.storage.semillasPar(dueno.engine.peerId)).any { it.id == primera })
        } finally {
            es.secureaudit.privchat.chat.ClavesPar.rotarMs = es.secureaudit.privchat.chat.ClavesPar.ROTAR_MS
        }
        esperaV2(ana, bruno)
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
    }

    @Test
    fun siUnoPierdeSusSemillasVuelvenALaV1YLaRehacenConElSiguienteIntercambio() {
        val (ana, bruno) = emparejados()
        esperaV2(ana, bruno)
        val antes = ana.engine.clavesCercaCon(bruno.engine.peerId)!!.anuncio
        // El que no propone lo pierde todo (una base vieja restaurada, por ejemplo).
        val otro = if (ana.engine.peerId > bruno.engine.peerId) ana else bruno
        val dueno = if (otro === ana) bruno else ana
        otro.storage.semillasPar(dueno.engine.peerId).forEach { otro.storage.borrarSemillaPar(dueno.engine.peerId, it.id) }
        esperaV2(ana, bruno)
        assertFalse("es una semilla nueva", ana.engine.clavesCercaCon(bruno.engine.peerId)!!.anuncio.contentEquals(antes))
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
    }

    @Test
    fun conUnaVersionQueNoMandaColaTodoSigueEnLaV1YElEnlaceFunciona() {
        val ana = extremo("ana")
        val bruno = extremo("bruno")
        bruno.engine.colaCercaActiva = false
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.engine.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.engine.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.engine.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.engine.peerId).any { it.body == "hola a ti" } }
        repeat(20) { charlar(ana, bruno) }
        val vieja = v1(ana, bruno)
        assertArrayEquals(vieja, ana.engine.clavesCercaCon(bruno.engine.peerId)!!.anuncio)
        assertArrayEquals(vieja, bruno.engine.clavesCercaCon(ana.engine.peerId)!!.anuncio)
        sinInternet(ana, bruno)
        enPersona(ana, bruno)
        bruno.engine.sendText(ana.engine.peerId, "por el enlace, en v1")
        espera("llega") { mensajes(ana, bruno.engine.peerId).any { it.body == "por el enlace, en v1" } }
    }
}
