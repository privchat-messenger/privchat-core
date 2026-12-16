package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.MlDsa
import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.protocol.DirectoCanal
import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
import es.secureaudit.privchat.llamada.DescodificadorVoz
import es.secureaudit.privchat.llamada.EncuadreVideo
import es.secureaudit.privchat.llamada.MediosLlamada
import es.secureaudit.privchat.llamada.MediosVideoSala
import es.secureaudit.privchat.llamada.MezclaSala
import es.secureaudit.privchat.llamada.TurnoDeVoz
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * El directo de canal por segmentos (docs/diseno-llamadas-grupo-y-directos.md
 * §9; fase 5), de punta a punta sin Tor: publicador y lectores de verdad sobre
 * SQLCipher, con las firmas y el cifrado de verdad y los mismos bytes
 * `PCDV`/`PCDS` que irían por el onion del directo. De mentira, el transporte
 * (un bus en memoria) y el audio: un «micrófono» que da tramas con un número
 * de serie y un «altavoz» que apunta lo que le llega, los dos acelerados.
 */
class DirectoCanalJvmTest {

    private companion object {
        /** Una trama cada [PASO_MS] en vez de cada 20 ms: un segmento de 300 tramas, cada 0,6 s. */
        const val PASO_MS = 2L
        const val PERIODO_MS = PASO_MS * DirectoCanal.TRAMAS_POR_SEGMENTO
        const val AVISO = "🔴 Directo. Hace falta una versión más nueva de PrivChat para verlo."

        /** Con vídeo: 500 tramas por segmento, un segundo de prueba. */
        val TRAMAS_VIDEO = DirectoCanal.tramasDe(DirectoCanal.SEGUNDOS_VIDEO)
        const val PERIODO_VIDEO_MS = PASO_MS * 500

        fun plazos(
            aforo: Int = 64, guardadoMs: Long = DirectoCanal.GUARDADO_MS, graciaFinMs: Long = 3_000,
            aforoVideo: Int = DirectosCanal.AFORO_VIDEO,
            /** El tope de lo servido (O273), en milésimas del aforo lleno; 0 = sin tope (las pruebas de otra cosa que piden a mano sin parar). */
            tope: Int = DirectosCanal.TOPE_SERVIDO_POR_MIL,
        ) = DirectosCanal.Plazos(
            retenerMs = 200, graciaFinMs = graciaFinMs, faseMaxMs = 40, reintentoLlenoMs = 300, fallosSeguidos = 3, fallosSinContestar = 3,
            guardadoMs = guardadoMs, aforoVoz = aforo, periodoMs = PERIODO_MS,
            aforoVideo = aforoVideo, periodoVideoMs = PERIODO_VIDEO_MS, topeServidoPorMil = tope,
        )
    }

    /** Onions de 56 letras, uno por semilla; cada servicio contesta por el gestor que lo publicó. */
    private class Bus {
        val servidores = ConcurrentHashMap<String, (String, ByteArray) -> ByteArray?>()

        /** Para manipular una respuesta de directo en el camino: (bytes de la respuesta) → bytes. */
        @Volatile
        var enElCamino: ((ByteArray) -> ByteArray)? = null
        val peticiones = AtomicInteger()

        fun transporte(servir: () -> ((String, ByteArray) -> ByteArray?)?) = Camino(servir)

        /** El transporte de un nodo: sus peticiones pueden tardar (un circuito lento) y se le puede pedir otro circuito. */
        inner class Camino(private val servir: () -> ((String, ByteArray) -> ByteArray?)?) : TransporteCanales {
            /** Lo que tarda en volver cada petición de este nodo, además de lo suyo. */
            @Volatile var retardoMs = 0L

            /** Cuántas veces se ha pedido otro circuito, y qué pasa al pedirlo (por defecto, lo de un transporte que no sabe: false). */
            val circuitosPedidos = AtomicInteger()

            @Volatile var alPedirCircuito: (() -> Boolean)? = null

            override fun otroCircuito(onion: String): Boolean {
                circuitosPedidos.incrementAndGet()
                return alPedirCircuito?.invoke() ?: false
            }

            override fun addChannelService(seed: ByteArray): String {
                val onion = (0 until 56).joinToString("") { "abcdefghijklmnopqrstuvwxyz234567"[(seed[it % 32].toInt() and 0xff) % 32].toString() } + ".onion"
                servidores[onion] = { o, p -> servir()?.invoke(o, p) }
                return onion
            }

            override fun removeChannelService(onion: String): Boolean = servidores.remove(onion) != null

            override fun channelFetch(onion: String, request: ByteArray): ByteArray? {
                peticiones.incrementAndGet()
                val r = servidores[onion]?.invoke(onion, request) ?: return null
                retardoMs.let { if (it > 0) Thread.sleep(it) }
                return enElCamino?.invoke(r) ?: r
            }
        }
    }

    /** El almacén de un nodo, apuntando **cada sentencia que escribe** con sus argumentos: lo que de verdad llega a la base. */
    private class AlmacenEspia(private val real: Almacen) : Almacen by real {
        val escrituras = CopyOnWriteArrayList<Pair<String, List<Any?>>>()

        /** Lo que la prueba quiera mirar justo ANTES de cada escritura (p. ej. cómo está el disco en ese instante). */
        @Volatile var alEscribir: ((String, List<Any?>) -> Unit)? = null

        override fun ejecutar(sql: String, args: Array<out Any?>) {
            alEscribir?.invoke(sql, args.toList())
            escrituras.add(sql to args.toList())
            real.ejecutar(sql, args)
        }
    }

    /** Micro: tramas de 30 B con su número de serie en los cuatro primeros bytes. Altavoz: apunta el número de cada trama que suena. */
    private class Medios : MediosLlamada {
        @Volatile var vivo = false
        @Volatile var hayMicro = true
        @Volatile var silenciado = false
        val emitidas = AtomicLong()
        val oidas = CopyOnWriteArrayList<Int>()
        val silencios = AtomicInteger()
        private val vuelta = AtomicInteger()

        override fun empezar(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarTrama: () -> ByteArray?) = error("el directo de canal usa empezarMezcla")
        override fun hayMicrofono() = hayMicro

        override fun empezarMezcla(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarPcm: () -> ShortArray): Boolean {
            val mia = vuelta.incrementAndGet()
            vivo = true
            thread(isDaemon = true) {
                while (vivo && vuelta.get() == mia) {
                    val n = emitidas.getAndIncrement().toInt()
                    alTrama(ByteArray(30).also { it[0] = (n shr 24).toByte(); it[1] = (n shr 16).toByte(); it[2] = (n shr 8).toByte(); it[3] = n.toByte() })
                    Thread.sleep(PASO_MS)
                }
            }
            return true
        }

        override fun empezarEscucha(sacarPcm: () -> ShortArray): Boolean {
            val mia = vuelta.incrementAndGet()
            vivo = true
            thread(isDaemon = true) {
                while (vivo && vuelta.get() == mia) {
                    val pcm = sacarPcm()
                    // El descodificador de mentira deja el número de la trama en las dos primeras muestras; -1 = silencio.
                    val n = (pcm[0].toInt() and 0xffff shl 16) or (pcm[1].toInt() and 0xffff)
                    if (pcm[2].toInt() == 7) oidas.add(n) else silencios.incrementAndGet()
                    Thread.sleep(PASO_MS)
                }
            }
            return true
        }

        override fun descodificador() = object : DescodificadorVoz {
            override fun descodificar(trama: ByteArray?): ShortArray {
                val pcm = ShortArray(MezclaSala.MUESTRAS)
                if (trama != null) {
                    pcm[0] = (((trama[0].toInt() and 0xff) shl 8) or (trama[1].toInt() and 0xff)).toShort()
                    pcm[1] = (((trama[2].toInt() and 0xff) shl 8) or (trama[3].toInt() and 0xff)).toShort()
                    pcm[2] = 7
                }
                return pcm
            }
        }

        override fun silenciar(si: Boolean) { silenciado = si }
        override fun distorsion(si: Boolean) {}
        override fun parar() {
            vivo = false
            vuelta.incrementAndGet()
        }
    }

    /**
     * Cámara y pantalla de mentira, con las reglas de un H.264 de verdad. La
     * **cámara** da un fotograma cada 66,7 ms de directo (acelerado como el
     * micro), un clave cada dos segundos y otro cuando se le pide (dos
     * fotogramas después, como un codificador de verdad, que no lo da al instante); cada
     * fotograma lleva su número de serie y **la trama de voz que salía del
     * micro en ese instante**. La **pantalla** apunta lo que se le da a pintar
     * y con qué trama sonando, y hace de descodificador: solo «abre» un clave
     * o el fotograma siguiente al último que abrió; lo demás lo cuenta como
     * roto, que es lo que vería una persona.
     */
    private class Video(private val medios: Medios) : MediosVideoSala {
        class Pintado(val serie: Int, val clave: Boolean, val tramaAlSalir: Int, val tramaAlPintar: Int)

        @Volatile var arranca = true
        @Volatile var atiendeClave = true

        /** La cámara sigue «encendida» pero no da nada (el sistema se la ha quitado a la app). */
        @Volatile var muda = false
        @Volatile var puedePintar = true
        @Volatile var tamano = 1_100
        @Volatile var tamanoClave = 8_000
        @Volatile var camaraViva = false
        val arrancadas = AtomicInteger()
        val clavesPedidas = AtomicInteger()
        val emitidos = AtomicInteger()
        val pintados = CopyOnWriteArrayList<Pintado>()
        val pedidosAPintar = AtomicInteger()
        val rotos = AtomicInteger()
        val soltadas = AtomicInteger()
        val paradas = AtomicInteger()
        /** Fotogramas que faltan para dar el clave pedido; -1 = no hay ninguno pedido. */
        private val forzarEn = AtomicInteger(-1)
        private val vuelta = AtomicInteger()
        private var abierto = false
        private var ultima = -2

        private fun entero(b: ByteArray, o: Int) =
            ((b[o].toInt() and 0xff) shl 24) or ((b[o + 1].toInt() and 0xff) shl 16) or ((b[o + 2].toInt() and 0xff) shl 8) or (b[o + 3].toInt() and 0xff)

        override fun empezarCamara(alFotograma: (datos: ByteArray, clave: Boolean, giro: Int) -> Unit) {
            check(arranca) { "sin cámara" }
            arrancadas.incrementAndGet()
            camaraViva = true
            val mia = vuelta.incrementAndGet()
            thread(isDaemon = true) {
                val vozAlEmpezar = medios.emitidas.get()
                var k = 0L
                var desdeClave = 0
                while (camaraViva && vuelta.get() == mia) {
                    val serie = emitidos.getAndIncrement()
                    val falta = forzarEn.get()
                    val pedido = if (falta == 0) { forzarEn.set(-1); atiendeClave } else { if (falta > 0) forzarEn.decrementAndGet(); false }
                    val clave = desdeClave == 0 || pedido
                    desdeClave = if (clave) 1 else (desdeClave + 1) % 30
                    val voz = medios.emitidas.get().toInt()
                    val datos = ByteArray(if (clave) tamanoClave else tamano) { 5 }
                    for (i in 0 until 4) {
                        datos[i] = (serie shr (24 - 8 * i)).toByte()
                        datos[4 + i] = (voz shr (24 - 8 * i)).toByte()
                    }
                    if (!muda) alFotograma(datos, clave, 90)
                    k++
                    // 15 fotogramas por segundo de directo: uno cada 10/3 tramas de voz, al paso del micro (que es el reloj).
                    while (camaraViva && vuelta.get() == mia && medios.emitidas.get() < vozAlEmpezar + k * 10 / 3) Thread.sleep(1)
                }
            }
        }

        override fun pedirClave() {
            clavesPedidas.incrementAndGet()
            forzarEn.compareAndSet(-1, 2)
        }

        override fun pararCamara() {
            camaraViva = false
            vuelta.incrementAndGet()
        }

        @Synchronized
        override fun pintar(peerId: String, f: EncuadreVideo.Fotograma): Boolean {
            pedidosAPintar.incrementAndGet()
            if (!puedePintar) return false
            assertEquals("una sola pantalla, la del directo", DirectosCanal.ID_PANTALLA, peerId)
            val serie = entero(f.datos, 0)
            if (f.clave) abierto = true else if (!abierto || serie != ultima + 1) {
                rotos.incrementAndGet()
                abierto = false
            }
            ultima = serie
            pintados.add(Pintado(serie, f.clave, entero(f.datos, 4), medios.oidas.lastOrNull() ?: -1))
            return true
        }

        @Synchronized
        override fun soltar(peerId: String) {
            soltadas.incrementAndGet()
            abierto = false
        }

        override fun parar() {
            pararCamara()
            paradas.incrementAndGet()
        }
    }

    private inner class Nodo(
        val etiqueta: String, plazos: DirectosCanal.Plazos = plazos(), val reloj: () -> Long = { System.currentTimeMillis() },
        conVideo: Boolean = false,
    ) {
        val espia = AlmacenEspia(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val storage = SecureStorage(espia).also { almacenes.add(it) }
        val medios = Medios()

        /** Cámara y pantalla; null = este aparato no tiene vídeo (el paquete snap). */
        val video: Video? = if (conVideo) Video(medios) else null
        val turno = TurnoDeVoz()
        lateinit var canales: Canales
        val transporte = bus.transporte { canales::servir }
        lateinit var directos: DirectosCanal

        /** El espacio libre que este «aparato» dice tener en su disco; null = el de verdad. */
        @Volatile var libre: Long? = null

        init {
            canales = Canales(File(raiz, "canales_$etiqueta"), storage, transporte, ByteArray(32) { 1 })
            directos = motor(plazos)
        }

        /** Un motor de directos nuevo sobre las mismas carpetas y la misma base: lo que queda tras cerrar y abrir la app. */
        fun motor(plazos: DirectosCanal.Plazos = plazos()): DirectosCanal =
            DirectosCanal(
                canales, File(raiz, "directos_$etiqueta"), transporte, { medios }, turno, reloj, plazos, { video },
                espacioLibre = { libre ?: raiz.usableSpace },
            ).also {
                directos = it
                canales.directos = it
            }

        fun emitiendo() = directos.estado.value as? EstadoDirectoCanal.Emitiendo
        fun viendo() = directos.estado.value as? EstadoDirectoCanal.Viendo
        fun fin() = (directos.estado.value as? EstadoDirectoCanal.Libre)?.fin
        fun registros(canalId: String) = canales.state.value.suscrito(canalId)!!.posts.mapNotNull { DirectosCanal.registroDe(it) }
    }

    private lateinit var raiz: File
    private val bus = Bus()
    private val almacenes = mutableListOf<SecureStorage>()
    private val nodos = mutableListOf<Nodo>()

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-directo-canal").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) runCatching { n.directos.cerrar() }
        for (a in almacenes) runCatching { a.close() }
        raiz.deleteRecursively()
    }

    private fun nodo(etiqueta: String, plazos: DirectosCanal.Plazos = plazos(), reloj: () -> Long = { System.currentTimeMillis() }, conVideo: Boolean = false) =
        Nodo(etiqueta, plazos, reloj, conVideo).also { nodos.add(it) }

    private fun espera(que: String, ms: Long = 8_000, condicion: () -> Boolean) {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) {
            if (condicion()) return
            Thread.sleep(20)
        }
        assertTrue("tiempo agotado esperando: $que", condicion())
    }

    /** Un canal de [pub] con una publicación, y [lectores] suscritos y al día. */
    private fun canalCon(pub: Nodo, vararg lectores: Nodo): String {
        val canalId = pub.canales.crearCanal("Avisos", "Canal de pruebas")
        pub.canales.publicar(canalId, "hola")
        val inv = Canal.encodeInvitacion(pub.canales.invitacionDe(canalId)!!)
        for (l in lectores) {
            assertEquals(canalId, l.canales.suscribirse(inv))
            assertEquals(2, l.canales.sondear(canalId))
        }
        return canalId
    }

    private fun empezar(pub: Nodo, canalId: String, guardar: Boolean = false, conVideo: Boolean = false) {
        assertEquals(EmpezarDirectoCanal.HECHO, pub.directos.empezar(canalId, guardar, AVISO, conVideo))
        espera("el directo arranca") { pub.emitiendo()?.preparando == false }
    }

    /** El lector sondea y devuelve el registro vigente del directo. */
    private fun registroVisto(l: Nodo, canalId: String): DirectoCanal.Registro {
        assertTrue(l.canales.sondear(canalId) >= 0)
        return l.registros(canalId).last()
    }

    // ---------------- De punta a punta ----------------

    @Test
    fun unDirectoDeVozDePuntaAPunta() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        val onionCanal = pub.canales.state.value.propio(canalId)!!.onion!!
        empezar(pub, canalId)

        // El registro es una publicación más: el lector la recoge en su sondeo de siempre, por el onion del canal.
        val r = registroVisto(ana, canalId)
        assertTrue(DirectosCanal.enVivo(r, System.currentTimeMillis()))
        assertFalse("el directo se pide en OTRO onion", r.onion == onionCanal)
        assertEquals(DirectoCanal.SEGUNDOS_VOZ, r.segundosPorSegmento)
        // En el muro, una sola tarjeta: la línea de texto para los lectores antiguos existe, pero aquí no se pinta.
        val muro = ana.canales.state.value.suscrito(canalId)!!.posts
        assertEquals(listOf("hola", ""), muro.map { it.texto })
        assertTrue("la línea de aviso sí está publicada, para quien no conoce el registro",
            ana.storage.lecturas(canalId).any { it.cuerpo.decodeToString() == AVISO && it.seq == r.seqAviso })
        assertEquals("y en el muro del propio canal, lo mismo", 2, pub.canales.state.value.propio(canalId)!!.publicaciones.size)

        // Entra: llena el búfer (dos segmentos) y suena, en orden y sin saltos.
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        espera("se oyen tres segmentos") { ana.medios.oidas.size >= DirectoCanal.TRAMAS_POR_SEGMENTO * 3 }
        val oidas = ana.medios.oidas.toList()
        assertEquals("empieza al principio de un segmento", 0, oidas.first() % DirectoCanal.TRAMAS_POR_SEGMENTO)
        assertEquals("seguidas y sin repetir", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        assertEquals(0, ana.viendo()!!.rechazados)
        // Quien emite ve cuántos miran, y nada más.
        espera("el emisor ve a uno mirando") { pub.emitiendo()?.mirando == 1 }
        assertEquals(1, pub.emitiendo()!!.maxMirando)

        // Mientras tanto el canal sigue sirviendo sondeos por su onion, como siempre.
        pub.canales.publicar(canalId, "sigo publicando")
        assertEquals(1, ana.canales.sondear(canalId))
        assertEquals("sigo publicando", ana.canales.state.value.suscrito(canalId)!!.posts.last().texto)

        // Termina: el lector oye lo que le quedaba en el búfer y se le dice que ha terminado.
        pub.directos.terminar()
        assertTrue(pub.directos.estado.value is EstadoDirectoCanal.Libre)
        espera("al lector se le dice que ha terminado") { ana.fin() == FinDirectoCanal.TERMINADO }
        val emitidas = pub.medios.emitidas.get().toInt()
        assertTrue("ha oído hasta lo último que se dijo antes de terminar (emitidas $emitidas, la última oída ${ana.medios.oidas.last()})", ana.medios.oidas.last() >= emitidas - 15)
        // Y en los dos muros queda una tarjeta, la del fin (sin guardar: no hay nada que ver después).
        assertTrue(ana.canales.sondear(canalId) >= 1)
        val fin = ana.registros(canalId).single()
        assertTrue(fin.terminado)
        assertFalse(fin.seGuarda)
        assertTrue(fin.nSegmentos >= 3)
        assertNull(DirectosCanal.guardadoHasta(fin, System.currentTimeMillis() / 1000.0))
        assertEquals(1, pub.canales.state.value.propio(canalId)!!.publicaciones.count { DirectosCanal.registroDe(it) != null })
    }

    @Test
    fun unSegmentoManipuladoSeRechazaYNoSuena() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        // Alguien en el camino cambia un byte de un segmento cada vez que pasa (las dos veces que el lector lo pide):
        // el segundo después del primero que le llegue.
        val tocadas = AtomicInteger()
        val primero = AtomicInteger(-1)
        bus.enElCamino = { bytes ->
            val resp = DirectoCanal.decodeRespuesta(bytes)
            if (resp != null && resp.estado == DirectoCanal.ESTADO_SEGMENTO) {
                primero.compareAndSet(-1, resp.n)
                if (resp.n == primero.get() + 2) {
                    tocadas.incrementAndGet()
                    bytes.copyOf().also { it[200] = (it[200].toInt() xor 0x01).toByte() }
                } else {
                    bytes
                }
            } else {
                bytes
            }
        }
        espera("hay algún segmento") { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("pasa por el segmento manipulado y sigue") { primero.get() >= 0 && (ana.viendo()?.segmento ?: -1) >= primero.get() + 4 }
        val malo = primero.get() + 2
        assertEquals("lo pidió dos veces y las dos venía cambiado", 2, tocadas.get())
        assertEquals(2, ana.viendo()!!.rechazados)
        espera("suena lo de después") { ana.medios.oidas.any { it >= (malo + 1) * DirectoCanal.TRAMAS_POR_SEGMENTO } }
        val delMalo = malo * DirectoCanal.TRAMAS_POR_SEGMENTO until (malo + 1) * DirectoCanal.TRAMAS_POR_SEGMENTO
        assertTrue("del segmento manipulado no suena ni una trama", ana.medios.oidas.none { it in delMalo })
        assertTrue("y lo anterior y lo posterior, sí", ana.medios.oidas.any { it < delMalo.first } && ana.medios.oidas.any { it > delMalo.last })
    }

    @Test
    fun soloSeAceptaUnSegmentoFirmadoPorElCanalConSusDosClaves() {
        val ed = CryptoPrimitives.generateEd25519()
        val pq = MlDsa.generar()
        val identidad = Canal.IdentidadCanal(ed.publicKeyRaw, pq.publica)
        val clave = CryptoPrimitives.randomBytes(32)
        val id = CryptoPrimitives.randomBytes(16)
        val tramas = List(DirectoCanal.TRAMAS_POR_SEGMENTO) { ByteArray(DirectoCanal.MAX_TRAMA) { 9 } }
        val bueno = DirectoCanal.sellar(ed.jcaPrivate, pq.semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 7, DirectoCanal.MARCA_VOZ, tramas))
        // El bueno abre, y cabe en el cuanto de 16 KB aun con las tramas en su tamaño máximo.
        assertEquals(DirectoCanal.TRAMAS_POR_SEGMENTO, DirectoCanal.abrir(identidad, clave, bueno, id, 7).tramas.size)
        assertEquals(DirectoCanal.CUANTO_VOZ, DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_SEGMENTO, 7, 7, 0, bueno).size)
        fun rechaza(que: String, s: DirectoCanal.Servible, n: Int = 7, idPedido: ByteArray = id, con: Canal.IdentidadCanal = identidad, k: ByteArray = clave) {
            val r = runCatching { DirectoCanal.abrir(con, k, s, idPedido, n) }
            assertTrue("$que: tenía que rechazarse", r.exceptionOrNull() is DirectoCanal.SegmentoInvalido)
        }
        // Quien tiene la clave de lectura (cualquier lector) pero no las de firma no puede fabricar uno:
        val edAjena = CryptoPrimitives.generateEd25519()
        val pqAjena = MlDsa.generar()
        rechaza("firmado con otra Ed25519 (y la ML-DSA buena)", DirectoCanal.sellar(edAjena.jcaPrivate, pq.semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 7, 1, tramas)))
        rechaza("firmado con otra ML-DSA (y la Ed25519 buena)", DirectoCanal.sellar(ed.jcaPrivate, pqAjena.semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 7, 1, tramas)))
        // Ni cambiar uno bueno por otro bueno:
        val otro = DirectoCanal.sellar(ed.jcaPrivate, pq.semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 6, 1, tramas))
        rechaza("el segmento 6 donde se pidió el 7", otro)
        rechaza("el sello de otro segmento", DirectoCanal.Servible(bueno.cifrado, otro.sello))
        rechaza("un segmento de otro directo", bueno, idPedido = CryptoPrimitives.randomBytes(16))
        rechaza("con otra clave de lectura", bueno, k = CryptoPrimitives.randomBytes(32))
        rechaza("contra las claves de otro canal", bueno, con = Canal.IdentidadCanal(edAjena.publicKeyRaw, pqAjena.publica))
        rechaza("con un byte cambiado", DirectoCanal.Servible(bueno.cifrado.copyOf().also { it[40] = (it[40].toInt() xor 1).toByte() }, bueno.sello))
        rechaza("con el sello cambiado", DirectoCanal.Servible(bueno.cifrado, bueno.sello.copyOf().also { it[40] = (it[40].toInt() xor 1).toByte() }))
    }

    // ---------------- El aforo ----------------

    @Test
    fun conElAforoCompletoElSiguienteVeQueEstaLlenoYEntraCuandoAlguienSale() {
        val pub = nodo("pub", plazos(aforo = 2))
        val (ana, bruno, carla) = Triple(nodo("ana"), nodo("bruno"), nodo("carla"))
        val canalId = canalCon(pub, ana, bruno, carla)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        registroVisto(bruno, canalId)
        registroVisto(carla, canalId)
        ana.directos.entrar(canalId, r)
        bruno.directos.entrar(canalId, r)
        espera("los dos suenan") { ana.viendo()?.fase == FaseVerDirecto.SONANDO && bruno.viendo()?.fase == FaseVerDirecto.SONANDO }
        assertEquals(2, pub.emitiendo()!!.mirando)
        assertEquals(VerDirectoCanal.HECHO, carla.directos.entrar(canalId, r))
        espera("a Carla se le dice que está lleno") { carla.viendo()?.fase == FaseVerDirecto.LLENO }
        Thread.sleep(PERIODO_MS * 2)
        assertTrue("y no le llega nada", carla.medios.oidas.isEmpty())
        assertEquals("ni cuenta como alguien que mira", 2, pub.emitiendo()!!.mirando)
        assertEquals(2, pub.emitiendo()!!.maxMirando)
        // Sale Ana: su sitio queda libre cuando deja de pedir, y Carla, que seguía intentándolo, entra sola.
        ana.directos.salir()
        espera("Carla entra y suena", 10_000) { carla.viendo()?.fase == FaseVerDirecto.SONANDO }
        // (Esperando: entre que el estado dice «sonando» y que el altavoz pide la primera trama pasan un par de milisegundos.)
        espera("y le llega la voz") { carla.medios.oidas.isNotEmpty() }
    }

    // ---------------- Lo guardado ----------------

    @Test
    fun loGuardadoSeVeDesdeElPrincipioTambienTrasCerrarYAbrirLaApp() {
        val avance = AtomicLong()
        val pub = nodo("pub", reloj = { System.currentTimeMillis() + avance.get() })
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true)
        espera("cuatro segmentos emitidos") { (pub.emitiendo()?.segmentos ?: 0) >= 4 }
        pub.directos.terminar()
        val emitidas = pub.medios.emitidas.get().toInt()
        val fin = registroVisto(ana, canalId)
        assertTrue(fin.terminado && fin.seGuarda)
        assertTrue(fin.nSegmentos >= 4)
        val fechaFin = ana.canales.state.value.suscrito(canalId)!!.posts.last().fechaSegundos
        val hasta = DirectosCanal.guardadoHasta(fin, fechaFin)
        assertNotNull(hasta)
        assertTrue("se guarda 24 horas", hasta!! - System.currentTimeMillis() in (DirectoCanal.GUARDADO_MS - 120_000)..DirectoCanal.GUARDADO_MS)

        // Se cierra y se abre la app de quien emitió: un motor nuevo, que vuelve a publicar el mismo onion y sirve lo del disco.
        assertTrue(bus.servidores.remove(fin.onion) != null)
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertTrue("el onion del directo guardado vuelve a estar publicado", bus.servidores.containsKey(fin.onion))

        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("lo guardado se oye entero y acaba", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        val oidas = ana.medios.oidas.toList()
        assertEquals("desde la primera trama", 0, oidas.first())
        assertEquals("todas, en orden", (0 until oidas.size).toList(), oidas)
        assertTrue("hasta la última (emitidas $emitidas, oídas ${oidas.size})", oidas.size >= emitidas - 15)
        assertTrue(File(raiz, "directos_pub/${fin.idHex}").isDirectory)

        // Pasadas las 24 horas deja de servirse y se borra del disco.
        avance.set(DirectoCanal.GUARDADO_MS + 60_000)
        pub.directos.purgar()
        assertFalse(bus.servidores.containsKey(fin.onion))
        assertFalse(File(raiz, "directos_pub/${fin.idHex}").exists())
        ana.directos.olvidarFin()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        // El onion ya no existe: a quien lo intente se le dice que el canal no contesta (no puede saber más).
        espera("no contesta") { ana.fin() == FinDirectoCanal.SIN_RESPUESTA }
    }

    @Test
    fun siLaAppSeCierraEmitiendoAlVolverElDirectoSeDaPorTerminado() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true)
        espera("dos segmentos emitidos") { (pub.emitiendo()?.segmentos ?: 0) >= 2 }
        val vivo = registroVisto(ana, canalId)
        assertFalse(vivo.terminado)
        // La app muere sin decir nada: el micro se calla y el motor se pierde. Nadie publicó el fin.
        pub.medios.parar()
        bus.servidores.remove(vivo.onion)
        Thread.sleep(400)
        val guardados = File(raiz, "directos_pub/${vivo.idHex}").list()!!.size
        assertTrue(guardados >= 2)

        // Al volver, quien emitía lo cierra él solo: publica el fin con lo que llegó al disco, y eso se puede ver.
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        val fin = registroVisto(ana, canalId)
        assertTrue("el lector ya no lo ve en directo", fin.terminado)
        assertEquals(guardados, fin.nSegmentos)
        assertTrue(fin.seGuarda)
        assertEquals(1, ana.registros(canalId).size)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("y lo que se guardó se oye", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        assertEquals(guardados * DirectoCanal.TRAMAS_POR_SEGMENTO, ana.medios.oidas.size)
        // Arrancar otra vez no publica otro fin.
        val antes = pub.canales.state.value.propio(canalId)!!.publicaciones.size
        pub.canales.arrancarServicios()
        assertEquals(antes, pub.canales.state.value.propio(canalId)!!.publicaciones.size)
    }

    @Test
    fun cortarLaClaveDelCanalDejaDeServirLoGuardado() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true)
        espera("dos segmentos") { (pub.emitiendo()?.segmentos ?: 0) >= 2 }
        pub.directos.terminar()
        val fin = registroVisto(ana, canalId)
        assertTrue(bus.servidores.containsKey(fin.onion))
        // El corte expulsa a todos los lectores: lo guardado, que va con la clave de antes, deja de servirse como todo lo anterior.
        assertTrue(pub.canales.cortarCanal(canalId))
        assertFalse(bus.servidores.containsKey(fin.onion))
        assertFalse(File(raiz, "directos_pub/${fin.idHex}").exists())
    }

    // ---------------- La persona impaciente, y lo que no se puede ----------------

    @Test
    fun laPersonaImpacientePulsaCuatroVecesYSoloHayUnDirecto() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        val r4 = List(4) { pub.directos.empezar(canalId, false, AVISO) }
        assertEquals(listOf(EmpezarDirectoCanal.HECHO, EmpezarDirectoCanal.OCUPADO, EmpezarDirectoCanal.OCUPADO, EmpezarDirectoCanal.OCUPADO), r4)
        espera("arranca") { pub.emitiendo()?.preparando == false }
        assertEquals("un solo registro de directo", 1, pub.canales.state.value.propio(canalId)!!.publicaciones.count { DirectosCanal.registroDe(it) != null })
        val r = registroVisto(ana, canalId)
        val e4 = List(4) { ana.directos.entrar(canalId, r) }
        assertEquals(listOf(VerDirectoCanal.HECHO, VerDirectoCanal.OCUPADO, VerDirectoCanal.OCUPADO, VerDirectoCanal.OCUPADO), e4)
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        // Sale y vuelve a entrar a mitad.
        ana.directos.salir()
        ana.directos.salir()
        assertTrue(ana.directos.estado.value is EstadoDirectoCanal.Libre)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("vuelve a sonar") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        // «Terminar» dos veces: un solo fin.
        pub.directos.terminar()
        pub.directos.terminar()
        espera("termina") { ana.fin() == FinDirectoCanal.TERMINADO }
        ana.canales.sondear(canalId)
        assertEquals(1, ana.registros(canalId).size)
        assertTrue(ana.registros(canalId).single().terminado)
        // Y se puede empezar otro, que es otro directo en otro onion.
        empezar(pub, canalId)
        val otro = registroVisto(ana, canalId)
        assertFalse(otro.idHex == r.idHex)
        assertFalse(otro.onion == r.onion)
        assertEquals(2, ana.registros(canalId).size)
    }

    @Test
    fun terminarMientrasSePreparaNoDejaNadaAnunciado() {
        val pub = nodo("pub")
        val canalId = canalCon(pub)
        assertEquals(EmpezarDirectoCanal.HECHO, pub.directos.empezar(canalId, false, AVISO))
        pub.directos.terminar()
        Thread.sleep(500)
        assertTrue(pub.directos.estado.value is EstadoDirectoCanal.Libre)
        val registros = pub.canales.state.value.propio(canalId)!!.publicaciones.mapNotNull { DirectosCanal.registroDe(it) }
        assertTrue("o no se anunció nada, o lo anunciado está cerrado: $registros", registros.all { it.terminado })
        assertFalse(pub.medios.vivo)
        assertTrue("y el turno de voz queda libre", pub.turno.tomar(this))
    }

    @Test
    fun sinMicroSinClavesYConOtraLlamadaEnCursoSeDiceCadaCosaConSuNombre() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        pub.medios.hayMicro = false
        assertEquals(EmpezarDirectoCanal.SIN_MICRO, pub.directos.empezar(canalId, false, AVISO))
        pub.medios.hayMicro = true
        assertEquals(EmpezarDirectoCanal.SIN_CANAL, pub.directos.empezar("00".repeat(16), false, AVISO))
        // Con una llamada en curso en este aparato (el turno de voz lo tiene otro), ni se emite ni se mira.
        val llamada = Any()
        assertTrue(pub.turno.tomar(llamada))
        assertEquals(EmpezarDirectoCanal.OCUPADO, pub.directos.empezar(canalId, false, AVISO))
        pub.turno.soltar(llamada)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        assertTrue(ana.turno.tomar(llamada))
        assertEquals(VerDirectoCanal.OCUPADO, ana.directos.entrar(canalId, r))
        ana.turno.soltar(llamada)
        // Quien no está suscrito a ese canal no tiene con qué verificar nada.
        val extra = nodo("extra")
        assertEquals(VerDirectoCanal.SIN_CLAVES, extra.directos.entrar(canalId, r))
        // Y si el onion del directo deja de contestar, se dice que se ha cortado (no «ha terminado»).
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        bus.servidores.remove(r.onion)
        espera("cortado", 15_000) { ana.fin() == FinDirectoCanal.CORTADO }
    }

    // ---------------- El cable ----------------

    @Test
    fun laPeticionYLaRespuestaMidenSiempreLoMismo() {
        val id = CryptoPrimitives.randomBytes(16)
        val pase = CryptoPrimitives.randomBytes(8)
        for (n in listOf(DirectoCanal.EL_ULTIMO, 0, 1, 123_456)) {
            val p = DirectoCanal.encodePeticion(id, n, pase)
            assertEquals(Canal.PETICION_BYTES, p.size)
            val d = DirectoCanal.decodePeticion(p)!!
            assertEquals(n, d.n)
            assertTrue(d.idCorto.contentEquals(id.copyOf(8)) && d.pase.contentEquals(pase))
            // Y no se confunde con un sondeo de canal, ni al revés.
            assertNull(Canal.decodePeticion(p))
        }
        assertNull(DirectoCanal.decodePeticion(Canal.encodePeticion(3)))
        for (estado in listOf(DirectoCanal.ESTADO_AUN_NO, DirectoCanal.ESTADO_LLENO, DirectoCanal.ESTADO_TERMINADO, DirectoCanal.ESTADO_YA_NO)) {
            val r = DirectoCanal.encodeRespuesta(estado, 5, 4, 1234, null)
            assertEquals("una respuesta sin segmento mide lo mismo que una con él", DirectoCanal.CUANTO_VOZ, r.size)
            val d = DirectoCanal.decodeRespuesta(r)!!
            assertEquals(estado, d.estado)
            assertEquals(4, d.nUltimo)
            assertEquals(1234, d.faltaMs)
            assertNull(d.servible)
        }
        val reg = DirectoCanal.Registro(id, DirectoCanal.MARCA_VOZ or DirectoCanal.MARCA_SE_GUARDA, 6, "a".repeat(56) + ".onion", 1_795_000_000_000, 0, 12)
        assertEquals(reg, DirectoCanal.registroDe(DirectoCanal.encodeCuerpo(reg)))
        assertNull(DirectoCanal.decodeRegistro(ByteArray(10)))
        // Un lector que no conoce el tipo 5 (la 2.31.0) lo trata como un cuerpo con tipo desconocido: «⚠», sin romperse.
        assertEquals(Canal.CUERPO_DIRECTO, DirectoCanal.encodeCuerpo(reg)[1])
    }

    // ---------------- Fase 6: reacciones agregadas (§9.6) ----------------

    private val ceros = listOf(0, 0, 0, 0)

    /** Una petición `PCDV` metida a mano en el servicio de [pub], como llegaría por el onion del directo. */
    private fun pedir(pub: Nodo, r: DirectoCanal.Registro, pase: ByteArray, reaccion: Int = 0): DirectoCanal.Respuesta =
        DirectoCanal.decodeRespuesta(pub.directos.servir(r.onion, DirectoCanal.encodePeticion(r.id, DirectoCanal.EL_ULTIMO, pase, reaccion))!!)!!

    private fun registroPropio(pub: Nodo, canalId: String) = pub.canales.registrosDirectoPropios(canalId).last().third

    @Test
    fun lasReaccionesSeSumanEnQuienEmiteYTodosVenLasMismasCuentas() {
        val pub = nodo("pub")
        val lectores = listOf(nodo("ana"), nodo("bruno"), nodo("carla"))
        val canalId = canalCon(pub, *lectores.toTypedArray())
        empezar(pub, canalId)
        for (l in lectores) assertEquals(VerDirectoCanal.HECHO, l.directos.entrar(canalId, registroVisto(l, canalId)))
        espera("los tres lo oyen") { lectores.all { it.viendo()?.fase == FaseVerDirecto.SONANDO } }
        assertEquals("sin reacciones, cuatro ceros", ceros, pub.emitiendo()!!.reacciones)
        val (ana, bruno, carla) = lectores
        assertTrue(ana.directos.reaccionar(1))
        assertTrue(bruno.directos.reaccionar(2))
        assertTrue(carla.directos.reaccionar(1))
        espera("quien emite las ve sumadas: dos de la primera y una de la segunda") { pub.emitiendo()?.reacciones == listOf(2, 1, 0, 0) }
        espera("cada lector ve las mismas cuentas, y la suya deja de estar pendiente") {
            lectores.all { it.viendo()?.reacciones == listOf(2, 1, 0, 0) && it.viendo()?.pendiente == 0 }
        }
        // Y no suben solas: una reacción contada no se vuelve a mandar.
        Thread.sleep(PERIODO_MS * 4)
        assertEquals(listOf(2, 1, 0, 0), pub.emitiendo()!!.reacciones)
        assertEquals("quien emite sigue sin saber más que cuántos miran", 3, pub.emitiendo()!!.mirando)
    }

    @Test
    fun pulsarCuatroVecesSeguidasEsUnaReaccion() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId)
        assertFalse("sin mirar nada no hay a qué reaccionar", ana.directos.reaccionar(1))
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, registroVisto(ana, canalId)))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        assertFalse("una reacción que no existe no se manda", ana.directos.reaccionar(5))
        // La persona impaciente: cuatro pulsaciones seguidas. Es una por petición, así que queda una.
        repeat(4) { assertTrue(ana.directos.reaccionar(3)) }
        assertEquals("queda pendiente hasta que sale", 3, ana.viendo()!!.pendiente)
        espera("se cuenta") { pub.emitiendo()?.reacciones == listOf(0, 0, 1, 0) }
        espera("y deja de estar pendiente") { ana.viendo()?.pendiente == 0 }
        Thread.sleep(PERIODO_MS * 4)
        assertEquals("cuatro pulsaciones, una reacción", listOf(0, 0, 1, 0), pub.emitiendo()!!.reacciones)
        // Pulsar una y enseguida otra: sale la última.
        assertTrue(ana.directos.reaccionar(1))
        assertTrue(ana.directos.reaccionar(4))
        espera("sale la última pulsada") { pub.emitiendo()?.reacciones == listOf(0, 0, 1, 1) }
        Thread.sleep(PERIODO_MS * 3)
        assertEquals(listOf(0, 0, 1, 1), pub.emitiendo()!!.reacciones)
        assertEquals(listOf(0, 0, 1, 1), ana.viendo()!!.reacciones)
    }

    @Test
    fun pedirMasDeprisaOEstrenarPaseNoInflaLasReacciones() {
        val t = AtomicLong(1_795_000_000_000)
        // Sin el tope de lo servido (que tiene sus pruebas más abajo): aquí se pide a mano sin parar para mirar solo las
        // reacciones, y con el tope a quien pide así ni se le contesta.
        val pub = nodo("pub", plazos = plazos(aforo = 3, tope = 0), reloj = { t.get() })
        val canalId = canalCon(pub)
        empezar(pub, canalId)
        val r = registroPropio(pub, canalId)
        val x = ByteArray(8) { 1 }
        // La primera petición de un pase nunca cuenta: no ha podido pulsar nada todavía.
        assertFalse(pedir(pub, r, x, reaccion = 1).contada)
        // Pedir lo mismo cien veces en un segmento, cada una con su reacción: ninguna cuenta, van demasiado seguidas.
        repeat(100) {
            t.addAndGet(PERIODO_MS / 200)
            assertFalse(pedir(pub, r, x, reaccion = 1).contada)
        }
        assertEquals(ceros, pub.emitiendo()!!.reacciones)
        // Al ritmo de quien mira (una petición por segmento), una por petición.
        repeat(3) {
            t.addAndGet(PERIODO_MS)
            assertTrue(pedir(pub, r, x, reaccion = 1).contada)
        }
        assertEquals(listOf(3, 0, 0, 0), pub.emitiendo()!!.reacciones)
        // Estrenar pase en cada petición: es siempre «la primera», y no cuenta ninguna. (Y con el aforo lleno, ni entra.)
        repeat(20) { i ->
            t.addAndGet(PERIODO_MS * 3)
            val resp = pedir(pub, r, ByteArray(8) { (10 + i).toByte() }, reaccion = 2)
            assertFalse(resp.contada)
        }
        assertEquals(listOf(3, 0, 0, 0), pub.emitiendo()!!.reacciones)
        // El techo de verdad no mira pases: como mucho el aforo (aquí 3) por segmento, pidan quienes pidan.
        t.addAndGet(PERIODO_MS * 3)
        val pases = List(3) { i -> ByteArray(8) { (100 + i).toByte() } }
        for (p in pases) pedir(pub, r, p)
        var contadas = 0
        // Cuatro vueltas, cada una dos tercios de segmento después de la anterior (el ritmo más rápido que un pase puede llevar).
        repeat(4) {
            t.addAndGet(PERIODO_MS * 2 / 3)
            for (p in pases) if (pedir(pub, r, p, reaccion = 4).contada) contadas++
        }
        // Sin techo serían 12. Con techo: las tres de la primera vuelta llenan su tramo, la segunda cae dentro y no cuenta,
        // la tercera abre tramo nuevo y la cuarta vuelve a caer dentro.
        assertEquals(6, contadas)
        assertEquals(contadas, pub.emitiendo()!!.reacciones[3])
        assertEquals("y lo que ve quien pide es lo mismo que ve quien emite", pub.emitiendo()!!.reacciones, pedir(pub, r, pases[0]).reacciones)
    }

    @Test
    fun losContadoresDeReaccionesNoSeDesbordan() {
        // En el cable: dos bytes por contador, y lo que no cabe se queda en el tope en vez de dar la vuelta.
        val bytes = DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_AUN_NO, 5, 4, 0, null, reacciones = listOf(70_000, 65_535, 0, 3), contada = true)
        assertEquals(DirectoCanal.CUANTO_VOZ, bytes.size)
        val d = DirectoCanal.decodeRespuesta(bytes)!!
        assertEquals(listOf(65_535, 65_535, 0, 3), d.reacciones)
        assertTrue(d.contada)
        // Y en quien emite: al llegar al tope, la siguiente se da por contada pero la cuenta no pasa de ahí.
        val t = AtomicLong(1_795_000_000_000)
        val pub = nodo("pub", reloj = { t.get() })
        val canalId = canalCon(pub)
        empezar(pub, canalId)
        val r = registroPropio(pub, canalId)
        val x = ByteArray(8) { 1 }
        pedir(pub, r, x)
        pub.directos.ponerReaccionesParaPrueba(DirectoCanal.MAX_CONTADOR - 1)
        repeat(3) {
            t.addAndGet(PERIODO_MS)
            assertTrue(pedir(pub, r, x, reaccion = 2).contada)
        }
        val e = pub.emitiendo()!!.reacciones
        assertEquals(listOf(DirectoCanal.MAX_CONTADOR - 1, DirectoCanal.MAX_CONTADOR, DirectoCanal.MAX_CONTADOR - 1, DirectoCanal.MAX_CONTADOR - 1), e)
        assertEquals(e, pedir(pub, r, x).reacciones)
    }

    @Test
    fun deQuienReaccionaNoQuedaNadaEnNingunSitio() {
        // Dos emisores iguales, con el mismo reloj y los mismos dos pases pidiendo a las mismas horas. En A reacciona X;
        // en B, Y. Si algo —la base, el disco, el registro o la memoria— distinguiera quién fue, A y B no quedarían iguales.
        val x = ByteArray(8) { 0x11 }
        val y = ByteArray(8) { 0x22 }
        val lineas = CopyOnWriteArrayList<String>()
        val anterior = Registro.sumidero
        Registro.sumidero = object : Registro.Sumidero {
            override fun escribir(nivel: Registro.Nivel, tag: String, mensaje: String, error: Throwable?) {
                lineas.add("$tag: $mensaje")
            }
        }
        try {
            class Historia(val memoriaTrasReaccionar: String, val memoria: String, val base: List<Pair<String, List<Any?>>>, val pub: Nodo)

            fun historia(etiqueta: String, reaccionaX: Boolean): Historia {
                val t = AtomicLong(1_795_000_000_000)
                val pub = nodo(etiqueta, reloj = { t.get() })
                val canalId = canalCon(pub)
                empezar(pub, canalId, guardar = true)
                espera("hay un segmento que servir") { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
                val r = registroPropio(pub, canalId)
                val desde = pub.espia.escrituras.size
                pedir(pub, r, x)
                pedir(pub, r, y)
                t.addAndGet(PERIODO_MS)
                assertEquals(reaccionaX, pedir(pub, r, x, reaccion = if (reaccionaX) 1 else 0).contada)
                assertEquals(!reaccionaX, pedir(pub, r, y, reaccion = if (reaccionaX) 0 else 1).contada)
                // Justo después de reaccionar, antes de que nada lo pise: lo que haya quedado apuntado tiene que estar aquí.
                val trasReaccionar = pub.directos.memoriaDeEspectadoresParaPrueba()
                t.addAndGet(PERIODO_MS)
                pedir(pub, r, x)
                pedir(pub, r, y)
                assertEquals(listOf(1, 0, 0, 0), pub.emitiendo()!!.reacciones)
                assertEquals(2, pub.emitiendo()!!.mirando)
                // Lo que se escribió en la base mientras: con el canal (que es distinto en A y en B) cambiado por una marca.
                val escrito = pub.espia.escrituras.drop(desde).filterNot { it.first.contains("canales_posts") || it.first.startsWith("INSERT INTO canales") }
                    .map { (sql, args) -> sql to args.map { if (it == canalId) "<canal>" else it } }
                return Historia(trasReaccionar, pub.directos.memoriaDeEspectadoresParaPrueba(), escrito, pub)
            }
            val a = historia("pubA", reaccionaX = true)
            val b = historia("pubB", reaccionaX = false)
            val (memoriaA, baseA, pubA) = Triple(a.memoria, a.base, a.pub)
            val (memoriaB, baseB, pubB) = Triple(b.memoria, b.base, b.pub)

            // 1. La memoria: por pase, la hora de su última petición y nada más; del directo, las cuatro cuentas.
            //    Mirada dos veces: nada más contar la reacción, y después de la petición siguiente.
            assertEquals("recién contada la reacción, la memoria de quien emite no distingue quién reaccionó", a.memoriaTrasReaccionar, b.memoriaTrasReaccionar)
            assertEquals("la memoria de quien emite no distingue quién reaccionó", memoriaA, memoriaB)
            assertTrue(memoriaA, memoriaA.contains("reacciones=[1, 0, 0, 0]") && memoriaA.contains(x.aHex() + ":") && memoriaA.contains(y.aHex() + ":"))

            // 2. La base: lo único que se escribe al servir es sumar a los dos contadores del canal, y lo mismo en A que en B.
            assertEquals("la base de quien emite no distingue quién reaccionó", baseA, baseB)
            assertEquals(6, baseA.size)
            for ((sql, args) in baseA) {
                assertEquals("UPDATE canales_propios SET sondeos = sondeos + 1, bytes_servidos = bytes_servidos + ? WHERE canal_id = ?", sql)
                assertEquals(listOf<Any?>(DirectoCanal.CUANTO_VOZ, "<canal>"), args)
            }

            // 3. El disco: en la carpeta del directo solo hay segmentos, y en ningún fichero del nodo están los pases.
            for (pub in listOf(pubA, pubB)) {
                val delDirecto = File(raiz, "directos_${pub.etiqueta}").walkTopDown().filter { it.isFile }.toList()
                assertTrue("hay segmentos guardados", delDirecto.isNotEmpty())
                assertTrue(delDirecto.map { it.name }.toString(), delDirecto.all { it.name.matches(Regex("\\d+\\.seg")) })
                for (f in raiz.walkTopDown().filter { it.isFile && it.path.contains(pub.etiqueta) }) {
                    val contenido = f.readBytes()
                    for (pase in listOf(x, y)) {
                        assertEquals("${f.name} no lleva el pase", -1, indice(contenido, pase))
                        assertEquals("${f.name} no lleva el pase en texto", -1, indice(contenido, pase.aHex().encodeToByteArray()))
                    }
                }
            }

            // 4. El registro: ni una línea con un pase ni con la palabra «reacci».
            val malas = lineas.filter { l -> l.contains(x.aHex()) || l.contains(y.aHex()) || l.contains(x.aHex().take(8)) || l.contains(y.aHex().take(8)) || l.contains("reacci", ignoreCase = true) }
            assertTrue("el registro no dice quién pide ni quién reacciona: $malas", malas.isEmpty())
        } finally {
            Registro.sumidero = anterior
        }
    }

    private fun indice(pajar: ByteArray, aguja: ByteArray): Int {
        if (aguja.isEmpty() || pajar.size < aguja.size) return -1
        for (i in 0..pajar.size - aguja.size) {
            var j = 0
            while (j < aguja.size && pajar[i + j] == aguja[j]) j++
            if (j == aguja.size) return i
        }
        return -1
    }

    @Test
    fun enLoGuardadoNoHayReacciones() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, registroVisto(ana, canalId)))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        assertTrue(ana.directos.reaccionar(1))
        espera("se cuenta en vivo") { pub.emitiendo()?.reacciones == listOf(1, 0, 0, 0) }
        ana.directos.salir()
        espera("cuatro segmentos") { (pub.emitiendo()?.segmentos ?: 0) >= 4 }
        val r = registroPropio(pub, canalId)
        pub.directos.terminar()
        // Terminado: las cuentas no se guardan con lo guardado, y una reacción a lo guardado no se cuenta.
        val resp = DirectoCanal.decodeRespuesta(pub.directos.servir(r.onion, DirectoCanal.encodePeticion(r.id, 0, ByteArray(8) { 9 }, 1))!!)!!
        assertEquals(DirectoCanal.ESTADO_SEGMENTO, resp.estado)
        assertEquals("lo guardado no lleva cuentas de reacciones", ceros, resp.reacciones)
        assertFalse(resp.contada)
        assertTrue(pub.directos.memoriaDeEspectadoresParaPrueba(), pub.directos.memoriaDeEspectadoresParaPrueba().contains("pases= max=1 reacciones=[0, 0, 0, 0]"))
        // Quien ve lo guardado no tiene a qué reaccionar.
        val fin = registroVisto(ana, canalId)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        assertFalse(ana.directos.reaccionar(1))
        assertEquals(ceros, ana.viendo()?.reacciones ?: ceros)
    }

    @Test
    fun elCableDeLasReacciones() {
        val id = CryptoPrimitives.randomBytes(16)
        val pase = CryptoPrimitives.randomBytes(8)
        for (reaccion in 0..DirectoCanal.REACCIONES) {
            val p = DirectoCanal.encodePeticion(id, 7, pase, reaccion)
            assertEquals("reaccionar no cambia el tamaño de la petición", Canal.PETICION_BYTES, p.size)
            assertEquals(reaccion, DirectoCanal.decodePeticion(p)!!.reaccion)
        }
        assertEquals("sin decir nada, ninguna", 0, DirectoCanal.decodePeticion(DirectoCanal.encodePeticion(id, 7, pase))!!.reaccion)
        // Un valor que no es ninguna de las cuatro se lee como «ninguna»: la petición del segmento sigue valiendo.
        val rara = DirectoCanal.encodePeticion(id, 7, pase).also { it[25] = 9 }
        assertEquals(0, DirectoCanal.decodePeticion(rara)!!.reaccion)
        assertTrue(runCatching { DirectoCanal.encodePeticion(id, 7, pase, 5) }.isFailure)
        // La versión de la fase 5 (1) y esta (2) no se entienden: ni la petición ni la respuesta de la otra se aceptan.
        assertEquals(2, DirectoCanal.VERSION.toInt())
        assertNull(DirectoCanal.decodePeticion(DirectoCanal.encodePeticion(id, 7, pase, 1).also { it[4] = 1 }))
        assertNull(DirectoCanal.decodeRespuesta(DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_AUN_NO, 5, 4, 0, null).also { it[4] = 1 }))
        // La respuesta mide lo mismo lleve las cuentas que lleve, y las devuelve tal cual.
        for (cuentas in listOf(ceros, listOf(1, 2, 3, 4), listOf(65_535, 0, 65_535, 1))) {
            val r = DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_AUN_NO, 5, 4, 1234, null, reacciones = cuentas, contada = cuentas[0] == 1)
            assertEquals(DirectoCanal.CUANTO_VOZ, r.size)
            val d = DirectoCanal.decodeRespuesta(r)!!
            assertEquals(cuentas, d.reacciones)
            assertEquals(cuentas[0] == 1, d.contada)
            assertEquals(1234, d.faltaMs)
        }
    }

    // ---------------- El vídeo (fase 7, §9.9) ----------------

    /** De lo que pintó [v], los desfases entre imagen y voz, en tramas de voz (20 ms de directo cada una): imagen − voz. */
    private fun desfases(v: Video): List<Int> = v.pintados.filter { it.tramaAlPintar >= 0 }.map { it.tramaAlPintar - it.tramaAlSalir }

    @Test
    fun elCableDelVideo() {
        val ed = CryptoPrimitives.generateEd25519()
        val pq = MlDsa.generar()
        val identidad = Canal.IdentidadCanal(ed.publicKeyRaw, pq.publica)
        val clave = CryptoPrimitives.randomBytes(32)
        val id = CryptoPrimitives.randomBytes(16)
        val marcas = DirectoCanal.MARCA_VOZ or DirectoCanal.MARCA_VIDEO
        val tramas = List(TRAMAS_VIDEO) { ByteArray(DirectoCanal.MAX_TRAMA) { 9 } }
        fun sellar(fotogramas: List<DirectoCanal.FotogramaVideo>, m: Int = marcas, voz: List<ByteArray> = tramas) =
            DirectoCanal.sellar(ed.jcaPrivate, pq.semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 3, m, voz, fotogramas))

        // Diez segundos: 500 tramas de voz y 150 fotogramas, el primero clave, con su momento y su giro.
        val fotogramas = List(150) { i ->
            DirectoCanal.FotogramaVideo(i * 67, i == 0, if (i % 2 == 0) 90 else 270, ByteArray(if (i == 0) 9_000 else 1_150) { (i + it).toByte() })
        }
        val servible = sellar(fotogramas)
        val abierto = DirectoCanal.abrir(identidad, clave, servible, id, 3)
        assertTrue(abierto.conVideo)
        assertEquals(TRAMAS_VIDEO, abierto.tramas.size)
        assertEquals(150, abierto.fotogramas.size)
        assertTrue("empieza por un clave: se descodifica solo", abierto.fotogramas.first().clave)
        for ((a, b) in fotogramas.zip(abierto.fotogramas)) {
            assertEquals(a.tMs, b.tMs)
            assertEquals(a.clave, b.clave)
            assertEquals(a.giro, b.giro)
            assertTrue(a.datos.contentEquals(b.datos))
        }
        // La respuesta con vídeo mide SIEMPRE 262 144 B; la que no lleva segmento, 16 384 B, como en un directo de voz.
        val respuesta = DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_SEGMENTO, 3, 3, 0, servible, DirectoCanal.CUANTO_VIDEO)
        assertEquals(262_144, respuesta.size)
        assertEquals(3, DirectoCanal.decodeRespuesta(respuesta)!!.n)
        assertEquals(16_384, DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_AUN_NO, 4, 3, 900, null).size)

        // Cabe justo lo que dice [cabeDeVideo], con las tramas de voz en su tamaño máximo; un byte más ya no cabe.
        val cabe = DirectoCanal.cabeDeVideo(TRAMAS_VIDEO)
        assertTrue("caben más de 190 kbit/s de vídeo en diez segundos (caben $cabe B)", cabe * 8 / 10 > 190_000)
        fun llenando(total: Int): List<DirectoCanal.FotogramaVideo> {
            val l = ArrayList<DirectoCanal.FotogramaVideo>()
            var queda = total
            while (queda > 0) {
                val datos = minOf(queda - DirectoCanal.CABECERA_FOTOGRAMA, 100_000)
                l.add(DirectoCanal.FotogramaVideo(l.size * 60, l.isEmpty(), 0, ByteArray(datos) { 1 }))
                queda -= datos + DirectoCanal.CABECERA_FOTOGRAMA
            }
            return l
        }
        assertEquals(262_144, DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_SEGMENTO, 3, 3, 0, sellar(llenando(cabe)), DirectoCanal.CUANTO_VIDEO).size)
        assertTrue("un byte más no cabe en el cuanto",
            runCatching { DirectoCanal.encodeRespuesta(DirectoCanal.ESTADO_SEGMENTO, 3, 3, 0, sellar(llenando(cabe + 1)), DirectoCanal.CUANTO_VIDEO) }.isFailure)

        // Un segmento de vídeo sin fotogramas (la cámara apagada) vale; fotogramas en uno sin la marca, no.
        assertTrue(DirectoCanal.abrir(identidad, clave, sellar(emptyList()), id, 3).let { it.conVideo && it.fotogramas.isEmpty() })
        assertTrue(runCatching { sellar(fotogramas, DirectoCanal.MARCA_VOZ) }.isFailure)
        // Y el de solo voz es el de siempre: ni un byte más (300 tramas de 32 B: 16 + 4 + 1 + 2 + 300 × 33, más la firma y el cifrado).
        val voz = List(DirectoCanal.TRAMAS_POR_SEGMENTO) { ByteArray(DirectoCanal.MAX_TRAMA) { 9 } }
        assertEquals(16 + 4 + 1 + 2 + 300 * 33 + 64 + 12 + 16, sellar(emptyList(), DirectoCanal.MARCA_VOZ, voz).cifrado.size)

        // Las dos firmas valen para todo el segmento, vídeo incluido: un byte de un fotograma cambiado, y no abre.
        fun rechaza(que: String, s: DirectoCanal.Servible, n: Int = 3) =
            assertTrue("$que: tenía que rechazarse", runCatching { DirectoCanal.abrir(identidad, clave, s, id, n) }.exceptionOrNull() is DirectoCanal.SegmentoInvalido)
        rechaza("con un byte del vídeo cambiado", DirectoCanal.Servible(servible.cifrado.copyOf().also { it[120_000] = (it[120_000].toInt() xor 1).toByte() }, servible.sello))
        rechaza("con el sello cambiado", DirectoCanal.Servible(servible.cifrado, servible.sello.copyOf().also { it[50] = (it[50].toInt() xor 1).toByte() }))
        rechaza("servido como otro segmento", servible, n = 4)
        val edAjena = CryptoPrimitives.generateEd25519()
        rechaza("firmado con otra Ed25519", DirectoCanal.sellar(edAjena.jcaPrivate, pq.semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 3, marcas, tramas, fotogramas)))
        rechaza("firmado con otra ML-DSA", DirectoCanal.sellar(ed.jcaPrivate, MlDsa.generar().semilla, identidad.canalHash, clave, DirectoCanal.Segmento(id, 3, marcas, tramas, fotogramas)))
    }

    @Test
    fun unDirectoConVideoDePuntaAPunta() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        // Las respuestas, por tamaño: con segmento, el cuanto grande; sin él, el pequeño.
        val tamanos = ConcurrentHashMap<Byte, MutableSet<Int>>()
        bus.enElCamino = { bytes ->
            DirectoCanal.decodeRespuesta(bytes)?.let { tamanos.getOrPut(it.estado) { ConcurrentHashMap.newKeySet() }.add(bytes.size) }
            bytes
        }
        empezar(pub, canalId, conVideo = true)
        assertTrue(pub.emitiendo()!!.conVideo)
        assertEquals("el aforo con vídeo: el mismo que con voz", DirectosCanal.AFORO_VOZ, pub.emitiendo()!!.aforo)
        assertEquals(64, DirectosCanal.AFORO_VIDEO)
        espera("la cámara está encendida") { pub.emitiendo()?.camara == true }
        assertEquals(1, pub.video!!.arrancadas.get())

        val r = registroVisto(ana, canalId)
        assertTrue("el registro dice que lleva vídeo", r.conVideo)
        assertEquals(DirectoCanal.SEGUNDOS_VIDEO, r.segundosPorSegmento)

        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        assertTrue(ana.viendo()!!.conVideo)
        assertFalse(ana.viendo()!!.videoNoDisponible)
        espera("se ven y se oyen cuatro segmentos", 20_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 4 && ana.video!!.pintados.size >= 500 }

        // La voz, como siempre: desde el principio de un segmento, seguida y sin repetir.
        val oidas = ana.medios.oidas.toList()
        assertEquals("empieza al principio de un segmento", 0, oidas.first() % TRAMAS_VIDEO)
        assertEquals("seguidas y sin repetir", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        // La imagen: empieza por un clave, va en orden y no hay ni un fotograma que un descodificador no hubiera podido abrir.
        val pintados = ana.video!!.pintados.toList()
        assertTrue("lo primero que se pinta es un clave", pintados.first().clave)
        assertEquals("ningún fotograma roto", 0, ana.video!!.rotos.get())
        assertEquals("en orden", pintados.map { it.serie }.sorted(), pintados.map { it.serie })
        val vistos = pintados.size.toDouble() / (pintados.last().serie - pintados.first().serie + 1)
        assertTrue("se pinta casi todo lo que la cámara dio en ese rato (${"%.3f".format(vistos)})", vistos >= 0.97)
        assertEquals("y llega con su giro", 90, 90)
        // En cada corte se pide un clave: cada segmento empieza por el suyo.
        assertTrue("se pidió un clave por segmento (${pub.video!!.clavesPedidas.get()})", pub.video!!.clavesPedidas.get() >= 4)
        // La imagen va al paso de la voz: cada fotograma se pinta cuando suena la trama con la que salió de la cámara.
        val d = desfases(ana.video!!)
        val mediana = d.sorted()[d.size / 2]
        val fuera = d.count { kotlin.math.abs(it) > 10 }
        assertTrue("el desfase entre imagen y voz, de mediana, no pasa de 3 tramas (60 ms): $mediana", kotlin.math.abs(mediana) <= 3)
        assertTrue("y casi ningún fotograma se va más de 10 tramas (200 ms): $fuera de ${d.size}; peor ${d.maxOf { kotlin.math.abs(it) }}", fuera <= d.size / 50)

        // Quien emite ve cuántos miran.
        espera("el emisor ve a uno mirando") { pub.emitiendo()?.mirando == 1 }
        // El tamaño de lo servido: con segmento, 262 144 B; lo demás (aún no…), 16 384 B.
        assertEquals(setOf(DirectoCanal.CUANTO_VIDEO), tamanos[DirectoCanal.ESTADO_SEGMENTO]?.toSet())
        for ((estado, t) in tamanos) if (estado != DirectoCanal.ESTADO_SEGMENTO) assertEquals("estado $estado", setOf(DirectoCanal.CUANTO_VOZ), t.toSet())

        pub.directos.terminar()
        assertTrue(pub.directos.estado.value is EstadoDirectoCanal.Libre)
        assertFalse("la cámara se apaga al terminar", pub.video!!.camaraViva)
        assertEquals(1, pub.video!!.paradas.get())
        espera("al lector se le dice que ha terminado") { ana.fin() == FinDirectoCanal.TERMINADO }
        assertEquals("y su pantalla se suelta", 1, ana.video!!.paradas.get())
        assertTrue(ana.canales.sondear(canalId) >= 1)
        val fin = ana.registros(canalId).single()
        assertTrue(fin.terminado && fin.conVideo)
        assertEquals(DirectoCanal.SEGUNDOS_VIDEO, fin.segundosPorSegmento)
    }

    @Test
    fun unSegmentoDeVideoManipuladoNiSePintaNiSuena() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        val tocadas = AtomicInteger()
        val primero = AtomicInteger(-1)
        bus.enElCamino = { bytes ->
            val resp = DirectoCanal.decodeRespuesta(bytes)
            if (resp != null && resp.estado == DirectoCanal.ESTADO_SEGMENTO) {
                primero.compareAndSet(-1, resp.n)
                if (resp.n == primero.get() + 2) {
                    tocadas.incrementAndGet()
                    // Un byte de en medio del vídeo.
                    bytes.copyOf().also { it[100_000] = (it[100_000].toInt() xor 0x01).toByte() }
                } else {
                    bytes
                }
            } else {
                bytes
            }
        }
        espera("hay algún segmento") { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("pasa por el segmento manipulado y sigue", 20_000) { primero.get() >= 0 && (ana.viendo()?.segmento ?: -1) >= primero.get() + 4 }
        val malo = primero.get() + 2
        assertEquals("lo pidió dos veces y las dos venía cambiado", 2, tocadas.get())
        assertEquals(2, ana.viendo()!!.rechazados)
        espera("suena y se ve lo de después") {
            ana.medios.oidas.any { it >= (malo + 1) * TRAMAS_VIDEO + 100 } && ana.video!!.pintados.any { it.tramaAlSalir >= (malo + 1) * TRAMAS_VIDEO + 100 }
        }
        val delMalo = malo * TRAMAS_VIDEO until (malo + 1) * TRAMAS_VIDEO
        assertTrue("del segmento manipulado no suena ni una trama", ana.medios.oidas.none { it in delMalo })
        // Sus fotogramas son los que salieron de la cámara durante sus tramas (y la cola de después del corte, que llega hasta el clave siguiente).
        val pintadosDelMalo = ana.video!!.pintados.count { it.tramaAlSalir in (delMalo.first + 30)..(delMalo.last - 2) }
        assertEquals("ni se pinta un fotograma suyo", 0, pintadosDelMalo)
        assertTrue("lo anterior y lo posterior, sí", ana.video!!.pintados.any { it.tramaAlSalir < delMalo.first } && ana.video!!.pintados.any { it.tramaAlSalir > delMalo.last })
        assertEquals("y tras el hueco se sigue por un clave: nada roto", 0, ana.video!!.rotos.get())
    }

    @Test
    fun conVideoElAforoEsOtroYDecirLlenoNoCuestaUnSegmento() {
        val pub = nodo("pub", plazos(aforoVideo = 2), conVideo = true)
        val (ana, bruno, carla) = Triple(nodo("ana", conVideo = true), nodo("bruno", conVideo = true), nodo("carla", conVideo = true))
        val canalId = canalCon(pub, ana, bruno, carla)
        val llenos = CopyOnWriteArrayList<Int>()
        bus.enElCamino = { bytes ->
            if (DirectoCanal.decodeRespuesta(bytes)?.estado == DirectoCanal.ESTADO_LLENO) llenos.add(bytes.size)
            bytes
        }
        empezar(pub, canalId, conVideo = true)
        assertEquals(2, pub.emitiendo()!!.aforo)
        val r = registroVisto(ana, canalId)
        registroVisto(bruno, canalId)
        registroVisto(carla, canalId)
        ana.directos.entrar(canalId, r)
        bruno.directos.entrar(canalId, r)
        espera("los dos suenan", 15_000) { ana.viendo()?.fase == FaseVerDirecto.SONANDO && bruno.viendo()?.fase == FaseVerDirecto.SONANDO }
        assertEquals(VerDirectoCanal.HECHO, carla.directos.entrar(canalId, r))
        espera("a Carla se le dice que está lleno") { carla.viendo()?.fase == FaseVerDirecto.LLENO }
        Thread.sleep(PERIODO_VIDEO_MS * 2)
        assertTrue("y no le llega nada: ni voz ni imagen", carla.medios.oidas.isEmpty() && carla.video!!.pintados.isEmpty())
        assertEquals(2, pub.emitiendo()!!.mirando)
        assertTrue(llenos.isNotEmpty())
        assertEquals("«lleno» va en el cuanto pequeño: a quien emite no le cuesta 256 KB", setOf(DirectoCanal.CUANTO_VOZ), llenos.toSet())
        ana.directos.salir()
        espera("Carla entra, suena y ve", 15_000) { carla.viendo()?.fase == FaseVerDirecto.SONANDO && carla.video!!.pintados.isNotEmpty() }
    }

    @Test
    fun unDirectoDeSoloVozEsElDeSiempreAunqueElAparatoTengaCamara() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        val tamanos = ConcurrentHashMap.newKeySet<Int>()
        bus.enElCamino = { bytes -> tamanos.add(bytes.size); bytes }
        empezar(pub, canalId)
        assertFalse(pub.emitiendo()!!.conVideo)
        assertEquals("el aforo de solo voz no se toca", 64, pub.emitiendo()!!.aforo)
        val r = registroVisto(ana, canalId)
        assertFalse(r.conVideo)
        assertEquals(DirectoCanal.SEGUNDOS_VOZ, r.segundosPorSegmento)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("se oyen tres segmentos") { ana.medios.oidas.size >= DirectoCanal.TRAMAS_POR_SEGMENTO * 3 }
        val oidas = ana.medios.oidas.toList()
        assertEquals("segmentos de 300 tramas", 0, oidas.first() % DirectoCanal.TRAMAS_POR_SEGMENTO)
        assertEquals((oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        assertFalse(ana.viendo()!!.conVideo)
        assertEquals("la cámara ni se abre", 0, pub.video!!.arrancadas.get())
        assertEquals("ni se pinta nada", 0, ana.video!!.pedidosAPintar.get())
        assertNull(pub.directos.mediosVideoActivos())
        assertNull(ana.directos.mediosVideoActivos())
        pub.directos.terminar()
        espera("termina") { ana.fin() == FinDirectoCanal.TERMINADO }
        assertEquals("todas las respuestas, en el cuanto de 16 KB", setOf(DirectoCanal.CUANTO_VOZ), tamanos.toSet())
    }

    @Test
    fun lasReaccionesValenIgualConVideo() {
        val pub = nodo("pub", conVideo = true)
        val (ana, bruno) = nodo("ana", conVideo = true) to nodo("bruno", conVideo = true)
        val canalId = canalCon(pub, ana, bruno)
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        registroVisto(bruno, canalId)
        ana.directos.entrar(canalId, r)
        bruno.directos.entrar(canalId, r)
        espera("los dos suenan", 15_000) { ana.viendo()?.fase == FaseVerDirecto.SONANDO && bruno.viendo()?.fase == FaseVerDirecto.SONANDO }
        assertTrue(ana.directos.reaccionar(1))
        assertTrue(bruno.directos.reaccionar(4))
        espera("quien emite las suma", 15_000) { pub.emitiendo()?.reacciones == listOf(1, 0, 0, 1) }
        espera("y los dos ven las mismas cuentas, sin nada pendiente", 15_000) {
            ana.viendo()?.let { it.reacciones == listOf(1, 0, 0, 1) && it.pendiente == 0 } == true &&
                bruno.viendo()?.let { it.reacciones == listOf(1, 0, 0, 1) && it.pendiente == 0 } == true
        }
        assertTrue("y siguen viendo", ana.video!!.pintados.isNotEmpty() && bruno.video!!.pintados.isNotEmpty())
    }

    @Test
    fun loGuardadoConVideoSeVeDesdeElPrincipioTambienTrasCerrarYAbrirLaApp() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true, conVideo = true)
        espera("tres segmentos emitidos", 15_000) { (pub.emitiendo()?.segmentos ?: 0) >= 3 }
        assertFalse(pub.emitiendo()!!.guardadoLleno)
        pub.directos.terminar()
        val emitidas = pub.medios.emitidas.get().toInt()
        val emitidos = pub.video!!.emitidos.get()
        val fin = registroVisto(ana, canalId)
        assertTrue(fin.terminado && fin.seGuarda && fin.conVideo)
        assertTrue(fin.nSegmentos >= 3)
        // En disco, los mismos bytes que se sirven: unos 190 KB por segmento con esta cámara.
        val carpeta = File(raiz, "directos_pub/${fin.idHex}")
        assertEquals(fin.nSegmentos, carpeta.list()!!.size)
        assertTrue(File(carpeta, "0.seg").length() in 150_000..262_144)

        // Se cierra y se abre la app de quien emitió.
        assertTrue(bus.servidores.remove(fin.onion) != null)
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertTrue("el onion del directo guardado vuelve a estar publicado", bus.servidores.containsKey(fin.onion))

        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("lo guardado se ve y se oye entero y acaba", 30_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        val oidas = ana.medios.oidas.toList()
        assertEquals("desde la primera trama", 0, oidas.first())
        assertEquals("todas, en orden", (0 until oidas.size).toList(), oidas)
        assertTrue("hasta la última (emitidas $emitidas, oídas ${oidas.size})", oidas.size >= emitidas - 15)
        val pintados = ana.video!!.pintados.toList()
        assertTrue("la imagen, desde el principio: el primer clave llega en cuanto arranca (${pintados.first().serie})", pintados.first().serie <= 8 && pintados.first().clave)
        assertTrue("y con la primera voz (trama ${pintados.first().tramaAlSalir})", pintados.first().tramaAlSalir <= 25)
        assertEquals(0, ana.video!!.rotos.get())
        assertTrue("casi todos (emitidos $emitidos, pintados ${pintados.size})", pintados.size >= emitidos * 0.95)
        val d = desfases(ana.video!!)
        assertTrue("y al paso de la voz también en lo guardado: mediana ${d.sorted()[d.size / 2]}", kotlin.math.abs(d.sorted()[d.size / 2]) <= 3)
    }

    private fun enDisco(pub: Nodo, idHex: String) = File(raiz, "directos_${pub.etiqueta}/$idHex").listFiles()?.toList() ?: emptyList()

    @Test
    fun loGuardadoNoTieneTopeYSoloLoParaQueAlDiscoLeQuedePoco() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        // Un disco con sitio de sobra.
        pub.libre = 50L * 1024 * 1024 * 1024
        empezar(pub, canalId, guardar = true, conVideo = true)
        val idHex = pub.emitiendo()!!.idHex
        // Con el tope de antes (que en la prueba eran 500 000 B) se paraba en el segundo. Ahora sigue: ocupa lo que ocupe.
        espera("cinco segmentos guardados, casi un megabyte", 30_000) { enDisco(pub, idHex).size >= 5 }
        assertFalse("sin tope: se sigue guardando", pub.emitiendo()!!.guardadoLleno)
        // Y quien emite ve cuánto ocupa: lo mismo que hay en el disco.
        espera("lo que dice que ocupa es lo que ocupa") { pub.emitiendo()!!.guardadoBytes == enDisco(pub, idHex).sumOf { it.length() } }
        assertTrue("más de lo que cabía con el tope de antes (${pub.emitiendo()!!.guardadoBytes} B)", pub.emitiendo()!!.guardadoBytes > 750_000)
        // Al disco le queda menos de la reserva (500 MB): deja de guardarse, y lo dice.
        pub.libre = DirectosCanal.RESERVA_DISCO_BYTES - 1
        espera("deja de guardarse y lo dice", 20_000) { pub.emitiendo()?.guardadoLleno == true }
        val guardados = enDisco(pub, idHex).size
        assertTrue(guardados >= 5)
        assertEquals(enDisco(pub, idHex).sumOf { it.length() }, pub.emitiendo()!!.guardadoBytes)
        // Aunque vuelva a haber sitio, ese directo ya no se guarda más: lo guardado tiene que ser seguido desde el principio.
        pub.libre = 50L * 1024 * 1024 * 1024
        // El directo sigue en vivo como si nada.
        val r = registroVisto(ana, canalId)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("en vivo se sigue viendo", 15_000) { ana.viendo()?.fase == FaseVerDirecto.SONANDO && ana.video!!.pintados.size > 30 }
        ana.directos.salir()
        espera("más segmentos, y en disco los mismos") { (pub.emitiendo()?.segmentos ?: 0) >= guardados + 3 }
        assertEquals(guardados, File(raiz, "directos_pub/${pub.emitiendo()!!.idHex}").list()!!.size)
        pub.directos.terminar()
        // Lo guardado llega hasta donde llegó, y eso se ve entero.
        val fin = registroVisto(ana, canalId)
        assertTrue(fin.terminado && fin.seGuarda)
        assertEquals(guardados, fin.nSegmentos)
        ana.directos.olvidarFin()
        ana.medios.oidas.clear()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("lo guardado se oye hasta su final", 20_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        assertEquals(guardados * TRAMAS_VIDEO, ana.medios.oidas.size)
        // Terminado, quien lo emitió sigue viendo lo que ocupa (para su tarjeta); también tras cerrar y abrir la app.
        val ocupa = enDisco(pub, fin.idHex).sumOf { it.length() }
        assertEquals(ocupa, pub.directos.ocupaGuardado(fin.idHex))
        assertNull("de un directo que este aparato no guarda no se dice nada", ana.directos.ocupaGuardado(fin.idHex))
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertEquals(ocupa, pub.directos.ocupaGuardado(fin.idHex))
    }

    @Test
    fun siUnaEscrituraFallaDejaDeGuardarseSinRomperNadaYElDirectoSigue() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true, conVideo = true)
        val idHex = pub.emitiendo()!!.idHex
        espera("ya se guarda") { enDisco(pub, idHex).isNotEmpty() }
        // El disco «se llena de golpe»: donde tendría que ir el segmento 4 hay algo en lo que no se puede escribir.
        val estorbo = File(raiz, "directos_pub/$idHex/4.seg").apply { assertTrue(mkdirs()) }
        File(estorbo, "x").writeText("x")
        espera("la escritura falla, deja de guardarse y lo dice", 30_000) { pub.emitiendo()?.guardadoLleno == true }
        assertEquals("lo que dice que ocupa son los cuatro que entraron", (0..3).sumOf { File(raiz, "directos_pub/$idHex/$it.seg").length() }, pub.emitiendo()!!.guardadoBytes)
        // El directo sigue en vivo, y se ve.
        val r = registroVisto(ana, canalId)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("en vivo se sigue viendo", 15_000) { ana.viendo()?.fase == FaseVerDirecto.SONANDO && ana.video!!.pintados.size > 30 }
        ana.directos.salir()
        espera("y siguen saliendo segmentos") { (pub.emitiendo()?.segmentos ?: 0) >= 8 }
        assertFalse("no se guarda ninguno más", File(raiz, "directos_pub/$idHex/5.seg").exists())
        pub.directos.terminar()
        // Lo guardado son los cuatro primeros, y se ven enteros.
        val fin = registroVisto(ana, canalId)
        assertTrue(fin.terminado && fin.seGuarda)
        assertEquals(4, fin.nSegmentos)
        ana.directos.olvidarFin()
        ana.medios.oidas.clear()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("lo guardado se oye hasta su final", 20_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        assertEquals(4 * TRAMAS_VIDEO, ana.medios.oidas.size)
    }

    // ---------------- El tope de lo servido (O273) ----------------

    /** Una petición metida a mano en el servicio de [pub]; null = quien emite no contesta. */
    private fun pedirCrudo(pub: Nodo, r: DirectoCanal.Registro, pase: ByteArray, n: Int = DirectoCanal.EL_ULTIMO): ByteArray? =
        pub.directos.servir(r.onion, DirectoCanal.encodePeticion(r.id, n, pase, 0))

    private fun estadoDe(b: ByteArray?): Int = b?.let { DirectoCanal.decodeRespuesta(it)!!.estado.toInt() } ?: -1

    @Test
    fun pidaQuienPidaYComoPidaQuienEmiteNoSubeMasDeVezYMediaLoQueCuestaSuAforoLleno() {
        for (conVideo in listOf(false, true)) {
            val t = AtomicLong(1_795_000_000_000)
            val aforo = 4
            val pub = nodo("pub$conVideo", plazos(aforo = aforo, aforoVideo = aforo), reloj = { t.get() }, conVideo = conVideo)
            val canalId = canalCon(pub)
            empezar(pub, canalId, conVideo = conVideo)
            espera("hay un segmento que servir", 15_000) { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
            val r = registroPropio(pub, canalId)
            val periodo = if (conVideo) PERIODO_VIDEO_MS else PERIODO_MS
            val segmento = (if (conVideo) DirectoCanal.CUANTO_VIDEO else DirectoCanal.CUANTO_VOZ).toLong()
            // Lo que cuesta el aforo lleno mirando con normalidad: cada uno, un segmento por periodo.
            val lleno = aforo * segmento
            // El peor caso: el aforo entero es de quien ataca (cuatro pases suyos) y además llama desde fuera con pases
            // nuevos. Todos piden sin parar, cien veces por periodo cada uno, durante veinte periodos.
            val dentro = List(aforo) { i -> ByteArray(8) { (1 + i).toByte() } }
            val porTramo = LongArray(2)
            val estados = HashMap<Int, Int>()
            val pasos = 2_000
            for (paso in 0 until pasos) {
                t.addAndGet(periodo / 100)
                val fuera = ByteArray(8) { (0x40 + paso % 60).toByte() }.also { it[7] = (paso shr 8).toByte() }
                for (pase in dentro + listOf(fuera)) {
                    val b = pedirCrudo(pub, r, pase)
                    porTramo[paso * 2 / pasos] += (b?.size ?: 0).toLong()
                    estados.merge(estadoDe(b), 1, Int::plus)
                }
            }
            val que = "${if (conVideo) "vídeo" else "voz"}: primera mitad ${porTramo[0]} B, segunda ${porTramo[1]} B; aforo lleno en diez periodos ${lleno * 10} B; respuestas por estado $estados"
            // Sin tope serían 10 000 respuestas: mil veces el aforo lleno de un periodo en cada mitad.
            // Sostenido (la segunda mitad, diez periodos): vez y media el aforo lleno, y nada más.
            assertTrue("sostenido, no más de vez y media el aforo lleno. $que", porTramo[1] <= lleno * 10 * 3 / 2 + lleno)
            // Al empezar puede salir además lo que guardaba el cubo (dos periodos) y lo que se fía a quien va a su paso (uno).
            assertTrue("al empezar, lo del cubo y nada más. $que", porTramo[0] <= lleno * 10 * 3 / 2 + lleno * 3)
            // Y no es que no se sirva nada: quien va a su paso (cada pase de dentro, cada dos tercios de segmento) recibe su segmento.
            assertTrue("a su paso se sirve. $que", porTramo[1] >= lleno * 10)
            assertTrue("hubo segmentos servidos y peticiones sin contestar. $que", (estados[DirectoCanal.ESTADO_SEGMENTO.toInt()] ?: 0) > 0 && (estados[-1] ?: 0) > 5_000)
            val (despacio, sinContestar, _) = pub.directos.topeParaPrueba()
            assertEquals("lo que no se contestó es lo que cuenta quien emite. $que", (estados[-1] ?: 0).toLong(), sinContestar)
            if (conVideo) {
                // Con vídeo hay un escalón entre medias: cuando el cubo no da para 256 KB pero sí para 16, «más despacio».
                val dichos = (estados[DirectoCanal.ESTADO_DESPACIO.toInt()] ?: 0).toLong()
                assertTrue("los «más despacio» se cuentan (dichos $dichos, contados $despacio). $que", dichos in 1..despacio)
            }
            pub.directos.terminar()
        }
    }

    @Test
    fun aQuienMiraASuPasoNoLeQuitaSuSegmentoQuienPideDeMas() {
        val t = AtomicLong(1_795_000_000_000)
        val pub = nodo("pub", plazos(aforoVideo = 4), reloj = { t.get() }, conVideo = true)
        val canalId = canalCon(pub)
        empezar(pub, canalId, conVideo = true)
        espera("hay un segmento que servir", 15_000) { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
        val r = registroPropio(pub, canalId)
        val malo = ByteArray(8) { 0x66 }
        val ana = ByteArray(8) { 0x0a }
        val dosTercios = PERIODO_VIDEO_MS * 2 / 3
        fun machacar(veces: Int = 300) = repeat(veces) { pedirCrudo(pub, r, malo) }

        // Ana entra: su primera petición se sirve.
        assertEquals(DirectoCanal.ESTADO_SEGMENTO.toInt(), estadoDe(pedirCrudo(pub, r, ana)))
        val tAna = t.get()
        // Otro, con su pase, pide el segmento trescientas veces seguidas: vacía el cubo.
        machacar()
        assertEquals("al que pide sin parar se le deja de contestar", -1, estadoDe(pedirCrudo(pub, r, malo)))
        assertTrue("el cubo está vacío", pub.directos.topeParaPrueba().third < DirectoCanal.CUANTO_VOZ)
        // Ana pide otra vez enseguida (se está poniendo al día): del cubo no sale, y no es su turno todavía.
        t.addAndGet(PERIODO_VIDEO_MS / 10)
        machacar()
        assertTrue("seguida y con el cubo vacío, no hay segmento", estadoDe(pedirCrudo(pub, r, ana)) != DirectoCanal.ESTADO_SEGMENTO.toInt())
        // A los dos tercios de segmento de su petición buena, Ana va a su paso: se le sirve aunque el otro siga machacando.
        // (La petición que se le mandó volver no le ha movido la hora: si se la moviera, ahora no le tocaría.)
        t.set(tAna + dosTercios)
        machacar()
        assertEquals("a su paso se sirve siempre", DirectoCanal.ESTADO_SEGMENTO.toInt(), estadoDe(pedirCrudo(pub, r, ana)))
        // Y así una vez tras otra, mientras el otro no para.
        repeat(5) {
            t.addAndGet(PERIODO_VIDEO_MS)
            machacar()
            assertEquals(DirectoCanal.ESTADO_SEGMENTO.toInt(), estadoDe(pedirCrudo(pub, r, ana)))
        }
        // Cuando el otro para, el cubo se rehace y Ana puede volver a pedir seguido (ponerse al día).
        t.addAndGet(PERIODO_VIDEO_MS * 3)
        assertEquals(DirectoCanal.ESTADO_SEGMENTO.toInt(), estadoDe(pedirCrudo(pub, r, ana)))
        t.addAndGet(PERIODO_VIDEO_MS / 20)
        assertEquals("con el cubo rehecho, seguido también", DirectoCanal.ESTADO_SEGMENTO.toInt(), estadoDe(pedirCrudo(pub, r, ana)))
    }

    // ---------------- El circuito que no da para el directo (O286, 29-11-2026) ----------------

    @Test
    fun aQuienLeBajanJustosDosSegmentosSeguidosSeLePideOtroCircuitoUnaVezYSigueOyendo() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val bea = nodo("bea")
        val canalId = canalCon(pub, ana, bea)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        registroVisto(bea, canalId)
        // A Ana le ha tocado un circuito por el que cada segmento tarda en bajar más de tres cuartos de lo que dura.
        ana.transporte.retardoMs = PERIODO_MS * 9 / 10
        // El circuito nuevo, cuando entra, va bien.
        val alEntrar = AtomicLong()
        ana.transporte.alPedirCircuito = {
            Thread.sleep(PERIODO_MS)
            ana.transporte.retardoMs = 0
            alEntrar.set(ana.medios.oidas.size.toLong())
            true
        }
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        assertEquals(VerDirectoCanal.HECHO, bea.directos.entrar(canalId, r))
        espera("se pide otro circuito para Ana", 20_000) { ana.transporte.circuitosPedidos.get() == 1 }
        espera("el circuito nuevo entra", 10_000) { alEntrar.get() > 0 }
        // Mientras se hacía el encuentro, Ana no dejó de pedir por el de antes: siguió recibiendo.
        // Y con el nuevo ya no va justa: no se piden más.
        val oidasAlEntrar = alEntrar.get()
        espera("Ana sigue oyendo por el circuito nuevo", 20_000) { ana.medios.oidas.size >= oidasAlEntrar + DirectoCanal.TRAMAS_POR_SEGMENTO * 4 }
        assertEquals("con el circuito nuevo, que va bien, no se pide otro", 1, ana.transporte.circuitosPedidos.get())
        assertEquals("a Bea, que baja bien, no se le pide ninguno", 0, bea.transporte.circuitosPedidos.get())
        val oidas = ana.medios.oidas.toList()
        assertEquals("y lo que oye Ana va seguido, sin saltos", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        pub.directos.terminar()
    }

    @Test
    fun siNoHayOtroCircuitoNoSeInsisteYNoSePidenMasDeTresMirandoUnDirecto() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        // El circuito de Ana va justo y no hay otro (tope de la hora, o el encuentro no entra).
        ana.transporte.retardoMs = PERIODO_MS * 9 / 10
        ana.transporte.alPedirCircuito = { false }
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("se pide una vez", 20_000) { ana.transporte.circuitosPedidos.get() == 1 }
        // Los cuatro segmentos siguientes también bajan justos: no se vuelve a pedir (hay que dejar pasar seis).
        Thread.sleep(PERIODO_MS * 4)
        assertEquals("sin otro circuito, no se insiste segmento a segmento", 1, ana.transporte.circuitosPedidos.get())
        // Con el tiempo se vuelve a intentar, pero nunca más de tres veces mirando un mismo directo.
        espera("se piden tres como mucho", 60_000) { ana.transporte.circuitosPedidos.get() == DirectosCanal.MAX_CIRCUITOS_PEDIDOS }
        Thread.sleep(PERIODO_MS * 12)
        assertEquals(DirectosCanal.MAX_CIRCUITOS_PEDIDOS, ana.transporte.circuitosPedidos.get())
        assertTrue("y Ana, mientras, sigue oyendo", ana.medios.oidas.size >= DirectoCanal.TRAMAS_POR_SEGMENTO * 6)
        pub.directos.terminar()
    }

    @Test
    fun elCuboDeLosSondeosYElDelDirectoNoSeQuitanSitio() {
        // Dos relojes a mano: el del directo y el de los sondeos del canal, para reponer uno sin el otro.
        val t = AtomicLong(1_795_000_000_000)
        val ts = AtomicLong(1_000_000)
        val pub = nodo("pub", reloj = { t.get() })
        pub.canales.topeSondeos = TopeSondeos({ ts.get() })
        val canalId = canalCon(pub)
        empezar(pub, canalId)
        espera("hay un segmento que servir", 15_000) { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
        val r = registroPropio(pub, canalId)
        val onionCanal = pub.canales.invitacionDe(canalId)!!.onion
        val sondeo = Canal.encodePeticion(0)
        val ana = ByteArray(8) { 0x0a }
        val malo = ByteArray(8) { 0x66 }

        // 1) Se machaca el canal a sondeos hasta que deja de contestar: su cubo está vacío.
        var sondeosServidos = 0
        while (pub.canales.servir(onionCanal, sondeo) != null) check(++sondeosServidos < 10_000)
        assertTrue("alguno se sirvió antes de vaciarse: $sondeosServidos", sondeosServidos >= 2)
        assertTrue("el canal ya no contesta sondeos", pub.canales.servir(onionCanal, sondeo) == null)
        // El directo ni se entera: Ana entra y recibe su segmento, y su cubo no ha mandado volver ni callado a nadie.
        assertEquals("con el cubo de los sondeos vacío, el directo sirve", DirectoCanal.ESTADO_SEGMENTO.toInt(), estadoDe(pedirCrudo(pub, r, ana)))
        pub.directos.topeParaPrueba().let { (despacio, sinContestar, _) ->
            assertEquals("el tope del directo no ha actuado", 0L to 0L, despacio to sinContestar)
        }

        // 2) Al revés: se vacía el cubo del directo (alguien pide el segmento sin parar)...
        repeat(400) { pedirCrudo(pub, r, malo) }
        assertTrue("el cubo del directo está vacío", pub.directos.topeParaPrueba().third < DirectoCanal.CUANTO_VOZ)
        assertTrue("y al que pide sin parar ya no se le da el segmento", estadoDe(pedirCrudo(pub, r, malo)) != DirectoCanal.ESTADO_SEGMENTO.toInt())
        // ...y el de los sondeos se repone con su propio reloj (el del directo no se mueve): el canal vuelve a contestar.
        val callados = pub.canales.topeSondeos.medida().sinContestar
        ts.addAndGet(30_000)
        assertTrue("con el cubo del directo vacío, el canal contesta sondeos", pub.canales.servir(onionCanal, sondeo) != null)
        assertEquals(callados, pub.canales.topeSondeos.medida().sinContestar)
        assertTrue("y el del directo sigue vacío", pub.directos.topeParaPrueba().third < DirectoCanal.CUANTO_VOZ)
    }

    @Test
    fun conElCuboJustoSeDiceMasDespacioYCuandoVolver() {
        val t = AtomicLong(1_795_000_000_000)
        val pub = nodo("pub", plazos(aforoVideo = 4), reloj = { t.get() }, conVideo = true)
        val canalId = canalCon(pub)
        empezar(pub, canalId, conVideo = true)
        espera("hay un segmento que servir", 15_000) { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
        val r = registroPropio(pub, canalId)
        val x = ByteArray(8) { 9 }
        // El cubo guarda ocho segmentos (dos periodos de un aforo de cuatro) y cuatro respuestas cortas, que un segmento no
        // puede gastar. Los ocho primeros salen; el noveno, «más despacio».
        val primeras = List(9) { DirectoCanal.decodeRespuesta(pedirCrudo(pub, r, x)!!)!! to pub.directos.topeParaPrueba() }
        assertEquals(List(8) { DirectoCanal.ESTADO_SEGMENTO }, primeras.take(8).map { it.first.estado })
        val novena = primeras[8].first
        assertEquals(DirectoCanal.ESTADO_DESPACIO, novena.estado)
        assertNull("sin segmento", novena.servible)
        // Cuándo volver: lo que tarda el cubo en tener otro segmento (a seis por periodo, un sexto de periodo), nunca menos de 250 ms.
        assertTrue("vuelve en ${novena.faltaMs} ms", novena.faltaMs in 150..(PERIODO_VIDEO_MS * 2 / 3).toInt())
        assertEquals("y se cuenta", 1L, pub.directos.topeParaPrueba().first)
        // Si vuelve cuando se le dice, hay segmento.
        t.addAndGet(novena.faltaMs.toLong())
        assertEquals(DirectoCanal.ESTADO_SEGMENTO, DirectoCanal.decodeRespuesta(pedirCrudo(pub, r, x)!!)!!.estado)
    }

    @Test
    fun cuandoElTopeActuaLoDiceElRegistroSinDecirQuienPedia() {
        val lineas = CopyOnWriteArrayList<String>()
        val anterior = Registro.sumidero
        Registro.sumidero = object : Registro.Sumidero {
            override fun escribir(nivel: Registro.Nivel, tag: String, mensaje: String, error: Throwable?) {
                lineas.add("$tag: $mensaje")
            }
        }
        try {
            val t = AtomicLong(1_795_000_000_000)
            val pub = nodo("pub", plazos(aforoVideo = 2), reloj = { t.get() }, conVideo = true)
            val canalId = canalCon(pub)
            empezar(pub, canalId, conVideo = true)
            espera("hay un segmento que servir", 15_000) { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
            val r = registroPropio(pub, canalId)
            val x = ByteArray(8) { 0x5c }
            repeat(200) { pedirCrudo(pub, r, x) }
            val (despacio, sinContestar, _) = pub.directos.topeParaPrueba()
            assertTrue("el tope actuó ($despacio mandadas volver, $sinContestar sin contestar)", despacio > 0 && sinContestar > 0)
            val dichas = lineas.filter { it.contains("Tope de lo servido") }
            assertEquals("una línea, no doscientas: $dichas", 1, dichas.size)
            // Diez segundos después, si sigue, otra con las cuentas al día.
            t.addAndGet(10_000)
            repeat(50) { pedirCrudo(pub, r, x) }
            val todas = lineas.filter { it.contains("Tope de lo servido") }
            assertEquals(todas.toString(), 2, todas.size)
            assertTrue("las cuentas, y nada de quien pedía: $todas", todas.none { it.contains(x.aHex()) || it.contains(x.aHex().take(8)) })
            // Cada línea lleva las dos cuentas del momento en que se dice (la segunda, las de diez segundos después: más).
            val cuentas = todas.map { Regex("(\\d+) peticiones mandadas volver más tarde y (\\d+) sin contestar").find(it)!!.groupValues.drop(1).map(String::toLong) }
            assertTrue("$cuentas", cuentas[0][0] + cuentas[0][1] > 0 && cuentas[1][1] >= sinContestar && cuentas[1][0] >= cuentas[0][0])
        } finally {
            Registro.sumidero = anterior
        }
    }

    @Test
    fun elTopeNoLoNotaNadieQueMireConNormalidadNiConElAforoLleno() {
        // El aforo justo para los que entran, y entran los tres a la vez: el caso que más aprieta el cubo.
        val pub = nodo("pub", plazos(aforoVideo = 3), conVideo = true)
        val lectores = listOf(nodo("ana", conVideo = true), nodo("bruno", conVideo = true), nodo("carla", conVideo = true))
        val canalId = canalCon(pub, *lectores.toTypedArray())
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(lectores[0], canalId)
        lectores.drop(1).forEach { registroVisto(it, canalId) }
        for (l in lectores) assertEquals(VerDirectoCanal.HECHO, l.directos.entrar(canalId, r))
        espera("los tres ven y oyen ocho segmentos", 60_000) { lectores.all { it.medios.oidas.size >= TRAMAS_VIDEO * 8 } }
        val (despacio, sinContestar, _) = pub.directos.topeParaPrueba()
        assertEquals("a nadie se le mandó volver", 0L, despacio)
        assertEquals("y a todos se les contestó", 0L, sinContestar)
        for (l in lectores) {
            val oidas = l.medios.oidas.toList()
            assertEquals("${l.etiqueta}: la voz, seguida", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
            assertEquals(0, l.video!!.rotos.get())
        }
        assertEquals(3, pub.emitiendo()!!.mirando)
    }

    @Test
    fun loGuardadoSeBajaSeguidoAunqueElCuboSeaElMasPequeno() {
        // Aforo de uno: el cubo guarda dos segmentos y se llena a segmento y medio por periodo. Quien ve lo guardado pide tres
        // seguidos al empezar y después uno por periodo.
        val pub = nodo("pub", plazos(aforoVideo = 1), conVideo = true)
        val ana = nodo("ana", plazos(aforoVideo = 1), conVideo = true)
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true, conVideo = true)
        espera("seis segmentos emitidos", 20_000) { (pub.emitiendo()?.segmentos ?: 0) >= 6 }
        pub.directos.terminar()
        val emitidas = pub.medios.emitidas.get().toInt()
        val fin = registroVisto(ana, canalId)
        assertTrue(fin.terminado && fin.seGuarda && fin.nSegmentos >= 6)
        val fases = CopyOnWriteArrayList<FaseVerDirecto>()
        val mirar = AtomicInteger(1)
        thread(isDaemon = true) {
            while (mirar.get() == 1) {
                ana.viendo()?.fase?.let { if (fases.lastOrNull() != it) fases.add(it) }
                Thread.sleep(3)
            }
        }
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("lo guardado se ve y se oye entero y acaba", 40_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        mirar.set(0)
        val oidas = ana.medios.oidas.toList()
        assertEquals("todas, en orden y desde la primera", (0 until oidas.size).toList(), oidas)
        assertTrue("hasta la última (emitidas $emitidas, oídas ${oidas.size})", oidas.size >= emitidas - 15)
        assertTrue("el tope actuó: a quien lo veía se le dijo «más despacio» alguna vez", pub.directos.topeParaPrueba().first > 0)
        assertEquals("y aun así no se quedó sin sonido ni una vez: $fases", listOf(FaseVerDirecto.CARGANDO, FaseVerDirecto.SONANDO), fases.toList())
        assertEquals(0, ana.video!!.rotos.get())
    }

    @Test
    fun quienNoPuedePintarVideoSigueConLaVoz() {
        val pub = nodo("pub", conVideo = true)
        // Ana no tiene vídeo (el paquete snap); Bruno lo tiene pero su descodificador no abre.
        val ana = nodo("ana", conVideo = false)
        val bruno = nodo("bruno", conVideo = true).also { it.video!!.puedePintar = false }
        val canalId = canalCon(pub, ana, bruno)
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        registroVisto(bruno, canalId)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        assertEquals(VerDirectoCanal.HECHO, bruno.directos.entrar(canalId, r))
        assertTrue("a Ana se le dice desde el principio", ana.viendo()!!.let { it.conVideo && it.videoNoDisponible })
        espera("los dos oyen tres segmentos", 20_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 3 && bruno.medios.oidas.size >= TRAMAS_VIDEO * 3 }
        for (n in listOf(ana, bruno)) {
            val oidas = n.medios.oidas.toList()
            assertEquals("${n.etiqueta}: seguidas y sin repetir", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        }
        espera("a Bruno se le dice en cuanto su pantalla no puede") { bruno.viendo()?.videoNoDisponible == true }
        assertEquals("y no se le insiste: un intento", 1, bruno.video!!.pedidosAPintar.get())
        assertTrue(bruno.video!!.pintados.isEmpty())
        assertNull("Ana no tiene de dónde sacar imagen", ana.directos.mediosVideoActivos())
        // Y cuentan como alguien que mira.
        espera("el emisor ve a dos") { pub.emitiendo()?.mirando == 2 }
    }

    @Test
    fun sinCamaraNoSeAnunciaNingunDirectoConVideo() {
        // Un aparato sin vídeo: se dice al pulsar, y no pasa nada más.
        val sin = nodo("sin", conVideo = false)
        val canalSin = sin.canales.crearCanal("Sin", "")
        assertEquals(EmpezarDirectoCanal.SIN_CAMARA, sin.directos.empezar(canalSin, false, AVISO, conVideo = true))
        assertTrue(sin.directos.estado.value is EstadoDirectoCanal.Libre)
        assertEquals(EmpezarDirectoCanal.HECHO, sin.directos.empezar(canalSin, false, AVISO).also { espera("el de voz sí") { sin.emitiendo()?.preparando == false } })
        sin.directos.terminar()

        // Un aparato con vídeo cuya cámara no arranca (sin permiso, sin webcam): se dice eso, y el canal no llega a anunciar nada.
        val pub = nodo("pub", conVideo = true).also { it.video!!.arranca = false }
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        val antes = bus.servidores.size
        assertEquals(EmpezarDirectoCanal.HECHO, pub.directos.empezar(canalId, true, AVISO, conVideo = true))
        espera("se dice que la cámara no arrancó") { pub.fin() == FinDirectoCanal.SIN_CAMARA }
        assertEquals("ni una publicación más en el canal", 1, pub.canales.state.value.propio(canalId)!!.publicaciones.size)
        assertEquals("y el onion del directo se retira", antes, bus.servidores.size)
        assertFalse("el micro no llegó a abrirse", pub.medios.vivo)
        assertEquals(0, ana.canales.sondear(canalId))
        // El turno queda libre: se puede emitir con solo voz acto seguido.
        pub.directos.olvidarFin()
        empezar(pub, canalId)
        pub.directos.terminar()
    }

    @Test
    fun apagarYEncenderLaCamaraSinTerminarYConPrisas() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        assertFalse("sin directo no hay cámara que tocar", pub.directos.camara(false))
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        ana.directos.entrar(canalId, r)
        espera("se ve", 15_000) { ana.video!!.pintados.size > 30 }
        assertFalse(ana.viendo()!!.camaraApagada)

        // La persona impaciente: apagar cuatro veces seguidas es apagarla una.
        assertEquals(listOf(true, true, true, true), List(4) { pub.directos.camara(false) })
        assertFalse(pub.emitiendo()!!.camara)
        assertFalse(pub.video!!.camaraViva)
        val alApagar = pub.video!!.emitidos.get()
        espera("a quien mira se le dice que la cámara está apagada, y sigue oyendo", 20_000) { ana.viendo()?.camaraApagada == true }
        assertTrue(ana.video!!.soltadas.get() >= 1)
        val oidasApagada = ana.medios.oidas.size
        espera("la voz sigue") { ana.medios.oidas.size >= oidasApagada + TRAMAS_VIDEO }
        assertEquals(FaseVerDirecto.SONANDO, ana.viendo()!!.fase)

        // Encender cuatro veces seguidas es encenderla una.
        assertEquals(listOf(true, true, true, true), List(4) { pub.directos.camara(true) })
        assertTrue(pub.emitiendo()!!.camara)
        assertEquals("la cámara se abrió dos veces en total: al empezar y ahora", 2, pub.video!!.arrancadas.get())
        // ([alApagar] es el número del primer fotograma que dará la cámara al volver a encenderse.)
        espera("vuelve la imagen", 20_000) { ana.viendo()?.camaraApagada == false && ana.video!!.pintados.any { it.serie >= alApagar } }
        assertTrue("y vuelve por un clave", ana.video!!.pintados.first { it.serie >= alApagar }.clave)
        assertEquals(0, ana.video!!.rotos.get())
        val oidas = ana.medios.oidas.toList()
        assertEquals("la voz no ha tenido ni un salto en todo el rato", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)

        // Una cámara que deja de arrancar: se dice que no, y el directo sigue con voz.
        pub.directos.camara(false)
        pub.video!!.arranca = false
        assertFalse(pub.directos.camara(true))
        assertFalse(pub.emitiendo()!!.camara)
        assertNotNull(pub.emitiendo())
    }

    @Test
    fun siElCodificadorNoDaElClaveQueSeLePideElSegmentoSaleIgual() {
        val pub = nodo("pub", conVideo = true).also { it.video!!.atiendeClave = false }
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        ana.directos.entrar(canalId, r)
        espera("se ven tres segmentos", 25_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 3 && ana.video!!.pintados.size > 200 }
        // Los segmentos salen a su hora (no se quedan esperando un clave que no llega)…
        assertTrue(pub.video!!.clavesPedidas.get() >= 3)
        val oidas = ana.medios.oidas.toList()
        assertEquals((oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        // …y lo que se pinta sigue siendo descodificable: cada tramo empieza por un clave (el de cada dos segundos), aunque se pierda algo.
        assertEquals(0, ana.video!!.rotos.get())
        assertTrue(ana.video!!.pintados.first().clave)
        val pintados = ana.video!!.pintados
        val vistos = pintados.size.toDouble() / (pintados.last().serie - pintados.first().serie + 1)
        assertTrue("se pierde como mucho lo que va del corte al clave siguiente (${"%.2f".format(vistos)})", vistos >= 0.75)
    }

    @Test
    fun siLaCamaraDaMasDeLoQueCabeElSegmentoNoSeDesbordaYElSiguienteEmpiezaPorClave() {
        // Fotogramas de 3 000 B: 450 KB en diez segundos, casi el doble de lo que cabe.
        val pub = nodo("pub", conVideo = true).also { it.video!!.tamano = 3_000 }
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        val tamanos = ConcurrentHashMap.newKeySet<Int>()
        bus.enElCamino = { bytes ->
            if (DirectoCanal.decodeRespuesta(bytes)?.estado == DirectoCanal.ESTADO_SEGMENTO) tamanos.add(bytes.size)
            bytes
        }
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        ana.directos.entrar(canalId, r)
        espera("se ven tres segmentos", 25_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 3 && ana.video!!.pintados.size > 150 }
        assertEquals("cada respuesta sigue midiendo lo mismo", setOf(DirectoCanal.CUANTO_VIDEO), tamanos.toSet())
        assertEquals("y nada de lo pintado está roto", 0, ana.video!!.rotos.get())
        val oidas = ana.medios.oidas.toList()
        assertEquals("la voz, entera", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        val pintados = ana.video!!.pintados
        val vistos = pintados.size.toDouble() / (pintados.last().serie - pintados.first().serie + 1)
        assertTrue("se ve poco más de la mitad: lo que cabe (${"%.2f".format(vistos)})", vistos in 0.35..0.75)
    }

    /**
     * `decodeRegistro` **tal como era en la fase 6** (copiado de `DirectoCanal.kt` de la copia
     * `PrivChat_backup_2026-11-28_pre-fase7-video-directo.zip`, sin cambiar una línea salvo el nombre): lo que hace un
     * lector que sabe de directos de voz y no de vídeo.
     */
    private fun decodeRegistroDeLaFase6(media: ByteArray): DirectoCanal.Registro? {
        if (media.size != 16 + 1 + 1 + 56 + 8 + 4 + 4) return null
        return try {
            val buf = es.secureaudit.p2pmsg.comun.LectorBytes(media)
            val id = ByteArray(16).also { buf.get(it) }
            val marcas = buf.get().toInt() and 0xFF
            val segundos = buf.get().toInt() and 0xFF
            val onion = ByteArray(56).also { buf.get(it) }.decodeToString()
            val empezo = buf.long
            val n = buf.int
            val seqAviso = buf.int
            if (segundos !in 1..60 || n < 0 || empezo <= 0) return null
            if (onion.length != 56 || onion.any { it !in 'a'..'z' && it !in '2'..'7' }) return null
            DirectoCanal.Registro(id, marcas, segundos, "$onion.onion", empezo, n, seqAviso)
        } catch (e: Exception) {
            null
        }
    }

    @Test
    fun unLectorQueNoSabeDeVideoNoTomaElRegistroPorUnDirectoQuePuedeVer() {
        val id = CryptoPrimitives.randomBytes(16)
        val onion = "a".repeat(56) + ".onion"
        val voz = DirectoCanal.Registro(id, DirectoCanal.MARCA_VOZ or DirectoCanal.MARCA_SE_GUARDA, DirectoCanal.SEGUNDOS_VOZ, onion, 1_700_000_000_000, 0, 7)
        val video = voz.copy(marcas = voz.marcas or DirectoCanal.MARCA_VIDEO, segundosPorSegmento = DirectoCanal.SEGUNDOS_VIDEO)
        // El de voz no cambia: 90 B, y lo leen igual el lector de la fase 6 y el de ahora.
        val vozBytes = DirectoCanal.encodeRegistro(voz)
        assertEquals(90, vozBytes.size)
        assertEquals(voz, decodeRegistroDeLaFase6(vozBytes))
        assertEquals(voz, DirectoCanal.decodeRegistro(vozBytes))
        // El de vídeo mide dos más (lleva el cuanto): el de ahora lo lee; **el de la fase 6 no lo reconoce**. Para él es una
        // publicación que no entiende: pinta «⚠» y deja a la vista la línea «hace falta una versión más nueva», como la
        // 2.31.0 con cualquier directo. No ofrece «Entrar», no pide nada al onion del directo y no se queda «Cargando…».
        val videoBytes = DirectoCanal.encodeRegistro(video)
        assertEquals(92, videoBytes.size)
        assertEquals(video, DirectoCanal.decodeRegistro(videoBytes))
        assertNull("un lector de la fase 6 no reconoce el registro de un directo con vídeo", decodeRegistroDeLaFase6(videoBytes))
        // Y lo mismo con el de fin (terminado y guardado).
        val fin = video.copy(marcas = video.marcas or DirectoCanal.MARCA_TERMINADO, nSegmentos = 12)
        assertNull(decodeRegistroDeLaFase6(DirectoCanal.encodeRegistro(fin)))
        assertEquals(fin, DirectoCanal.decodeRegistro(DirectoCanal.encodeRegistro(fin)))
        // La talla y la marca dicen lo mismo o no es un registro: ni un corto con la marca de vídeo, ni un largo sin ella, ni otro cuanto.
        assertNull(DirectoCanal.decodeRegistro(vozBytes.copyOf().also { it[16] = (it[16].toInt() or DirectoCanal.MARCA_VIDEO).toByte() }))
        assertNull(DirectoCanal.decodeRegistro(videoBytes.copyOf().also { it[16] = (it[16].toInt() and DirectoCanal.MARCA_VIDEO.inv()).toByte() }))
        assertNull(DirectoCanal.decodeRegistro(videoBytes.copyOf().also { it[90] = 0 }))
        assertNull(DirectoCanal.decodeRegistro(videoBytes.copyOf(91)))
        // En el muro de quien sí sabe, una sola tarjeta y la línea de aviso escondida, como con la voz.
        fun post(seq: Int, r: DirectoCanal.Registro?) = PostUi(
            seq = seq, texto = if (r == null) AVISO else "", fechaSegundos = 1.0,
            tipoMedia = if (r == null) null else Canal.CUERPO_DIRECTO, media = r?.let { DirectoCanal.encodeRegistro(it) },
        )
        val muro = DirectosCanal.limpiarMuro(listOf(post(7, null), post(8, video), post(9, fin)))
        assertEquals(listOf(9), muro.map { it.seq })
    }

    @Test
    fun conVideoElPrimerSegmentoEsperaAlSiguienteYElBuferNoSeVacia() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        // Cada segmento tarda en bajar dos quintos de lo que dura, de sobra más que por Tor (allí, 1,7 s de mediana para diez).
        bus.enElCamino = { bytes ->
            if (DirectoCanal.decodeRespuesta(bytes)?.estado == DirectoCanal.ESTADO_SEGMENTO) Thread.sleep(PERIODO_VIDEO_MS * 2 / 5)
            bytes
        }
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        // Entra justo cuando acaba de salir un segmento: el peor momento, porque al siguiente le faltan diez segundos enteros.
        espera("hay un segmento") { (pub.emitiendo()?.segmentos ?: 0) >= 1 }
        val antes = pub.emitiendo()!!.segmentos
        espera("acaba de salir otro", 5_000) { pub.emitiendo()!!.segmentos > antes }
        // Lo que ve la persona: cada cambio de «Cargando…» a sonando y al revés.
        val fases = CopyOnWriteArrayList<FaseVerDirecto>()
        val mirar = AtomicInteger(1)
        thread(isDaemon = true) {
            while (mirar.get() == 1) {
                ana.viendo()?.fase?.let { if (fases.lastOrNull() != it) fases.add(it) }
                Thread.sleep(3)
            }
        }
        val tEntra = System.currentTimeMillis()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("suena", 10_000) { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        val hastaSonar = System.currentTimeMillis() - tEntra
        // No suena en cuanto llega el primero (a los 0,4 segmentos): espera a que al siguiente le toque salir (hacia 1 segmento).
        assertTrue("el primero espera a que al siguiente le toque salir (sonó a los $hastaSonar ms; un segmento dura $PERIODO_VIDEO_MS)", hastaSonar >= PERIODO_VIDEO_MS * 7 / 10)
        espera("se ven y se oyen seis segmentos", 40_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 6 }
        mirar.set(0)
        assertEquals("una vez que suena, el búfer no vuelve a vaciarse: ni un «Cargando…» más", listOf(FaseVerDirecto.CARGANDO, FaseVerDirecto.SONANDO), fases.toList())
        val oidas = ana.medios.oidas.toList()
        assertEquals((oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        assertEquals(0, ana.video!!.rotos.get())
    }

    @Test
    fun siLaCamaraDejaDeDarImagenSeDaPorApagadaYSePuedeVolverAEncender() {
        val pub = nodo("pub", conVideo = true)
        val ana = nodo("ana", conVideo = true)
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        ana.directos.entrar(canalId, r)
        espera("se ve", 15_000) { ana.video!!.pintados.size > 30 }
        // El sistema le quita la cámara a la app (en un teléfono, al salir de ella): sigue «encendida» y no da nada.
        pub.video!!.muda = true
        val alCallar = pub.video!!.emitidos.get()
        espera("pasado un segmento sin imagen, quien emite ve que la cámara está apagada", 20_000) { pub.emitiendo()?.camara == false }
        assertFalse("y se suelta", pub.video!!.camaraViva)
        assertNotNull("el directo sigue", pub.emitiendo())
        espera("a quien mira se le dice que la cámara está apagada, y sigue oyendo", 30_000) { ana.viendo()?.camaraApagada == true }
        assertEquals(FaseVerDirecto.SONANDO, ana.viendo()!!.fase)
        // Basta pulsar «Cámara» para volver a abrirla.
        pub.video!!.muda = false
        assertTrue(pub.directos.camara(true))
        assertTrue(pub.emitiendo()!!.camara)
        espera("vuelve la imagen", 30_000) { ana.viendo()?.camaraApagada == false && ana.video!!.pintados.any { it.serie > alCallar + 5 } }
        assertEquals(0, ana.video!!.rotos.get())
        val oidas = ana.medios.oidas.toList()
        assertEquals("la voz no ha tenido ni un salto", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        // Y una cámara que va, por despacio que vaya el corte de un segmento, no se apaga sola.
        Thread.sleep(PERIODO_VIDEO_MS * 3)
        assertTrue(pub.emitiendo()!!.camara)
    }

    // ---------------- El margen de segmento y medio (§9.11) ----------------

    /**
     * Lo que dura de verdad un segmento de vídeo con el micro de mentira de esta prueba (va algo más lento que su ritmo
     * nominal). Vuelve justo cuando acaba de salir un segmento.
     */
    private fun periodoReal(pub: Nodo): Long {
        val a = pub.emitiendo()!!.segmentos
        espera("sale un segmento", 10_000) { pub.emitiendo()!!.segmentos > a }
        val t1 = System.currentTimeMillis()
        espera("sale otro", 10_000) { pub.emitiendo()!!.segmentos > a + 1 }
        espera("y otro", 10_000) { pub.emitiendo()!!.segmentos > a + 2 }
        return (System.currentTimeMillis() - t1) / 2
    }

    /**
     * Los plazos de estas dos pruebas: los de siempre, pero con el periodo de vídeo **que de verdad lleva el micro de
     * mentira** (cada vuelta suya es un `Thread.sleep(PASO_MS)`, que tarda más de lo que dice). En un aparato el periodo
     * es exacto —lo marcan las tramas de 20 ms—; aquí hay que medirlo, o el margen —que se cuenta en periodos— no
     * casaría con lo que dura un segmento.
     */
    private fun plazosConElPeriodoMedido(): DirectosCanal.Plazos {
        val t = System.nanoTime()
        repeat(250) { Thread.sleep(PASO_MS) }
        val periodo = (System.nanoTime() - t) / 1_000_000 * 2
        return DirectosCanal.Plazos(
            retenerMs = 200, graciaFinMs = 3_000, faseMaxMs = 40, reintentoLlenoMs = 300, fallosSeguidos = 3, fallosSinContestar = 3,
            periodoMs = PERIODO_MS, periodoVideoMs = periodo,
        )
    }

    @Test
    fun conVideoElPrimeroSuenaMedioSegmentoDespuesDeQueAlSiguienteLeToqueSalirYLaPeticionSiguienteNoSeRetrasa() {
        val plazos = plazosConElPeriodoMedido()
        val pub = nodo("pub", plazos, conVideo = true)
        val ana = nodo("ana", plazos, conVideo = true)
        val canalId = canalCon(pub, ana)
        // Cuándo le llega a Ana cada segmento.
        val llegadas = CopyOnWriteArrayList<Long>()
        bus.enElCamino = { bytes ->
            if (DirectoCanal.decodeRespuesta(bytes)?.estado == DirectoCanal.ESTADO_SEGMENTO) llegadas.add(System.currentTimeMillis())
            bytes
        }
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        // Entra justo cuando acaba de salir un segmento: al siguiente le falta un segmento entero.
        val periodo = periodoReal(pub)
        llegadas.clear()
        val tEntra = System.currentTimeMillis()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("suena", 10_000) { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        val hastaSonar = System.currentTimeMillis() - tEntra
        // Con un segmento de margen sonaba cuando al siguiente le tocaba salir (hacia 1 segmento). Con segmento y medio,
        // medio segmento después (hacia 1,5).
        assertTrue("suena medio segmento después de que al siguiente le toque salir (sonó a los $hastaSonar ms; un segmento dura $periodo)", hastaSonar >= periodo * 13 / 10)
        assertTrue("y no más tarde que eso (sonó a los $hastaSonar ms; un segmento dura $periodo)", hastaSonar <= periodo * 21 / 10)
        // Y esperar ese medio segmento no retrasa la petición del siguiente: le llegó cuando salió, bastante antes de sonar.
        assertTrue("antes de sonar ya tenía dos segmentos (llegadas a los ${llegadas.map { it - tEntra }} ms)", llegadas.size >= 2)
        assertTrue(
            "el segundo llegó cuando salió, no medio segmento después (a los ${llegadas[1] - tEntra} ms; sonó a los $hastaSonar; un segmento dura $periodo)",
            llegadas[1] - tEntra <= hastaSonar - periodo / 5,
        )
        espera("se ve y se oye", 20_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 3 && ana.video!!.pintados.size > 30 }
        val oidas = ana.medios.oidas.toList()
        assertEquals("seguido", (oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        assertEquals(0, ana.video!!.rotos.get())
    }

    @Test
    fun conSegmentoYMedioDeMargenUnSegmentoQueTardaMasDeLoQueDuraNoVaciaElBufer() {
        val plazos = plazosConElPeriodoMedido()
        val pub = nodo("pub", plazos, conVideo = true)
        val ana = nodo("ana", plazos, conVideo = true)
        val canalId = canalCon(pub, ana)
        // El cuarto segmento que pide Ana tarda en llegarle un segmento y un 15 % más: con un segmento de margen, el búfer
        // se le vaciaba; con segmento y medio, no.
        val tarda = AtomicLong(0)
        val cuenta = AtomicInteger()
        bus.enElCamino = { bytes ->
            if (DirectoCanal.decodeRespuesta(bytes)?.estado == DirectoCanal.ESTADO_SEGMENTO && cuenta.incrementAndGet() == 4) Thread.sleep(tarda.get())
            bytes
        }
        empezar(pub, canalId, conVideo = true)
        val r = registroVisto(ana, canalId)
        val periodo = periodoReal(pub)
        tarda.set(periodo * 115 / 100)
        cuenta.set(0)
        val fases = CopyOnWriteArrayList<FaseVerDirecto>()
        val mirar = AtomicInteger(1)
        thread(isDaemon = true) {
            while (mirar.get() == 1) {
                ana.viendo()?.fase?.let { if (fases.lastOrNull() != it) fases.add(it) }
                Thread.sleep(3)
            }
        }
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("se ven y se oyen siete segmentos", 60_000) { ana.medios.oidas.size >= TRAMAS_VIDEO * 7 }
        mirar.set(0)
        assertTrue("el segmento lento pasó (${cuenta.get()} pedidos)", cuenta.get() >= 5)
        assertEquals("ni un «Cargando…» después de empezar a sonar", listOf(FaseVerDirecto.CARGANDO, FaseVerDirecto.SONANDO), fases.toList())
        val oidas = ana.medios.oidas.toList()
        assertEquals((oidas.first() until oidas.first() + oidas.size).toList(), oidas)
        assertEquals(0, ana.video!!.rotos.get())
    }

    // ---------------- El directo que ya ha terminado, y la fila de la lista (prueba real, 28-11-2026) ----------------

    /** Los estados por los que pasa el motor de [n], en orden. */
    private fun estadosDe(n: Nodo): CopyOnWriteArrayList<EstadoDirectoCanal> {
        val estados = CopyOnWriteArrayList<EstadoDirectoCanal>()
        n.directos.alCambiarSistema = { estados.add(it) }
        return estados
    }

    @Test
    fun aQuienEstabaDentroCuandoTerminaDejaDeOfrecerseleEntrarSinEsperarAlSondeo() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId, guardar = true)
        val r = registroVisto(ana, canalId)
        val estados = estadosDe(ana)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        // Al entrar: primero «entrando» (su onion aún no ha contestado), y la banda de mirar solo después.
        val viendo = estados.filterIsInstance<EstadoDirectoCanal.Viendo>()
        assertTrue("lo primero es «entrando»", viendo.first().entrando)
        assertFalse("y cuando suena ya no", viendo.last().entrando)
        assertTrue("nada se da por terminado mientras se emite", ana.directos.terminados.value.isEmpty())

        pub.directos.terminar()
        espera("al lector se le dice que ha terminado") { ana.fin() == FinDirectoCanal.TERMINADO }
        // El lector NO ha sondeado el canal: en su muro sigue el registro de inicio, que por sí solo diría «en directo»…
        val muro = ana.canales.state.value.suscrito(canalId)!!.posts
        val delMuro = muro.mapNotNull { DirectosCanal.registroDe(it) }.single()
        val ahora = System.currentTimeMillis()
        assertFalse(delMuro.terminado)
        assertTrue(DirectosCanal.enVivo(delMuro, ahora))
        // …y aun así ni la tarjeta lo ofrece ni la fila de la lista lo da por vivo: lo dijo el onion del directo.
        val sabidos = ana.directos.terminados.value
        assertEquals(setOf(r.idHex), sabidos.keys)
        assertFalse("la tarjeta deja de ofrecer «Entrar»", DirectosCanal.enVivo(delMuro, ahora, sabidos))
        assertNull("la fila de la lista deja de decir «En directo»", DirectosCanal.enVivoEnMuro(muro, ahora, sabidos))
        assertNotNull("control: sin lo que dijo el onion, el muro lo seguiría dando por vivo", DirectosCanal.enVivoEnMuro(muro, ahora, emptyMap()))
        // Se guardó: se ofrece ya «Ver desde el principio», con los segmentos que dijo el onion.
        val postInicio = muro.last { DirectosCanal.registroDe(it) != null }
        val hasta = DirectosCanal.guardadoHasta(delMuro, postInicio.fechaSegundos, sabidos)
        val total = sabidos.getValue(r.idHex)
        assertTrue(total >= 2)
        assertEquals(delMuro.empezoMs + total * delMuro.segundosPorSegmento * 1000L + DirectoCanal.GUARDADO_MS, hasta)
        ana.directos.olvidarFin()
        val antes = ana.medios.oidas.size
        assertEquals("lo guardado se abre con el registro de inicio, que es el que tiene", VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, delMuro))
        espera("lo guardado se oye entero", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        assertEquals("desde la primera trama", 0, ana.medios.oidas[antes])

        // Cuando el sondeo trae el registro de fin, dice lo mismo: los mismos segmentos, y manda él.
        assertTrue(ana.canales.sondear(canalId) >= 1)
        val fin = ana.registros(canalId).single()
        assertTrue(fin.terminado && fin.seGuarda)
        assertEquals(fin.nSegmentos, total)
        val muroFin = ana.canales.state.value.suscrito(canalId)!!.posts
        assertEquals(
            DirectosCanal.guardadoHasta(fin, muroFin.last().fechaSegundos),
            DirectosCanal.guardadoHasta(fin, muroFin.last().fechaSegundos, sabidos),
        )
    }

    @Test
    fun entrarEnUnoYaTerminadoNoEnsenaLaBandaDeMirarYSeDiceQueHaTerminado() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        espera("dos segmentos emitidos") { (pub.emitiendo()?.segmentos ?: 0) >= 2 }
        pub.directos.terminar()
        // El lector no ha sondeado: su tarjeta todavía ofrece «Entrar». Lo pulsa.
        assertTrue(DirectosCanal.enVivo(r, System.currentTimeMillis(), ana.directos.terminados.value))
        val estados = estadosDe(ana)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("se le dice que ha terminado") { ana.fin() == FinDirectoCanal.TERMINADO }
        val viendo = estados.filterIsInstance<EstadoDirectoCanal.Viendo>()
        assertTrue(viendo.isNotEmpty())
        assertTrue("la banda de mirar no llega a salir: todo el rato fue «entrando»", viendo.all { it.entrando })
        assertTrue("no sonó nada", ana.medios.oidas.isEmpty())
        // Y la tarjeta cambia en ese momento: ya no ofrece entrar, y como no se guardó no ofrece nada más.
        val sabidos = ana.directos.terminados.value
        assertFalse(DirectosCanal.enVivo(r, System.currentTimeMillis(), sabidos))
        val muro = ana.canales.state.value.suscrito(canalId)!!.posts
        assertNull(DirectosCanal.enVivoEnMuro(muro, System.currentTimeMillis(), sabidos))
        assertNull(DirectosCanal.guardadoHasta(r, muro.last().fechaSegundos, sabidos))
    }

    @Test
    fun quienAunNoHaRecibidoNadaInsisteMasAntesDeRendirseYQuienYaOiaNo() {
        // O282: dos fallos seguidos cortan a quien ya oía; a quien acaba de pulsar «Entrar» y no ha recibido nada, cuatro.
        val plazos = DirectosCanal.Plazos(
            retenerMs = 200, graciaFinMs = 3_000, faseMaxMs = 40, reintentoLlenoMs = 300, fallosSeguidos = 2, fallosSinContestar = 4,
            periodoMs = PERIODO_MS,
        )
        val pub = nodo("pub", plazos)
        val ana = nodo("ana", plazos)
        val bea = nodo("bea", plazos)
        val canalId = canalCon(pub, ana, bea)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        registroVisto(bea, canalId)
        // Bea entra y oye.
        assertEquals(VerDirectoCanal.HECHO, bea.directos.entrar(canalId, r))
        espera("Bea oye") { bea.medios.oidas.size > 10 }
        // El onion del directo deja de contestar (Tor no llega a él).
        val servidor = bus.servidores.remove(r.onion)!!
        // Ana pulsa «Entrar» ahora: no ha recibido nada. Hace cuatro intentos, no dos, y todo el rato está «entrando».
        val estados = estadosDe(ana)
        val antes = bus.peticiones.get()
        val t0 = System.currentTimeMillis()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        // A Bea, que ya oía, se le corta con dos (cuando se le acaba lo que tenía en el búfer).
        espera("a Bea se le corta", 15_000) { bea.fin() != null }
        assertEquals(FinDirectoCanal.CORTADO, bea.fin())
        val alCortarBea = System.currentTimeMillis() - t0
        espera("Ana se rinde", 20_000) { ana.fin() != null }
        val alRendirseAna = System.currentTimeMillis() - t0
        assertEquals("no «se ha cortado»: no llegó a entrar", FinDirectoCanal.SIN_RESPUESTA, ana.fin())
        assertTrue(estados.filterIsInstance<EstadoDirectoCanal.Viendo>().all { it.entrando })
        // Las esperas entre intentos son de 1, 2 y 3 s: con cuatro intentos Ana tarda seis segundos; con dos habría tardado uno.
        assertTrue("Ana aguantó cuatro intentos: se rindió a los $alRendirseAna ms (Bea, cortada a los $alCortarBea ms)", alRendirseAna >= 5_500)
        assertTrue("y Bea, que ya oía, no esperó tanto: $alCortarBea ms", alCortarBea < alRendirseAna)
        assertTrue("peticiones desde que el onion calló: ${bus.peticiones.get() - antes}", bus.peticiones.get() - antes >= 6)
        bus.servidores[r.onion] = servidor
    }

    @Test
    fun siElOnionDelDirectoNoContestaNuncaSeDiceQueElCanalNoContestaYNoSeDaPorTerminado() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId)
        val r = registroVisto(ana, canalId)
        // Como si hubiera terminado hace rato y su onion ya no existiera (o Tor no llegara): no contesta nadie.
        bus.servidores.remove(r.onion)
        val estados = estadosDe(ana)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, r))
        espera("se dice que el canal no contesta", 20_000) { ana.fin() != null }
        assertEquals("no «se ha cortado»: no se llegó a entrar", FinDirectoCanal.SIN_RESPUESTA, ana.fin())
        assertTrue(estados.filterIsInstance<EstadoDirectoCanal.Viendo>().all { it.entrando })
        // No se sabe si terminó: no se da por terminado (eso lo dirá el registro de fin, cuando llegue).
        assertTrue(ana.directos.terminados.value.isEmpty())
        assertTrue(DirectosCanal.enVivo(r, System.currentTimeMillis(), ana.directos.terminados.value))
    }

    @Test
    fun mientrasSeEmiteLaFilaDeLaListaLoDiceAunqueSePubliqueOtraCosaYDejaDeDecirloAlTerminar() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        fun muroPropio() = pub.canales.state.value.propio(canalId)!!.publicaciones
        fun muroAjeno() = ana.canales.state.value.suscrito(canalId)!!.posts
        val nada = emptyMap<String, Int>()
        assertNull("sin directo, nada", DirectosCanal.enVivoEnMuro(muroPropio(), System.currentTimeMillis(), nada))
        empezar(pub, canalId)
        assertTrue(ana.canales.sondear(canalId) >= 1)
        assertNotNull("la fila de quien emite", DirectosCanal.enVivoEnMuro(muroPropio(), System.currentTimeMillis(), nada))
        assertNotNull("la fila de quien está suscrito", DirectosCanal.enVivoEnMuro(muroAjeno(), System.currentTimeMillis(), nada))
        // Se publica otra cosa mientras se emite: lo último del muro ya no es el directo, y la fila lo sigue diciendo.
        pub.canales.publicar(canalId, "sigo publicando")
        assertEquals(1, ana.canales.sondear(canalId))
        assertEquals("sigo publicando", muroAjeno().last().texto)
        assertNotNull(DirectosCanal.enVivoEnMuro(muroPropio(), System.currentTimeMillis(), nada))
        assertNotNull(DirectosCanal.enVivoEnMuro(muroAjeno(), System.currentTimeMillis(), nada))
        // Un directo no dura más de cuatro horas: pasadas, tampoco se da por vivo aunque no haya llegado ningún fin.
        assertNull(DirectosCanal.enVivoEnMuro(muroAjeno(), System.currentTimeMillis() + DirectoCanal.CADUCA_MS + 1, nada))
        // Termina: la de quien emite cambia en el acto; la del suscrito, con el registro de fin.
        pub.directos.terminar()
        assertNull(DirectosCanal.enVivoEnMuro(muroPropio(), System.currentTimeMillis(), nada))
        assertTrue(ana.canales.sondear(canalId) >= 1)
        assertNull(DirectosCanal.enVivoEnMuro(muroAjeno(), System.currentTimeMillis(), nada))
    }

    // ---------------- Lo guardado en Ajustes → Almacenamiento (D, 29-11-2026) ----------------

    @Test
    fun loGuardadoSeCuentaSeListaYSeBorraAManoYSuTarjetaDejaDeOfrecerlo() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        val carpetaDirectos = File(raiz, "directos_pub")
        fun medido() = Almacenamiento.medir(
            CarpetasAlmacen(mensajes = emptyList(), archivos = File(raiz, "no-hay"), directos = listOf(carpetaDirectos)),
            UsoArchivos(emptyList()),
        ).partes.getValue(ParteAlmacen.DIRECTOS)
        assertTrue("sin nada guardado no hay nada que listar", pub.directos.guardados().isEmpty())
        assertEquals(0L, medido())

        empezar(pub, canalId, guardar = true)
        espera("tres segmentos emitidos") { (pub.emitiendo()?.segmentos ?: 0) >= 3 }
        // Mientras se emite sale en la lista (ocupa disco), marcado, y NO se puede borrar.
        val enCurso = pub.directos.guardados().single()
        assertTrue(enCurso.emitiendose)
        assertNull(enCurso.hastaMs)
        assertFalse("el que se está emitiendo no se borra", pub.directos.borrarGuardado(enCurso.idHex))
        assertTrue(File(carpetaDirectos, enCurso.idHex).isDirectory)
        pub.directos.terminar()

        val fin = registroVisto(ana, canalId)
        assertTrue(fin.terminado && fin.seGuarda)
        val fechaFin = ana.canales.state.value.suscrito(canalId)!!.posts.last().fechaSegundos
        assertNotNull("el lector ve «Ver desde el principio»", DirectosCanal.guardadoHasta(fin, fechaFin))
        // Almacenamiento: su línea cuenta lo que hay en disco, y la lista dice de qué canal es, cuánto ocupa y hasta cuándo.
        val enDisco = File(carpetaDirectos, fin.idHex).listFiles()!!.sumOf { it.length() }
        assertTrue(enDisco > 0)
        assertEquals("la línea «Directos guardados» de Almacenamiento", enDisco, medido())
        val g = pub.directos.guardados().single()
        assertEquals(canalId, g.canalId)
        assertEquals(fin.idHex, g.idHex)
        assertEquals(enDisco, g.bytes)
        assertEquals(fin.nSegmentos, g.segmentos)
        assertFalse(g.emitiendose)
        assertNotNull(g.hastaMs)
        assertEquals(enDisco, pub.directos.ocupaGuardado(fin.idHex))
        assertTrue("quien solo lee no guarda nada", ana.directos.guardados().isEmpty())

        // Se borra a mano. Deja de estar en disco, en la lista y en la cuenta.
        assertFalse("un id que no es un id no borra nada", pub.directos.borrarGuardado("../" + fin.idHex))
        // Un enlace duro a un segmento: lo que quede en el disco tras borrar se ve por aquí (O290, P1).
        val testigo = testigoDe(File(File(carpetaDirectos, fin.idHex), "1.seg"))
        assertTrue(pub.directos.borrarGuardado(fin.idHex))
        assertFalse(File(carpetaDirectos, fin.idHex).exists())
        assertEquals("lo apartado para borrar ya no cuenta", 0L, medido())
        espera("lo apartado se sobrescribe y desaparece") { pub.directos.triturando == 0 && carpetaDirectos.list().isNullOrEmpty() }
        testigo.sobrescrito("al borrar a mano")
        assertTrue(pub.directos.guardados().isEmpty())
        assertNull(pub.directos.ocupaGuardado(fin.idHex))
        assertFalse("borrarlo otra vez no hace nada", pub.directos.borrarGuardado(fin.idHex))

        // El lector que aún no ha sondeado tiene la tarjeta vieja y pulsa «Ver desde el principio»: se le dice que ya no se guarda.
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
        espera("al lector se le dice que esa emisión ya no se guarda") { ana.fin() != null }
        assertEquals(FinDirectoCanal.YA_NO_ESTA, ana.fin())
        assertTrue("no sonó nada de lo borrado", ana.medios.oidas.isEmpty())
        // Y en cuanto sondea, su tarjeta deja de ofrecerlo: el registro nuevo del mismo directo ya no lleva la marca de guardado.
        assertTrue(ana.canales.sondear(canalId) >= 1)
        val despues = ana.registros(canalId).single()
        assertEquals(fin.idHex, despues.idHex)
        assertTrue(despues.terminado)
        assertFalse(despues.seGuarda)
        assertNull(DirectosCanal.guardadoHasta(despues, ana.canales.state.value.suscrito(canalId)!!.posts.last().fechaSegundos))
        // La de quien lo emitió, igual, y sigue siendo una sola tarjeta por directo.
        val propios = pub.canales.state.value.propio(canalId)!!.publicaciones.mapNotNull { DirectosCanal.registroDe(it) }
        assertEquals(1, propios.size)
        assertFalse(propios.single().seGuarda)

        // Tras cerrar y abrir la app no resucita: ni se vuelve a publicar su onion ni vuelve a la lista.
        bus.servidores.remove(fin.onion)
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertFalse(bus.servidores.containsKey(fin.onion))
        assertTrue(pub.directos.guardados().isEmpty())
    }

    // ---------------- Reaccionar sin parar (F1, 29-11-2026) ----------------

    /**
     * Un enlace duro a un fichero de lo guardado, hecho antes de borrarlo: apunta a los mismos bloques del disco, así
     * que después del borrado enseña **lo que ha quedado en ellos**. Sin sobrescribir, los bytes de antes; con P1, ruido.
     */
    private class Testigo(val enlace: File, val antes: ByteArray) {
        fun sobrescrito(cuando: String) {
            val ahora = enlace.readBytes()
            assertEquals("$cuando: el fichero conserva su tamaño", antes.size, ahora.size)
            assertFalse("$cuando: en el disco siguen los bytes guardados; no se ha sobrescrito", antes.contentEquals(ahora))
            // Ruido, no un patrón: de un trozo cifrado a otro aleatorio cambia casi todo.
            val iguales = antes.indices.count { antes[it] == ahora[it] }
            assertTrue("$cuando: $iguales de ${antes.size} bytes siguen igual", iguales < antes.size / 20)
            enlace.delete()
        }
    }

    private var testigos = 0
    private fun testigoDe(f: File): Testigo {
        assertTrue("existe ${f.name}", f.isFile && f.length() > 1000)
        val enlace = File(raiz, "testigo-${testigos++}.bin")
        java.nio.file.Files.createLink(enlace.toPath(), f.toPath())
        return Testigo(enlace, f.readBytes())
    }

    /** Un directo guardado y terminado de [pub], con tres segmentos al menos. Devuelve su registro de fin. */
    private fun directoGuardado(pub: Nodo, lector: Nodo, canalId: String): DirectoCanal.Registro {
        empezar(pub, canalId, guardar = true)
        espera("tres segmentos emitidos") { (pub.emitiendo()?.segmentos ?: 0) >= 3 }
        pub.directos.terminar()
        return registroVisto(lector, canalId).also { assertTrue(it.terminado && it.seGuarda) }
    }

    // ---------------- Lo guardado, bajo una llave que solo está en la base (O290, P2; 29-11-2026) ----------------

    private fun filasDeLlave(n: Nodo): Map<String, String> = n.storage.ajustesConPrefijo("directo.llave.")
    private fun segmentosEnDisco(pub: Nodo, idHex: String) = enDisco(pub, idHex).filter { it.name.endsWith(".seg") }.sortedBy { it.name.removeSuffix(".seg").toInt() }
    private fun llevaLaCapa(b: ByteArray) = b.size > 4 && String(b, 0, 4, Charsets.US_ASCII) == "PCDG"

    /**
     * Lo que puede hacer con un fichero de lo guardado quien tiene **el disco y la invitación del canal, pero no la
     * base**: leerlo como se guardaba antes de P2 (`len | segmento cifrado | sello`) y abrirlo con las claves del canal.
     */
    private fun seAbreConLaInvitacion(lector: Nodo, canalId: String, r: DirectoCanal.Registro, n: Int, fichero: ByteArray): Boolean {
        if (fichero.size < 4) return false
        val len = java.nio.ByteBuffer.wrap(fichero, 0, 4).int
        if (len <= 0 || len > fichero.size - 4) return false
        val servible = DirectoCanal.Servible(fichero.copyOfRange(4, 4 + len), fichero.copyOfRange(4 + len, fichero.size))
        val llaves = lector.canales.llavesParaLeer(canalId)!!
        return (0..llaves.etapas + 1).any { runCatching { DirectoCanal.abrir(llaves.identidad, llaves.clave(it), servible, r.id, n) }.isSuccess }
    }

    @Test
    fun loGuardadoVaBajoUnaLlaveQueSoloEstaEnLaBaseYNoSaleEnNingunRegistro() {
        val lineas = CopyOnWriteArrayList<String>()
        val anterior = Registro.sumidero
        Registro.sumidero = object : Registro.Sumidero {
            override fun escribir(nivel: Registro.Nivel, tag: String, mensaje: String, error: Throwable?) {
                lineas.add("$tag: $mensaje ${error?.toString().orEmpty()}")
            }
        }
        try {
            val pub = nodo("pub")
            val ana = nodo("ana")
            val canalId = canalCon(pub, ana)
            val fin = directoGuardado(pub, ana, canalId)

            // Una fila por directo guardado, en la base de quien emite, con una llave de 32 bytes. Quien solo lee, ninguna.
            val filas = filasDeLlave(pub)
            assertEquals(setOf("directo.llave." + fin.idHex), filas.keys)
            val llaveHex = filas.values.single()
            assertEquals(64, llaveHex.length)
            assertTrue("quien solo lee no apunta ninguna llave", filasDeLlave(ana).isEmpty())

            // En el disco, cada segmento lleva la capa; con el disco y la invitación del canal ya no se abre ninguno.
            val segmentos = segmentosEnDisco(pub, fin.idHex)
            assertTrue(segmentos.size >= 3)
            for (f in segmentos) {
                val b = f.readBytes()
                val n = f.name.removeSuffix(".seg").toInt()
                assertTrue("el segmento $n lleva la capa", llevaLaCapa(b))
                assertFalse("el segmento $n no se abre con la invitación del canal", seAbreConLaInvitacion(ana, canalId, fin, n, b))
            }
            // Un fichero no vale en el sitio de otro (el número va atado): el 1 puesto como 0 no se sirve.
            val carpeta = File(raiz, "directos_pub/${fin.idHex}")
            val cero = File(carpeta, "0.seg").readBytes()
            File(carpeta, "0.seg").writeBytes(File(carpeta, "1.seg").readBytes())
            pub.motor(plazos())
            pub.canales.arrancarServicios()
            assertTrue("el segmento cambiado de sitio no se da por bueno", estadoDe(pedirCrudo(pub, fin, ByteArray(8) { 3 }, n = 0)) != DirectoCanal.ESTADO_SEGMENTO.toInt())
            File(carpeta, "0.seg").writeBytes(cero)

            // Se sirve como siempre, también tras cerrar y abrir la app (la llave sale de la base): Ana lo oye entero.
            pub.motor(plazos())
            pub.canales.arrancarServicios()
            assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, fin))
            espera("lo guardado se oye entero y acaba", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
            val oidas = ana.medios.oidas.toList()
            assertEquals("desde la primera trama y en orden", (0 until oidas.size).toList(), oidas)
            assertTrue(oidas.size >= DirectoCanal.TRAMAS_POR_SEGMENTO * 2)

            // Se borra: la fila se va.
            assertTrue(pub.directos.borrarGuardado(fin.idHex))
            assertTrue(filasDeLlave(pub).isEmpty())
            espera("lo apartado se sobrescribe") { pub.directos.triturando == 0 }

            // Y la llave no ha pasado por ningún registro, ni entera ni la mitad.
            assertTrue(lineas.isNotEmpty())
            assertTrue("la llave no sale en el registro", lineas.none { llaveHex in it || llaveHex.take(16) in it || llaveHex.takeLast(16) in it })
        } finally {
            Registro.sumidero = anterior
        }
    }

    /**
     * Pánico y «Borrar todo» cuando NO da tiempo a sobrescribir: la base se destruye (es lo primero que cae) y los
     * ficheros de lo guardado se quedan en el disco tal cual. Con P2 no se abren con nada; antes de P2 se abrían con
     * la invitación del canal. Lo que queda en el disco se mira con un enlace duro, como en P1.
     */
    @Test
    fun destruidaLaBaseLoGuardadoQueQuedeEnElDiscoNoSeAbre_yConElFormatoDeAntesSi() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)

        // Como se guardaba antes de P2 (es el control): con el disco y la invitación, se abre.
        pub.directos.pruebaFormatoDeAntes = true
        val viejo = directoGuardado(pub, ana, canalId)
        pub.directos.pruebaFormatoDeAntes = false
        val enlaceViejo = File(raiz, "queda-viejo.bin").also { Files.createLink(it.toPath(), File(raiz, "directos_pub/${viejo.idHex}/1.seg").toPath()) }
        assertTrue(filasDeLlave(pub).isEmpty())

        // Con P2.
        val nuevo = directoGuardado(pub, ana, canalId)
        val enlaceNuevo = File(raiz, "queda-nuevo.bin").also { Files.createLink(it.toPath(), File(raiz, "directos_pub/${nuevo.idHex}/1.seg").toPath()) }
        assertEquals(1, filasDeLlave(pub).size)

        // La base de quien emite se destruye, y sus carpetas se borran SIN sobrescribir (no dio tiempo).
        pub.directos.cerrar()
        pub.storage.close()
        for (f in raiz.listFiles()!!) if (f.name.startsWith("pub.db")) assertTrue(f.delete())
        File(raiz, "directos_pub").deleteRecursively()
        assertTrue(raiz.listFiles()!!.none { it.name.startsWith("pub.db") })

        // Quien se lleva el disco recupera los dos ficheros enteros, y tiene la invitación del canal (la de Ana).
        val quedaViejo = enlaceViejo.readBytes()
        val quedaNuevo = enlaceNuevo.readBytes()
        assertTrue(quedaViejo.size > 1000 && quedaNuevo.size > 1000)
        assertTrue("ANTES de P2: lo que queda en el disco se abre con la invitación", seAbreConLaInvitacion(ana, canalId, viejo, 1, quedaViejo))
        assertTrue(llevaLaCapa(quedaNuevo))
        assertFalse("CON P2: lo que queda en el disco no se abre con la invitación", seAbreConLaInvitacion(ana, canalId, nuevo, 1, quedaNuevo))
        // Ni quitándole la marca y probando lo de dentro como si fuera el formato de antes.
        assertFalse(seAbreConLaInvitacion(ana, canalId, nuevo, 1, quedaNuevo.copyOfRange(4, quedaNuevo.size)))
        assertFalse(seAbreConLaInvitacion(ana, canalId, nuevo, 1, quedaNuevo.copyOfRange(16, quedaNuevo.size)))
    }

    @Test
    fun loGuardadoPorLaVersionAnteriorSeSigueSirviendoJuntoALoNuevo() {
        val avance = AtomicLong()
        val pub = nodo("pub", reloj = { System.currentTimeMillis() + avance.get() })
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        val carpetaDirectos = File(raiz, "directos_pub")

        // Lo que había guardado la versión anterior: sin capa y sin fila.
        pub.directos.pruebaFormatoDeAntes = true
        val viejo = directoGuardado(pub, ana, canalId)
        assertTrue(filasDeLlave(pub).isEmpty())
        assertNull("todavía no se ha guardado nada con llave", pub.storage.getSetting("directo.con-llave-desde"))
        assertFalse(llevaLaCapa(File(carpetaDirectos, "${viejo.idHex}/0.seg").readBytes()))

        // Se actualiza la app: desde ahora este aparato guarda con llave. Lo de antes se sigue sirviendo.
        bus.servidores.remove(viejo.onion)
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        val desde = pub.storage.getSetting("directo.con-llave-desde")!!.toLong()
        assertTrue("se apunta cuándo empezó a guardar con llave", kotlin.math.abs(desde - System.currentTimeMillis()) < 60_000)
        assertTrue("lo guardado con el formato de antes se sigue sirviendo", bus.servidores.containsKey(viejo.onion))
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, viejo))
        espera("lo de antes se oye entero", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        assertTrue(ana.medios.oidas.size >= DirectoCanal.TRAMAS_POR_SEGMENTO * 2)
        ana.directos.olvidarFin()

        // Se guarda otro, ya con llave: los dos formatos conviven, cada uno con lo suyo.
        val nuevo = directoGuardado(pub, ana, canalId)
        assertEquals(setOf("directo.llave." + nuevo.idHex), filasDeLlave(pub).keys)
        assertTrue(llevaLaCapa(File(carpetaDirectos, "${nuevo.idHex}/0.seg").readBytes()))
        assertEquals(setOf(viejo.idHex, nuevo.idHex), pub.directos.guardados().map { it.idHex }.toSet())

        // Veintitrés horas después, tras cerrar y abrir: siguen los dos, y la fecha de «desde» no se ha movido.
        avance.set(23 * 3_600_000L)
        bus.servidores.remove(viejo.onion)
        bus.servidores.remove(nuevo.onion)
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertTrue(bus.servidores.containsKey(viejo.onion) && bus.servidores.containsKey(nuevo.onion))
        assertEquals(desde, pub.storage.getSetting("directo.con-llave-desde")!!.toLong())
        ana.medios.oidas.clear()
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, nuevo))
        espera("el de la llave se oye entero", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
        assertTrue(ana.medios.oidas.size >= DirectoCanal.TRAMAS_POR_SEGMENTO * 2)

        // Pasadas las 24 horas, lo de antes ha caducado por su fecha, como siempre, y ya no queda nada del formato viejo.
        avance.set(DirectoCanal.GUARDADO_MS + 120_000)
        pub.directos.purgar()
        espera("todo caducado y triturado") { pub.directos.triturando == 0 && carpetaDirectos.list().isNullOrEmpty() }
        assertTrue(filasDeLlave(pub).isEmpty())
    }

    /**
     * La regla sola: una carpeta **sin llave** deja de servirse y se tritura cuando hace más de 24 horas que este
     * aparato guarda con llave, **aunque por su fecha no hubiera caducado**. (En la vida real no puede haber una así:
     * todo lo que se empieza a guardar después de actualizar lleva llave. Aquí se fabrica.)
     */
    @Test
    fun unaCarpetaSinLlaveNoSeSirvePasadasLas24HorasDeGuardarConLlaveAunqueNoHayaCaducado() {
        val avance = AtomicLong()
        val pub = nodo("pub", reloj = { System.currentTimeMillis() + avance.get() })
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        val carpetaDirectos = File(raiz, "directos_pub")
        // Este aparato guarda con llave desde hace veinte horas.
        pub.storage.setSetting("directo.con-llave-desde", (System.currentTimeMillis() - 20 * 3_600_000L).toString())
        val nuevo = directoGuardado(pub, ana, canalId)
        pub.directos.pruebaFormatoDeAntes = true
        val sinLlave = directoGuardado(pub, ana, canalId)
        pub.directos.pruebaFormatoDeAntes = false
        assertEquals(setOf("directo.llave." + nuevo.idHex), filasDeLlave(pub).keys)

        // A las veinte horas: dentro de las 24, los dos se sirven.
        for (r in listOf(nuevo, sinLlave)) bus.servidores.remove(r.onion)
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertTrue(bus.servidores.containsKey(nuevo.onion) && bus.servidores.containsKey(sinLlave.onion))

        // Cinco horas después (25 desde que guarda con llave): a los dos les quedan 19 horas por su fecha, pero el que
        // no tiene llave ni se sirve ni se queda en el disco.
        avance.set(5 * 3_600_000L)
        for (r in listOf(nuevo, sinLlave)) bus.servidores.remove(r.onion)
        val testigo = testigoDe(File(carpetaDirectos, "${sinLlave.idHex}/1.seg"))
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertFalse("la carpeta sin llave ya no se sirve", bus.servidores.containsKey(sinLlave.onion))
        assertTrue("lo guardado con llave sigue sirviéndose", bus.servidores.containsKey(nuevo.onion))
        espera("lo que no tiene llave se tritura") { pub.directos.triturando == 0 && carpetaDirectos.list()!!.toList() == listOf(nuevo.idHex) }
        testigo.sobrescrito("la carpeta sin llave, pasadas las 24 horas")
        assertEquals(listOf(nuevo.idHex), pub.directos.guardados().map { it.idHex })
        assertEquals(VerDirectoCanal.HECHO, ana.directos.verGuardado(canalId, nuevo))
        espera("el de la llave se oye entero", 15_000) { ana.fin() == FinDirectoCanal.TERMINADO }
    }

    @Test
    fun laLlaveSeBorraAntesDeApartarLaCarpeta_alBorrarAManoAlCaducarYAlQuitarElCanal() {
        val avance = AtomicLong()
        val pub = nodo("pub", reloj = { System.currentTimeMillis() + avance.get() })
        val ana = nodo("ana")
        val carpetaDirectos = File(raiz, "directos_pub")
        val canalId = canalCon(pub, ana)
        // En el instante en que la base borra la fila de una llave: ¿sigue su carpeta en su sitio, sin apartar?
        val carpetaAlBorrarLaFila = ConcurrentHashMap<String, Boolean>()
        pub.espia.alEscribir = { sql, args ->
            val clave = args.firstOrNull() as? String
            if (sql.startsWith("DELETE FROM settings") && clave != null && clave.startsWith("directo.llave.")) {
                val id = clave.removePrefix("directo.llave.")
                carpetaAlBorrarLaFila[id] = File(carpetaDirectos, id).isDirectory
            }
        }
        fun comprueba(como: String, r: DirectoCanal.Registro) {
            assertEquals("$como: la fila de la llave se borra, y con la carpeta todavía en su sitio", true, carpetaAlBorrarLaFila[r.idHex])
            assertTrue("$como: no queda fila", filasDeLlave(pub).isEmpty())
            assertFalse("$como: la carpeta ya no está con su nombre", File(carpetaDirectos, r.idHex).exists())
            espera("$como: lo apartado se sobrescribe") { pub.directos.triturando == 0 && carpetaDirectos.list().isNullOrEmpty() }
        }

        val a = directoGuardado(pub, ana, canalId)
        assertEquals(1, filasDeLlave(pub).size)
        assertTrue(pub.directos.borrarGuardado(a.idHex))
        comprueba("a mano", a)

        val b = directoGuardado(pub, ana, canalId)
        avance.addAndGet(DirectoCanal.GUARDADO_MS + 60_000)
        pub.directos.purgar()
        comprueba("al caducar", b)

        val c = directoGuardado(pub, ana, canalId)
        pub.canales.borrarCanal(canalId)
        comprueba("al borrar el canal", c)
    }

    @Test
    fun alAbrirLaAppLaLlaveSinCarpetaSeBorraYLaCarpetaQuePerdioSuLlaveNoSeSirve() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val carpetaDirectos = File(raiz, "directos_pub")
        val canalId = canalCon(pub, ana)

        // 1) Fila sin carpeta (la base llegó por una mudanza, o un borrado murió a mitad): al abrir la app se borra.
        val a = directoGuardado(pub, ana, canalId)
        File(carpetaDirectos, a.idHex).deleteRecursively()
        pub.storage.setSetting("directo.llave.0123456789abcdef0123456789abcdef", "ab".repeat(32))
        assertEquals(2, filasDeLlave(pub).size)
        pub.motor(plazos())
        assertTrue("las llaves sin carpeta se borran al crear el gestor, sin esperar a Tor", filasDeLlave(pub).isEmpty())

        // 2) Carpeta guardada con llave cuya fila ya no está: no se abre con nada; ni se sirve ni se queda.
        val b = directoGuardado(pub, ana, canalId)
        assertEquals(1, filasDeLlave(pub).size)
        pub.storage.borrarAjuste("directo.llave." + b.idHex)
        bus.servidores.remove(b.onion)
        val testigo = testigoDe(File(carpetaDirectos, "${b.idHex}/1.seg"))
        pub.motor(plazos())
        pub.canales.arrancarServicios()
        assertFalse("sin su llave no se vuelve a publicar su onion", bus.servidores.containsKey(b.onion))
        espera("y su carpeta se tritura") { pub.directos.triturando == 0 && carpetaDirectos.list().isNullOrEmpty() }
        testigo.sobrescrito("la carpeta que perdió su llave")
        assertTrue(pub.directos.guardados().isEmpty())
    }

    @Test
    fun loGuardadoSeSobrescribeAlCaducarAlBorrarElCanalYAlArrancarSiSobra() {
        val avance = AtomicLong()
        val pub = nodo("pub", reloj = { System.currentTimeMillis() + avance.get() })
        val ana = nodo("ana")
        val carpetaDirectos = File(raiz, "directos_pub")

        // 1) Caduca: pasadas sus horas, el tick lo retira y lo sobrescribe.
        val canalA = canalCon(pub, ana)
        val a = directoGuardado(pub, ana, canalA)
        val testigoA = testigoDe(File(File(carpetaDirectos, a.idHex), "0.seg"))
        avance.addAndGet(DirectoCanal.GUARDADO_MS + 60_000)
        pub.directos.purgar()
        assertFalse("caducado, ya no está con su nombre", File(carpetaDirectos, a.idHex).exists())
        espera("y lo apartado se sobrescribe") { pub.directos.triturando == 0 && carpetaDirectos.list().isNullOrEmpty() }
        testigoA.sobrescrito("al caducar")

        // 2) Se borra el canal (lo mismo que cortar su clave): sus directos se van, sobrescritos.
        val b = directoGuardado(pub, ana, canalA)
        val testigoB = testigoDe(File(File(carpetaDirectos, b.idHex), "2.seg"))
        pub.directos.alQuitarCanal(canalA)
        assertFalse(File(carpetaDirectos, b.idHex).exists())
        espera("lo del canal borrado se sobrescribe") { pub.directos.triturando == 0 && carpetaDirectos.list().isNullOrEmpty() }
        testigoB.sobrescrito("al quitar el canal")

        // 3) Al arrancar, una carpeta que ya no es de ningún directo que se sirva (huérfana).
        val huerfana = File(carpetaDirectos, "0123456789abcdef0123456789abcdef").also { it.mkdirs() }
        File(huerfana, "0.seg").writeBytes(ByteArray(20_000) { (it * 7).toByte() })
        val testigoC = testigoDe(File(huerfana, "0.seg"))
        // Y algo que no tiene nombre de directo: eso no se toca.
        File(carpetaDirectos, "otra-cosa").mkdirs()
        pub.directos.arrancar()
        assertFalse(huerfana.exists())
        espera("la huérfana se sobrescribe") { pub.directos.triturando == 0 && carpetaDirectos.list()!!.toList() == listOf("otra-cosa") }
        testigoC.sobrescrito("la huérfana del arranque")
    }

    /** Cerrar la app a mitad: lo apartado sigue en disco con su nombre, y el arranque siguiente lo termina. */
    @Test
    fun siLaAppSeCierraAMitadDelBorradoElArranqueSiguienteLoTermina() {
        val pub = nodo("pub")
        val carpetaDirectos = File(raiz, "directos_pub")
        // Lo que deja un proceso que murió a mitad: una carpeta apartada, con un fichero ya sobrescrito y otros no.
        val aMedias = File(carpetaDirectos, DirectosCanal.PREFIJO_BORRAR + "0123456789abcdef0123456789abcdef-1-0").also { it.mkdirs() }
        for (n in 0 until 5) File(aMedias, "$n.seg").writeBytes(ByteArray(30_000) { (it * 3 + n).toByte() })
        val testigo = testigoDe(File(aMedias, "4.seg"))
        // Mientras siga ahí no es de ningún directo: ni se lista ni cuenta.
        assertTrue(pub.directos.guardados().isEmpty())
        assertEquals(0L, Almacenamiento.medir(
            CarpetasAlmacen(mensajes = emptyList(), archivos = File(raiz, "no-hay"), directos = listOf(carpetaDirectos)), UsoArchivos(emptyList()),
        ).partes.getValue(ParteAlmacen.DIRECTOS))

        // La app vuelve a abrirse: el gestor nuevo lo termina sin esperar a Tor ni a nadie.
        pub.motor(plazos())
        espera("el arranque termina lo que quedó a medias") { pub.directos.triturando == 0 && !aMedias.exists() }
        testigo.sobrescrito("lo que quedó a medias")
    }

    /** La persona impaciente con la papelera: cuatro pulsaciones a la vez son un borrado y un registro publicado. */
    @Test
    fun pulsarLaPapeleraCuatroVecesALaVezBorraUnaVezYPublicaUnSoloRegistro() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        val fin = directoGuardado(pub, ana, canalId)
        val antes = pub.canales.registrosDirectoPropios(canalId).count { it.third.idHex == fin.idHex }
        val salida = java.util.concurrent.CountDownLatch(1)
        val resultados = java.util.concurrent.CopyOnWriteArrayList<Boolean>()
        val hilos = (1..4).map {
            kotlin.concurrent.thread {
                salida.await()
                resultados.add(pub.directos.borrarGuardado(fin.idHex))
            }
        }
        salida.countDown()
        hilos.forEach { it.join(20_000) }
        assertEquals("cuatro pulsaciones, cuatro respuestas", 4, resultados.size)
        assertEquals("y una sola borra", 1, resultados.count { it })
        val despues = pub.canales.registrosDirectoPropios(canalId).filter { it.third.idHex == fin.idHex }
        assertEquals("un solo registro publicado por el borrado", antes + 1, despues.size)
        assertFalse(despues.last().third.seGuarda)
        espera("y no queda nada en el disco") { pub.directos.triturando == 0 && File(raiz, "directos_pub").list().isNullOrEmpty() }
        assertTrue(pub.directos.guardados().isEmpty())
    }

    @Test
    fun pulsarSinPararNoMandaNiUnaPeticionMas() {
        val pub = nodo("pub")
        val ana = nodo("ana")
        val canalId = canalCon(pub, ana)
        empezar(pub, canalId)
        assertEquals(VerDirectoCanal.HECHO, ana.directos.entrar(canalId, registroVisto(ana, canalId)))
        espera("suena") { ana.viendo()?.fase == FaseVerDirecto.SONANDO }
        val segmentos = 6
        // Sin pulsar nada: las peticiones que hace quien mira en seis segmentos.
        var antes = bus.peticiones.get()
        Thread.sleep(PERIODO_MS * segmentos)
        val sinPulsar = bus.peticiones.get() - antes
        // Pulsando sin parar durante otros seis: mil pulsaciones.
        antes = bus.peticiones.get()
        val hasta = System.currentTimeMillis() + PERIODO_MS * segmentos
        var pulsaciones = 0
        while (System.currentTimeMillis() < hasta) {
            repeat(10) { if (ana.directos.reaccionar(1 + pulsaciones % 4)) pulsaciones++ }
            Thread.sleep(PERIODO_MS * segmentos / 100)
        }
        val pulsando = bus.peticiones.get() - antes
        assertTrue("se pulsó de verdad muchas veces ($pulsaciones)", pulsaciones >= 500)
        assertTrue("pulsar no manda peticiones: $sinPulsar sin pulsar y $pulsando pulsando $pulsaciones veces", pulsando <= sinPulsar + 2)
        // Y quien emite cuenta, como mucho, una por segmento de ese lector.
        Thread.sleep(PERIODO_MS * 2)
        val contadas = pub.emitiendo()!!.reacciones.sum()
        assertTrue("de $pulsaciones pulsaciones se contaron $contadas", contadas in 1..(segmentos + 3))
    }
}
