package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.transport.TransporteLlamadas
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Dos [GestorLlamadas] de punta a punta (docs/diseno-videollamadas.md §15):
 * señalización por un «ratchet» de mentira, transporte por un bus en memoria
 * con dos caminos, y medios falsos que producen una trama cada 20 ms. Lo que
 * se comprueba es el gestor (estados, clave, cadencia, búfer, colgar), no Tor
 * ni el códec.
 */
class GestorLlamadasJvmTest {

    /** El bus: llamadas publicadas por onion; cada camino une dos colas. */
    private class Bus {
        val siguiente = AtomicLong(1)
        val colas = ConcurrentHashMap<Long, LinkedBlockingQueue<ByteArray>>()
        /** (llamada, camino) → (llamada del otro lado, camino del otro lado) */
        val enlaces = ConcurrentHashMap<Pair<Long, Int>, Pair<Long, Int>>()
        val publicadas = ConcurrentHashMap<String, Long>()
        val caminosDe = ConcurrentHashMap<Long, AtomicInteger>()
        val enviadosPorCamino = ConcurrentHashMap<Pair<Long, Int>, AtomicInteger>()
        val tamanos = CopyOnWriteArrayList<Int>()

        fun nuevaLlamada(): Long {
            val id = siguiente.getAndIncrement()
            colas[id] = LinkedBlockingQueue()
            caminosDe[id] = AtomicInteger(0)
            return id
        }

        fun transporte(): TransporteLlamadas = object : TransporteLlamadas {
            override fun llamadaPublicar(semilla: ByteArray): Pair<Long, String> {
                val id = nuevaLlamada()
                val onion = (1..56).map { "abcdefghijklmnopqrstuvwxyz234567"[(semilla[it % 32].toInt() and 0xff) % 32] }.joinToString("")
                publicadas[onion] = id
                return id to onion
            }

            override fun llamadaConectar(onion: String, caminos: Int): Long? {
                val otro = publicadas[onion] ?: return null
                val id = nuevaLlamada()
                repeat(caminos) {
                    val mio = caminosDe[id]!!.getAndIncrement()
                    val suyo = caminosDe[otro]!!.getAndIncrement()
                    enlaces[id to mio] = otro to suyo
                    enlaces[otro to suyo] = id to mio
                    colas[otro]!!.add(byteArrayOf(1, suyo.toByte()))
                    colas[id]!!.add(byteArrayOf(1, mio.toByte()))
                }
                return id
            }

            override fun llamadaEnviar(llamada: Long, camino: Int, datos: ByteArray): Boolean {
                tamanos.add(datos.size)
                val destinos = if (camino < 0) enlaces.keys.filter { it.first == llamada } else listOf(llamada to camino)
                for (k in destinos) {
                    val (otro, suyo) = enlaces[k] ?: continue
                    enviadosPorCamino.getOrPut(k) { AtomicInteger() }.incrementAndGet()
                    colas[otro]?.add(byteArrayOf(0, suyo.toByte()) + datos)
                }
                return destinos.isNotEmpty()
            }

            override fun llamadaConfirmar(llamada: Long, camino: Int) {}
            override fun llamadaRecibir(llamada: Long, plazoMs: Int): ByteArray? =
                colas[llamada]?.poll(plazoMs.toLong(), TimeUnit.MILLISECONDS)

            override fun llamadaCerrar(llamada: Long) {
                enlaces.keys.filter { it.first == llamada }.forEach { enlaces.remove(it) }
            }
        }
    }

    private class Medios(val telefonoSinAuriculares: Boolean = false) : MediosLlamada {
        @Volatile var vivo = false
        val altavoces = CopyOnWriteArrayList<Boolean>()
        override fun altavoz(si: Boolean) { altavoces.add(si) }
        override fun altavozAlEmpezarVideo() = telefonoSinAuriculares
        val producidas = AtomicInteger()
        val reproducidas = AtomicInteger()
        val nulas = AtomicInteger()

        /**
         * Como la de verdad, el filtro va en local antes de «codificar»: con él puesto, cada trama sale marcada (0xFF,
         * que el contador no da nunca). Y lo que llega del otro: cuántas tramas suyas llegaron distorsionadas.
         */
        @Volatile var distorsionada = false
        val distorsiones = CopyOnWriteArrayList<Boolean>()
        val oidasDistorsionadas = AtomicInteger()
        val oidasNormales = AtomicInteger()
        override fun empezar(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarTrama: () -> ByteArray?) {
            vivo = true
            distorsionada = distorsion
            thread(isDaemon = true) {
                while (vivo) {
                    alTrama(ByteArray(30) { if (distorsionada) 0xFF.toByte() else (producidas.get() and 0x7f).toByte() })
                    producidas.incrementAndGet()
                    val t = sacarTrama()
                    if (t != null) {
                        reproducidas.incrementAndGet()
                        if (t.isNotEmpty() && t[0] == 0xFF.toByte()) oidasDistorsionadas.incrementAndGet() else oidasNormales.incrementAndGet()
                    } else {
                        nulas.incrementAndGet()
                    }
                    Thread.sleep(20)
                }
            }
        }
        override fun silenciar(si: Boolean) {}
        override fun distorsion(si: Boolean) {
            distorsiones.add(si)
            distorsionada = si
        }
        override fun parar() { vivo = false }
    }

    private class Senal(val yo: String) : SenalizacionLlamadas {
        lateinit var otro: GestorLlamadas
        val anotadas = CopyOnWriteArrayList<String>()
        override fun aceptaLlamadas(peerId: String) = true
        override fun enviar(peerId: String, mensaje: LlamadaPayload.Mensaje) {
            // Como el ratchet: por bytes, y en otro hilo.
            val bytes = LlamadaPayload.encode(mensaje)
            thread(isDaemon = true) { otro.alRecibir(yo, LlamadaPayload.decode(bytes)!!) }
        }
        override fun anotar(peerId: String, saliente: Boolean, resultado: String, segundos: Long, conVideo: Boolean) {
            anotadas.add(resultado)
        }
    }

    private fun esperar(ms: Long, que: () -> Boolean): Boolean {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) {
            if (que()) return true
            Thread.sleep(20)
        }
        return que()
    }

    @Test
    fun unaLlamadaEnteraPorDosCaminos() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val (ma, mb) = Medios() to Medios()
        val ana = GestorLlamadas(sa, bus.transporte(), { ma }, caminos = 2)
        val bruno = GestorLlamadas(sb, bus.transporte(), { mb }, caminos = 2)
        sa.otro = bruno
        sb.otro = ana

        assertTrue(ana.llamar("bruno"))
        assertFalse(ana.llamar("bruno"), "una llamada a la vez")
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante }, "suena en Bruno: ${bruno.estado}")
        assertTrue(esperar(3000) { (ana.estado as? EstadoLlamada.Saliente)?.sonando == true }, "Ana sabe que suena")
        bruno.contestar()
        assertTrue(esperar(5000) { ana.estado is EstadoLlamada.EnCurso && bruno.estado is EstadoLlamada.EnCurso },
            "en curso: ${ana.estado} / ${bruno.estado}")

        // La voz llega en los dos sentidos y suena. Se espera a que suene, no
        // un tiempo fijo: con la máquina cargada (la suite entera en marcha)
        // tres segundos dieron 48 tramas en vez de 50.
        assertTrue(esperar(15_000) { ma.reproducidas.get() > 50 }, "Ana oye a Bruno: ${ma.reproducidas.get()}")
        assertTrue(esperar(15_000) { mb.reproducidas.get() > 50 }, "Bruno oye a Ana: ${mb.reproducidas.get()}")
        // Tamaño fijo: todo mensaje de voz mide lo mismo (cabecera 9 + 401 + 16).
        val voz = bus.tamanos.filter { it > 100 }.toSet()
        assertEquals(setOf(9 + GestorLlamadas.TAM_AUDIO + 16), voz, "un solo tamaño de mensaje de voz")
        // Por los dos caminos.
        assertTrue(bus.enviadosPorCamino.keys.map { it.second }.toSet().size >= 2, "salen por dos caminos")
        val e = ana.estado as EstadoLlamada.EnCurso
        assertEquals(2, e.caminos)

        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
        assertFalse(ma.vivo || mb.vivo, "micro y altavoz parados en los dos")
        assertEquals(listOf("hecha"), sa.anotadas)
        assertEquals(listOf("hecha"), sb.anotadas)
    }

    /** Cámara de mentira: 15 fotogramas por segundo, un clave cada 30, y cuenta lo que pinta. */
    private class Video : MediosVideo {
        @Volatile var camara = false
        @Volatile var vivo = true
        val pintados = AtomicInteger()
        val clavesPedidas = AtomicInteger()
        @Volatile private var forzarClave = false
        override fun empezarCamara(alFotograma: (ByteArray, Boolean, Int) -> Unit) {
            camara = true
            thread(isDaemon = true) {
                var n = 0
                while (camara && vivo) {
                    val clave = n % 30 == 0 || forzarClave
                    forzarClave = false
                    alFotograma(ByteArray(if (clave) 6_000 else 900) { n.toByte() }, clave, 90)
                    n++
                    Thread.sleep(66)
                }
            }
        }
        override fun pedirClave() { clavesPedidas.incrementAndGet(); forzarClave = true }
        override fun pararCamara() { camara = false }
        override fun pintar(f: EncuadreVideo.Fotograma) { pintados.incrementAndGet() }
        override fun parar() { vivo = false; camara = false }

        /** Una vez: el descodificador se rehízo y le llegó algo que no es clave. */
        @Volatile var faltaClave = false
        /** Siempre: un descodificador que no consigue el clave (el pedido se perdió, p. ej.). */
        @Volatile var faltaSiempre = false
        override fun necesitaClaveLeida(): Boolean = faltaSiempre || faltaClave.also { if (it) faltaClave = false }
    }

    /** Sin cámara (el simulador de iPhone): `empezarCamara` falla siempre. */
    private class SinCamara : MediosVideo {
        override fun empezarCamara(alFotograma: (ByteArray, Boolean, Int) -> Unit) = error("sin cámara")
        override fun pedirClave() {}
        override fun pararCamara() {}
        override fun pintar(f: EncuadreVideo.Fotograma) {}
        override fun parar() {}
    }

    /**
     * Visto el 08-11 entre un iPhone del simulador y Android: al pulsar «Cámara»
     * en el que no tiene, el otro se quedaba en negro, porque detrás del «apagada»
     * del fallo salía el «encendida» del botón.
     */
    @Test
    fun unaCamaraQueNoArrancaNoDejaAlOtroEsperandoImagen() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val va = Video()
        val ana = GestorLlamadas(sa, bus.transporte(), { Medios() }, caminos = 2, mediosVideo = { va }, videoDisponible = { true })
        val bruno = GestorLlamadas(sb, bus.transporte(), { Medios() }, caminos = 2, mediosVideo = { SinCamara() }, videoDisponible = { true })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno", conVideo = true))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.contestar()
        assertTrue(esperar(5000) { ana.estado is EstadoLlamada.EnCurso && bruno.estado is EstadoLlamada.EnCurso })
        assertTrue(esperar(3000) { (ana.estado as? EstadoLlamada.EnCurso)?.camaraRemota == false })
        // Bruno pulsa «Cámara» una y otra vez: no arranca, y Ana nunca debe creer que sí.
        repeat(3) {
            bruno.camara(true)
            Thread.sleep(400)
            assertEquals(false, (ana.estado as? EstadoLlamada.EnCurso)?.camaraRemota, "Ana espera una imagen que no llegará")
            assertEquals(false, (bruno.estado as? EstadoLlamada.EnCurso)?.camara)
        }
        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
    }

    @Test
    fun unaVideollamadaConTamanoFijoYCamaraQueSeApaga() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val (va, vb) = Video() to Video()
        val ana = GestorLlamadas(sa, bus.transporte(), { Medios() }, caminos = 2, mediosVideo = { va }, videoDisponible = { true })
        val bruno = GestorLlamadas(sb, bus.transporte(), { Medios() }, caminos = 2, mediosVideo = { vb }, videoDisponible = { true })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno", conVideo = true))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.contestar()
        assertTrue(esperar(5000) { (ana.estado as? EstadoLlamada.EnCurso)?.camara == true && bruno.estado is EstadoLlamada.EnCurso })
        assertTrue(esperar(10_000) { va.pintados.get() > 20 && vb.pintados.get() > 20 }, "pintados: ${va.pintados.get()} / ${vb.pintados.get()}")
        // Todo mensaje de vídeo mide lo mismo, sea clave o no (9 de cabecera + 2 200 + 16 de etiqueta).
        val videoTam = 9 + EncuadreVideo.TAM + 16
        assertTrue(bus.tamanos.contains(videoTam))
        assertEquals(setOf(9 + GestorLlamadas.TAM_AUDIO + 16, videoTam), bus.tamanos.filter { it > 100 }.toSet())
        // Bruno apaga su cámara: Ana deja de recibir y se entera por el ratchet.
        bruno.camara(false)
        assertTrue(esperar(3000) { (ana.estado as? EstadoLlamada.EnCurso)?.camaraRemota == false })
        Thread.sleep(500)
        val antes = va.pintados.get()
        Thread.sleep(1500)
        assertEquals(antes, va.pintados.get(), "con la cámara apagada no llega vídeo")
        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
        assertTrue(!va.vivo && !vb.vivo)
    }

    /**
     * Al girar Android, su descodificador se rehace y espera un clave: el periódico tardaba de 1 a más de 12 s por
     * Tor (30-11). Quien no puede descodificar se lo pide al otro, una vez, y como mucho una por segundo.
     */
    @Test
    fun quienSeQuedaSinDescodificadorPideUnClaveUnaVezPorSegundo() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val (va, vb) = Video() to Video()
        val ana = GestorLlamadas(sa, bus.transporte(), { Medios() }, caminos = 2, mediosVideo = { va }, videoDisponible = { true })
        val bruno = GestorLlamadas(sb, bus.transporte(), { Medios() }, caminos = 2, mediosVideo = { vb }, videoDisponible = { true })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno", conVideo = true))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.contestar()
        assertTrue(esperar(10_000) { va.pintados.get() > 20 && vb.pintados.get() > 20 }, "pintados: ${va.pintados.get()} / ${vb.pintados.get()}")
        // En reposo (sin pérdidas en el bus y con los descodificadores llenos) nadie pide claves. Al empezar puede
        // haber una (el receptor la pide si arranca a mitad), por eso se mide desde aquí.
        Thread.sleep(1500)
        val reposo = vb.clavesPedidas.get()
        Thread.sleep(1500)
        assertEquals(reposo, vb.clavesPedidas.get(), "sin nada que pedir, nadie pide")

        // Una vez: Ana se queda sin descodificador; a Bruno le llega una petición y su siguiente fotograma es clave.
        va.faltaClave = true
        assertTrue(esperar(3000) { vb.clavesPedidas.get() == reposo + 1 }, "Bruno recibe la petición: ${vb.clavesPedidas.get() - reposo}")
        Thread.sleep(1500)
        assertEquals(reposo + 1, vb.clavesPedidas.get(), "una sola petición por una sola falta")

        // Siempre (el clave no llega): se insiste, pero no más de una vez por segundo.
        val antes = vb.clavesPedidas.get()
        val t0 = System.currentTimeMillis()
        va.faltaSiempre = true
        Thread.sleep(3500)
        va.faltaSiempre = false
        val segundos = (System.currentTimeMillis() - t0) / 1000.0
        Thread.sleep(500)
        val pedidas = vb.clavesPedidas.get() - antes
        assertTrue(pedidas in 2..(segundos.toInt() + 1), "$pedidas peticiones en $segundos s: se insiste, con tope de 1 por segundo")

        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
    }

    /**
     * 01-12-2026: la voz distorsionada también en la videollamada 1:1 (el botón faltaba en la de vídeo). Se pone y se
     * quita en plena llamada; va a los medios de quien la pone (el filtro está en local, antes del códec) y el otro oye
     * lo distorsionado a partir de ahí, y lo normal al quitarla.
     */
    @Test
    fun laVozDistorsionadaSePoneYSeQuitaEnPlenaVideollamadaYElOtroLaOye() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val (ma, mb) = Medios() to Medios()
        val ana = GestorLlamadas(sa, bus.transporte(), { ma }, caminos = 2, mediosVideo = { Video() }, videoDisponible = { true })
        val bruno = GestorLlamadas(sb, bus.transporte(), { mb }, caminos = 2, mediosVideo = { Video() }, videoDisponible = { true })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno", conVideo = true))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.contestar()
        assertTrue(esperar(5000) { ana.estado is EstadoLlamada.EnCurso && bruno.estado is EstadoLlamada.EnCurso })
        assertTrue(esperar(10_000) { mb.reproducidas.get() > 30 }, "Bruno oye a Ana")
        assertEquals(0, mb.oidasDistorsionadas.get(), "sin ponerla, nada distorsionado")
        // Ana la pone en plena llamada.
        ana.distorsion(true)
        assertEquals(listOf(true), ma.distorsiones)
        assertEquals(true, (ana.estado as? EstadoLlamada.EnCurso)?.distorsion)
        assertTrue(esperar(5000) { mb.oidasDistorsionadas.get() > 25 }, "Bruno la oye distorsionada: ${mb.oidasDistorsionadas.get()}")
        // Y la quita: vuelve lo normal.
        ana.distorsion(false)
        val normalesAntes = mb.oidasNormales.get()
        assertEquals(listOf(true, false), ma.distorsiones)
        assertTrue(esperar(5000) { mb.oidasNormales.get() > normalesAntes + 25 }, "vuelve la voz normal")
        assertEquals(0, mb.distorsiones.size, "a Bruno no se le toca nada")
        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
    }

    /** Visto en dos teléfonos reales el 09-11: la videollamada se oía solo pegada a la oreja. */
    @Test
    fun laVideollamadaEmpiezaEnAltavozSalvoConAuriculares() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val (ma, mb) = Medios(telefonoSinAuriculares = true) to Medios(telefonoSinAuriculares = false)
        val ana = GestorLlamadas(sa, bus.transporte(), { ma }, caminos = 2, mediosVideo = { Video() }, videoDisponible = { true })
        val bruno = GestorLlamadas(sb, bus.transporte(), { mb }, caminos = 2, mediosVideo = { Video() }, videoDisponible = { true })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno", conVideo = true))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.contestar()
        assertTrue(esperar(5000) { (ana.estado as? EstadoLlamada.EnCurso)?.altavoz == true && bruno.estado is EstadoLlamada.EnCurso })
        assertEquals(listOf(true), ma.altavoces.toList())
        assertEquals(false, (bruno.estado as EstadoLlamada.EnCurso).altavoz)
        assertEquals(emptyList(), mb.altavoces.toList())
        // El botón se ve al momento y manda sobre lo automático.
        ana.altavoz(false)
        assertEquals(false, (ana.estado as EstadoLlamada.EnCurso).altavoz)
        assertEquals(listOf(true, false), ma.altavoces.toList())
        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
    }

    @Test
    fun laLlamadaDeVozYLaContestadaSoloConVozSiguenEnElAuricular() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val (ma, mb) = Medios(telefonoSinAuriculares = true) to Medios(telefonoSinAuriculares = true)
        val ana = GestorLlamadas(sa, bus.transporte(), { ma }, caminos = 2, mediosVideo = { Video() }, videoDisponible = { true })
        val bruno = GestorLlamadas(sb, bus.transporte(), { mb }, caminos = 2, mediosVideo = { Video() }, videoDisponible = { true })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno", conVideo = true))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.contestar(conVideo = false)
        assertTrue(esperar(5000) { ana.estado is EstadoLlamada.EnCurso && bruno.estado is EstadoLlamada.EnCurso })
        Thread.sleep(300)
        assertEquals(false, (ana.estado as EstadoLlamada.EnCurso).altavoz)
        assertEquals(false, (bruno.estado as EstadoLlamada.EnCurso).altavoz)
        assertEquals(emptyList(), ma.altavoces.toList() + mb.altavoces.toList())
        ana.colgar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
    }

    /** Visto en dos teléfonos el 09-11: salía «rechazada» cuando el otro solo las tenía apagadas. */
    @Test
    fun quienNoLasTieneActivadasNoSuenaYElOtroVeNoDisponible() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val ana = GestorLlamadas(sa, bus.transporte(), { Medios() }, caminos = 2)
        val bruno = GestorLlamadas(sb, bus.transporte(), { Medios() }, caminos = 2, aceptoLlamadas = { false })
        sa.otro = bruno
        sb.otro = ana
        val visto = CopyOnWriteArrayList<EstadoLlamada>()
        bruno.alCambiar = { visto.add(it) }
        assertTrue(ana.llamar("bruno"))
        assertTrue(esperar(5000) { sa.anotadas.isNotEmpty() })
        assertEquals(listOf("no_disponible"), sa.anotadas.toList())
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre })
        assertTrue(visto.none { it is EstadoLlamada.Entrante }, "no ha sonado")
    }

    /** Lo otro que vio: quien las tenía apagadas sí podía llamar. */
    @Test
    fun quienLasTieneDesactivadasTampocoPuedeLlamar() {
        val bus = Bus()
        val sa = Senal("ana")
        val ana = GestorLlamadas(sa, bus.transporte(), { Medios() }, caminos = 2, aceptoLlamadas = { false })
        assertFalse(ana.llamar("bruno"))
        assertTrue(ana.estado is EstadoLlamada.Libre)
    }

    @Test
    fun rechazarYOcupado() {
        val bus = Bus()
        val (sa, sb) = Senal("ana") to Senal("bruno")
        val ana = GestorLlamadas(sa, bus.transporte(), { Medios() })
        val bruno = GestorLlamadas(sb, bus.transporte(), { Medios() })
        sa.otro = bruno
        sb.otro = ana
        assertTrue(ana.llamar("bruno"))
        assertTrue(esperar(3000) { bruno.estado is EstadoLlamada.Entrante })
        bruno.rechazar()
        assertTrue(esperar(3000) { ana.estado is EstadoLlamada.Libre && bruno.estado is EstadoLlamada.Libre })
        assertEquals(listOf("rechazada"), sa.anotadas)
    }

    @Test
    fun elAudioRaroNoSeAcepta() {
        val g = GestorLlamadas(Senal("x"), Bus().transporte(), { Medios() })
        val bien = g.codificarAudio(7, List(12) { ByteArray(30) { 1 } })
        assertEquals(GestorLlamadas.TAM_AUDIO, bien.size)
        val (seq, tramas) = g.decodificarAudio(bien)!!
        assertEquals(7L, seq)
        assertEquals(12, tramas.size)
        assertEquals(null, g.decodificarAudio(bien.copyOf(bien.size - 1)))
        val r = kotlin.random.Random(1)
        repeat(2000) { g.decodificarAudio(r.nextBytes(GestorLlamadas.TAM_AUDIO)) }
    }
}
