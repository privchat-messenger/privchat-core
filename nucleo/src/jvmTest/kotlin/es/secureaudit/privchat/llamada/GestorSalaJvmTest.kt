package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.protocol.SalaPayload
import es.secureaudit.p2pmsg.transport.TransporteLlamadas
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Varios [GestorSala] de punta a punta (docs/diseno-llamadas-grupo-y-directos.md
 * §5–§6 y §17, fila F2): señalización por un «ratchet» de mentira que pasa
 * los mensajes por bytes y en otro hilo, transporte por un bus en memoria con
 * un onion de sala por persona, y medios falsos cuya «voz» es un número
 * distinto por persona, para saber a quién oye cada uno.
 *
 * Lo que se comprueba es el gestor: quién se enlaza con quién, las claves por
 * enlace, entrar, salir, cruzarse, expulsar, la persona sin sesión, la lista
 * que cambia a mitad, y el enlace mudo. No Tor ni el códec.
 */
class GestorSalaJvmTest {

    private companion object {
        const val GRUPO = "00112233445566778899aabbccddeeff"

        /** Plazos cortos: lo mismo que en producción, sin esperar minutos. */
        val PLAZOS = GestorSala.Plazos(
            pingCadaMs = 300, enlaceMudoMs = 2_000, unirseMs = 4_000, enlaceMs = 3_000, soloMs = 1_500,
            entradaMinimaMs = 200, presentacionCadaMs = 400, graciaEnlazarMs = 600, reintentoEnlazarMs = 1_500,
            repasoMs = 100, sobraMs = 400, asentarPalabraMs = 1_000, asentarCamaraMs = 1_500, retrasoVideoMs = 200,
            cederFinMs = 1_500, preguntarAlRestoMs = 1_000,
        )

        fun id(letra: Char): String = letra.toString().repeat(32)

        /** Letras para hasta diez personas: hexadecimales (el id las repite) y en orden creciente de `peer_id`. */
        const val LETRAS = "123456789a"

        /** Lo que suena en el altavoz de mentira cuando se oye a quienes tienen esos tonos. */
        fun oye(vararg tonos: Int): Int = tonos.sum() * 700
    }

    /** El bus: un onion por publicación; cada camino une dos colas. Sabe de quién es cada extremo. */
    private class Bus {
        val siguiente = AtomicLong(1)
        val colas = ConcurrentHashMap<Long, LinkedBlockingQueue<ByteArray>>()
        val enlaces = ConcurrentHashMap<Pair<Long, Int>, Pair<Long, Int>>()
        val publicadas = ConcurrentHashMap<String, Long>()
        val caminosDe = ConcurrentHashMap<Long, AtomicInteger>()
        val duenoDe = ConcurrentHashMap<Long, String>()

        /** Extremos por los que lo que se manda no llega (el camino sigue vivo): el enlace mudo. */
        val mudos: MutableSet<Pair<Long, Int>> = ConcurrentHashMap.newKeySet()
        val conexiones = CopyOnWriteArrayList<Pair<String, String>>()

        /** Gente sin red: no conecta con nadie ni nadie con ella, y lo que manda no sale. */
        val aislados: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /** Todo lo que pasó por el cable: (de, a, bytes). */
        val cable = CopyOnWriteArrayList<Triple<String, String, ByteArray>>()

        @Volatile
        var grabar = false

        /** Lo que tarda de más lo que sale por cada camino (por Tor, cada camino es un circuito distinto y no tardan lo mismo). */
        @Volatile
        var retrasoDeCamino: (Int) -> Long = { 0L }
        private val planificador = java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "bus-retraso").apply { isDaemon = true } }

        fun nueva(dueno: String): Long {
            val id = siguiente.getAndIncrement()
            colas[id] = LinkedBlockingQueue()
            caminosDe[id] = AtomicInteger(0)
            duenoDe[id] = dueno
            return id
        }

        /** Lo que [de] mande a [a] deja de llegar, con los caminos vivos. */
        fun enmudecer(de: String, a: String) {
            for ((k, v) in enlaces) if (duenoDe[k.first] == de && duenoDe[v.first] == a) mudos.add(k)
        }

        fun transporte(yo: String): TransporteLlamadas = object : TransporteLlamadas {
            override fun llamadaPublicar(semilla: ByteArray): Pair<Long, String> = publicar(semilla)
            override fun salaPublicar(semilla: ByteArray, maxCaminos: Int): Pair<Long, String> = publicar(semilla)

            private fun publicar(semilla: ByteArray): Pair<Long, String> {
                val id = nueva(yo)
                val onion = (0 until 56).map { "abcdefghijklmnopqrstuvwxyz234567"[(semilla[it % 32].toInt() and 0xff) % 32] }.joinToString("")
                publicadas[onion] = id
                return id to onion
            }

            override fun llamadaConectar(onion: String, caminos: Int): Long? {
                val otro = publicadas[onion] ?: return null
                val id = nueva(yo)
                if (yo in aislados || duenoDe[otro] in aislados) return id
                conexiones.add(yo to duenoDe[otro]!!)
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
                val destinos = when {
                    // El vídeo: por un solo camino. En una sala, por el que se le dice (cada par tiene los suyos).
                    camino == TransporteLlamadas.UNO_VIDEO -> enlaces.keys.filter { it.first == llamada }.sortedBy { it.second }.take(1)
                    camino <= TransporteLlamadas.VIDEO_POR_CAMINO -> listOf(llamada to (TransporteLlamadas.VIDEO_POR_CAMINO - camino))
                    camino < 0 -> enlaces.keys.filter { it.first == llamada }
                    else -> listOf(llamada to camino)
                }
                var alguno = false
                for (k in destinos) {
                    val (otro, suyo) = enlaces[k] ?: continue
                    alguno = true
                    if (k in mudos || yo in aislados || duenoDe[otro] in aislados) continue
                    if (grabar) cable.add(Triple(yo, duenoDe[otro]!!, datos.copyOf()))
                    val mensaje = byteArrayOf(0, suyo.toByte()) + datos
                    val retraso = retrasoDeCamino(k.second)
                    if (retraso > 0) planificador.schedule({ colas[otro]?.add(mensaje) }, retraso, TimeUnit.MILLISECONDS) else colas[otro]?.add(mensaje)
                }
                return alguno
            }

            override fun llamadaConfirmar(llamada: Long, camino: Int) {}
            override fun llamadaRecibir(llamada: Long, plazoMs: Int): ByteArray? =
                colas[llamada]?.poll(plazoMs.toLong(), TimeUnit.MILLISECONDS)

            override fun llamadaCerrar(llamada: Long) {
                for (k in enlaces.keys.filter { it.first == llamada }) {
                    val otro = enlaces.remove(k) ?: continue
                    enlaces.remove(otro)
                    mudos.remove(k)
                    mudos.remove(otro)
                    colas[otro.first]?.add(byteArrayOf(2, otro.second.toByte()))
                }
                publicadas.entries.removeIf { it.value == llamada }
            }
        }
    }

    /** Micro y altavoz de mentira: mi «voz» es [tono]; lo que oigo es la suma de los tonos de los demás. */
    private class Medios(val tono: Int) : MediosLlamada {
        @Volatile var vivo = false
        @Volatile var silenciado = false
        @Volatile var ultimoOido = 0

        /** Si este aparato tiene micrófono que abrir (un PC sin él, o un teléfono sin el permiso, no). */
        @Volatile var hayMicro = true

        /**
         * Sin micrófono, como el de verdad del escritorio, arranca igual y manda silencio (tono 0) al mismo ritmo. Con
         * esto a false, el micro «no arranca» (un fallo al abrirlo): entonces se queda escuchando.
         */
        @Volatile var microArranca = true

        /** Cómo se arrancó la última vez: true = micro y altavoz; false = solo altavoz (el micro no se abre). */
        @Volatile var conMicro = false
        @Volatile var arranques = 0
        private val vuelta = AtomicInteger(0)
        val oidos = CopyOnWriteArrayList<Int>()
        override fun empezar(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarTrama: () -> ByteArray?) = error("una sala no usa empezar()")
        override fun empezarMezcla(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarPcm: () -> ShortArray): Boolean {
            if (!microArranca) return false
            arrancar(true, alTrama, sacarPcm)
            return true
        }

        override fun empezarEscucha(sacarPcm: () -> ShortArray): Boolean {
            arrancar(false, {}, sacarPcm)
            return true
        }

        override fun hayMicrofono() = hayMicro

        private fun arrancar(micro: Boolean, alTrama: (ByteArray) -> Unit, sacarPcm: () -> ShortArray) {
            // Cada arranque es otro hilo: el de antes se acaba aunque este empiece antes de que se entere.
            val mia = vuelta.incrementAndGet()
            conMicro = micro
            arranques++
            vivo = true
            thread(isDaemon = true) {
                while (vivo && vuelta.get() == mia) {
                    // Silenciado manda la misma trama, con «tono» cero: el tamaño no cambia.
                    // Quien solo escucha no manda ninguna.
                    if (micro) alTrama(ByteArray(30) { (if (silenciado || !hayMicro) 0 else tono).toByte() })
                    val pcm = sacarPcm()
                    ultimoOido = pcm[0].toInt()
                    oidos.add(ultimoOido)
                    Thread.sleep(20)
                }
            }
        }

        override fun descodificador() = object : DescodificadorVoz {
            override fun descodificar(trama: ByteArray?): ShortArray =
                ShortArray(MezclaSala.MUESTRAS) { ((trama?.get(0)?.toInt() ?: 0) * 700).toShort() }
        }

        override fun silenciar(si: Boolean) { silenciado = si }
        override fun distorsion(si: Boolean) {}
        override fun parar() {
            vivo = false
            vuelta.incrementAndGet()
        }
    }

    /**
     * Cámara y pantallas de mentira. Mi «imagen» son fotogramas llenos de [marca], a 15 por segundo y
     * con un clave cada dos segundos; lo que pinto se cuenta por persona. [maxDescodificadores]: los
     * que este aparato puede abrir a la vez (un teléfono justo de `MediaCodec`).
     */
    private class Video(val marca: Int, val maxDescodificadores: Int = 99, val claveCada: Int = 30) : MediosVideoSala {
        @Volatile var camaraViva = false
        @Volatile var sinCamara = false

        // Compartir pantalla (bloque 6): fotogramas con la marca + 64, y claves más grandes que la cola del emisor.
        @Volatile var pantallaViva = false
        @Volatile var sinPantalla = false
        val arranquesPantalla = AtomicInteger(0)
        val emitidosPantalla = AtomicInteger(0)

        /** Las veces que la pantalla tenía un fotograma que dar y esperó a que el anterior saliera entero. */
        val esperasPantalla = AtomicInteger(0)

        /** Lo que pinto de la pantalla de cada uno (su segundo flujo, opción B), y la marca de la última. */
        val pintadosPantalla = ConcurrentHashMap<String, AtomicInteger>()
        val marcaPantallaDe = ConcurrentHashMap<String, Int>()
        @Volatile private var forzarClavePantalla = false
        private val vueltaPantalla = AtomicInteger(0)
        @Volatile private var forzarClave = false
        val arranquesCamara = AtomicInteger(0)
        val clavesPedidas = AtomicInteger(0)
        val emitidos = AtomicInteger(0)
        private val vuelta = AtomicInteger(0)

        /** Fotogramas pintados de cada uno, y la marca del último. */
        val pintados = ConcurrentHashMap<String, AtomicInteger>()
        val marcaDe = ConcurrentHashMap<String, Int>()
        val abiertos: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val rechazados = AtomicInteger(0)

        override fun empezarCamara(alFotograma: (datos: ByteArray, clave: Boolean, giro: Int) -> Unit) {
            check(!sinCamara) { "sin cámara" }
            arranquesCamara.incrementAndGet()
            camaraViva = true
            val mia = vuelta.incrementAndGet()
            thread(isDaemon = true) {
                var n = 0
                while (camaraViva && vuelta.get() == mia) {
                    val clave = n % claveCada == 0 || forzarClave
                    forzarClave = false
                    alFotograma(ByteArray(if (clave) 3_000 else 400) { marca.toByte() }, clave, 0)
                    emitidos.incrementAndGet()
                    n++
                    Thread.sleep(66)
                }
            }
        }

        override fun pedirClave() {
            clavesPedidas.incrementAndGet()
            forzarClave = true
        }

        override fun pararCamara() {
            camaraViva = false
            vuelta.incrementAndGet()
        }

        override fun empezarPantalla(fuente: FuentePantalla, listo: () -> Boolean, alFotograma: (datos: ByteArray, clave: Boolean, giro: Int) -> Unit) {
            check(!sinPantalla) { "sin pantalla" }
            arranquesPantalla.incrementAndGet()
            pantallaViva = true
            val mia = vueltaPantalla.incrementAndGet()
            thread(isDaemon = true) {
                var n = 0
                while (pantallaViva && vueltaPantalla.get() == mia) {
                    // Como la de verdad: no se captura otro hasta que lo anterior ha salido entero.
                    if (!listo()) {
                        esperasPantalla.incrementAndGet()
                        Thread.sleep(20)
                        continue
                    }
                    val clave = n == 0 || forzarClavePantalla
                    forzarClavePantalla = false
                    alFotograma(ByteArray(if (clave) 60_000 else 900) { (marca + 64).toByte() }, clave, 0)
                    emitidosPantalla.incrementAndGet()
                    n++
                    Thread.sleep(100)
                }
            }
        }

        override fun pararPantalla() {
            pantallaViva = false
            vueltaPantalla.incrementAndGet()
        }

        override fun pedirClavePantalla() {
            clavesPantallaPedidas.incrementAndGet()
            forzarClavePantalla = true
        }

        /** La pantalla de alguien cambia de sitio (Android, final-10): su descodificador se rehace y espera un clave. */
        val pantallasRehechas: MutableSet<String> = ConcurrentHashMap.newKeySet()
        private val faltaClavePantalla: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val clavesPantallaPedidas = AtomicInteger(0)

        fun rehacerPantalla(peerId: String) {
            pantallasRehechas.add(peerId)
        }

        override fun necesitaClavePantallaLeida(peerId: String): Boolean = faltaClavePantalla.remove(peerId)

        /** La pantalla de alguien: su propio descodificador, que cuenta con los de las cámaras para el tope del aparato. */
        override fun pintarPantalla(peerId: String, f: EncuadreVideo.Fotograma): Boolean {
            if (peerId in pantallasRehechas) {
                if (!f.clave) {
                    faltaClavePantalla.add(peerId)
                    return true
                }
                pantallasRehechas.remove(peerId)
            }
            val k = "pantalla:$peerId"
            if (k !in abiertos) {
                if (abiertos.size >= maxDescodificadores) {
                    rechazados.incrementAndGet()
                    return false
                }
                abiertos.add(k)
            }
            marcaPantallaDe[peerId] = f.datos[0].toInt()
            pintadosPantalla.getOrPut(peerId) { AtomicInteger(0) }.incrementAndGet()
            return true
        }

        override fun soltarPantalla(peerId: String) {
            abiertos.remove("pantalla:$peerId")
        }

        fun dePantalla(peerId: String): Int = pintadosPantalla[peerId]?.get() ?: 0

        /**
         * Girar el teléfono (02-12): el descodificador de [peerId] se rehace y, como el de Android, solo arranca con un
         * clave; lo que no lo es se tira y deja la marca que lee el gestor. Con [ignorarClaves], ni los claves valen.
         */
        val rehechos: MutableSet<String> = ConcurrentHashMap.newKeySet()
        private val faltaClave: MutableSet<String> = ConcurrentHashMap.newKeySet()
        @Volatile var ignorarClaves = false

        fun rehacer(peerId: String) {
            rehechos.add(peerId)
        }

        override fun necesitaClaveLeida(peerId: String): Boolean = faltaClave.remove(peerId)

        override fun pintar(peerId: String, f: EncuadreVideo.Fotograma): Boolean {
            if (peerId in rehechos) {
                if (!f.clave || ignorarClaves) {
                    faltaClave.add(peerId)
                    return true
                }
                rehechos.remove(peerId)
            }
            if (peerId !in abiertos) {
                if (abiertos.size >= maxDescodificadores) {
                    rechazados.incrementAndGet()
                    return false
                }
                abiertos.add(peerId)
            }
            marcaDe[peerId] = f.datos[0].toInt()
            pintados.getOrPut(peerId) { AtomicInteger(0) }.incrementAndGet()
            return true
        }

        override fun soltar(peerId: String) {
            abiertos.remove(peerId)
        }

        override fun parar() {
            pararCamara()
            pararPantalla()
            abiertos.clear()
        }

        fun de(peerId: String): Int = pintados[peerId]?.get() ?: 0
    }

    /** El grupo y los ratchets de mentira. */
    private class Red {
        val gestores = ConcurrentHashMap<String, GestorSala>()
        val miembros: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val moderadores: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val soloLectura: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val sinActivar: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val sinPermisoDeEmpezar: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /** Pares SIN sesión 1:1 (el resto la tiene). */
        val sinSesion: MutableSet<Set<String>> = ConcurrentHashMap.newKeySet()

        /**
         * El par **a medias** (O212): (quién, con quién) no tiene sesión, aunque el otro sí la tenga con él.
         * Es como queda un par presentado por el grupo cuando el saludo de quien inicia no ha llegado todavía:
         * el primer mensaje que le llegue del otro trae el saludo, y con él la sesión.
         */
        val sinSesionCon: MutableSet<Pair<String, String>> = ConcurrentHashMap.newKeySet()

        /** (de, a): lo que `de` le mande a `a` por el ratchet se queda en cola hasta [soltar] (por Tor: su onion no le contesta durante minutos). */
        val retenidos: MutableSet<Pair<String, String>> = ConcurrentHashMap.newKeySet()
        private val enCola = ConcurrentHashMap<Pair<String, String>, CopyOnWriteArrayList<ByteArray>>()

        private fun entregar(de: String, a: String, bytes: ByteArray) {
            // Con el primer sobre llega el saludo: quien no tenía sesión con él, ya la tiene.
            sinSesionCon.remove(a to de)
            gestores[a]?.alRecibir(de, SalaPayload.decode(bytes)!!)
        }

        /** Por fin entra lo que `de` le mandó a `a`: todo lo retenido, en orden. */
        fun soltar(de: String, a: String) {
            retenidos.remove(de to a)
            val cola = enCola.remove(de to a) ?: return
            thread(isDaemon = true) { for (b in cola) entregar(de, a, b) }
        }

        /** Pares que NO tienen las llamadas activadas en los dos lados de su chat (el resto las tiene). */
        val sinLlamadas: MutableSet<Set<String>> = ConcurrentHashMap.newKeySet()

        /** Los avisos de directo para contactos: (de, a, acción). */
        val avisosDirecto = CopyOnWriteArrayList<Triple<String, String, Int>>()
        val anuncios = CopyOnWriteArrayList<Pair<String, Int>>()
        val marcasAnuncio = CopyOnWriteArrayList<Int>()
        val presentaciones = CopyOnWriteArrayList<Triple<String, String, String?>>()
        val enviados = CopyOnWriteArrayList<Triple<String, String, SalaPayload.Mensaje>>()

        /** Gente sin red: lo que mandan o se les manda por el ratchet se queda en cola. */
        val sinRed: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /** Lo que tarda en llegar cada mensaje del ratchet. Por Tor son segundos; aquí, cero salvo que la prueba lo pida. */
        @Volatile
        var retrasoMs = 0L

        /** Las tarjetas que cada uno tiene cerradas: (quién, sala). Las cierra un `TERMINA` del grupo (que tarda lo que el ratchet) o el propio gestor. */
        val tarjetasCerradas: MutableSet<Pair<String, String>> = ConcurrentHashMap.newKeySet()

        /** Las que cerró el gestor por su cuenta, sin anuncio: (quién, sala). */
        val cerradasSinAnuncio = CopyOnWriteArrayList<Pair<String, String>>()

        fun senal(yo: String) = object : SenalizacionSala {
            override val miPeerId = yo
            override fun enviar(peerId: String, mensaje: SalaPayload.Mensaje): Boolean {
                if (setOf(yo, peerId) in sinSesion || (yo to peerId) in sinSesionCon) return false
                enviados.add(Triple(yo, peerId, mensaje))
                if (yo in sinRed || peerId in sinRed) return true
                // Como el ratchet: por bytes, y en otro hilo.
                val bytes = SalaPayload.encode(mensaje)
                if ((yo to peerId) in retenidos) {
                    enCola.getOrPut(yo to peerId) { CopyOnWriteArrayList() }.add(bytes)
                    return true
                }
                val retraso = retrasoMs
                thread(isDaemon = true) {
                    if (retraso > 0) Thread.sleep(retraso)
                    entregar(yo, peerId, bytes)
                }
                return true
            }

            override fun haySesion(peerId: String) = setOf(yo, peerId) !in sinSesion && (yo to peerId) !in sinSesionCon
            override fun miembros(groupId: String) = miembros.filter { it != yo }
            override fun puedeHablar(groupId: String, peerId: String) = groupId == GRUPO && peerId in miembros && peerId !in soloLectura
            override fun sigoEnElGrupo(groupId: String) = yo in miembros
            override fun puedeEmpezar(groupId: String) = yo !in sinPermisoDeEmpezar
            override fun puedeModerar(groupId: String, peerId: String) = peerId in moderadores
            override fun activadasEn(groupId: String) = yo !in sinActivar
            override fun grupoDe(huella: ByteArray) = GRUPO.takeIf { SalaPayload.huellaGrupo(GRUPO).contentEquals(huella) }
            override fun anunciar(groupId: String, idSala: ByteArray, accion: Int, marcas: Int) {
                marcasAnuncio.add(marcas)
                anuncios.add(yo to accion)
                if (accion == Grupo.SALA_TERMINA) {
                    // Como el motor: mi tarjeta se cierra ya, y la de cada miembro cuando le llega el sobre del grupo.
                    val sala = idSala.joinToString("") { "%02x".format(it) }
                    tarjetasCerradas.add(yo to sala)
                    val retraso = retrasoMs
                    thread(isDaemon = true) {
                        if (retraso > 0) Thread.sleep(retraso)
                        for (m in miembros) if (m !in sinRed) tarjetasCerradas.add(m to sala)
                    }
                }
            }

            override fun cerrarTarjeta(groupId: String, idSala: ByteArray) {
                val sala = idSala.joinToString("") { "%02x".format(it) }
                cerradasSinAnuncio.add(yo to sala)
                tarjetasCerradas.add(yo to sala)
            }

            override fun tarjetaCerrada(groupId: String, idSala: ByteArray) = (yo to idSala.joinToString("") { "%02x".format(it) }) in tarjetasCerradas

            override fun llamadasCon(peerId: String) = setOf(yo, peerId) !in sinLlamadas
            override fun avisarDirecto(peerId: String, idSala: ByteArray, accion: Int, marcas: Int): Boolean {
                if (setOf(yo, peerId) in sinSesion) return false
                avisosDirecto.add(Triple(yo, peerId, accion))
                return enviar(peerId, SalaPayload.DirectoAviso(idSala, accion, marcas, System.currentTimeMillis()))
            }
            override fun adelantarPresentacion(groupId: String, peerId: String, estafeta: String?) { presentaciones.add(Triple(yo, peerId, estafeta)) }
            override fun distorsion(groupId: String, presentes: Collection<String>) = false
        }
    }

    /** [video]: su cámara y sus pantallas; null = un aparato sin vídeo (el snap, o una versión anterior a la fase 4). */
    private inner class Persona(val nombre: String, tono: Int, turno: TurnoDeVoz = TurnoDeVoz(), val video: Video? = null) {
        val medios = Medios(tono)
        val estados = CopyOnWriteArrayList<EstadoSala>()
        val eventos = CopyOnWriteArrayList<EventoSala>()
        val gestor = GestorSala(
            red.senal(nombre), bus.transporte(nombre), { medios }, turno, plazos = PLAZOS,
            mediosVideo = { video }, videoDisponible = { video != null },
        ).also { g ->
            g.alCambiar = { estados.add(it) }
            g.alEvento = { eventos.add(it) }
            // El control del arreglo de O213: con PRIVCHAT_O213_CONTROL=1 todos se portan como antes de él, y las pruebas de O213 tienen que salir rojas.
            if (System.getenv("PRIVCHAT_O213_CONTROL") == "1") g.pruebaComoAntesDeO213 = true
            // Y el de O226: con PRIVCHAT_O226_CONTROL=1 «Unirse» no pregunta al resto del grupo, como antes.
            if (System.getenv("PRIVCHAT_O226_CONTROL") == "1") g.pruebaComoAntesDeO226 = true
            red.gestores[nombre] = g
            red.miembros.add(nombre)
        }

        fun activa() = gestor.estado as? EstadoSala.Activa
        fun enCurso(): Set<String> = activa()?.participantes?.filter { it.estado == EstadoEnlace.EN_CURSO }?.map { it.peerId }?.toSet() ?: emptySet()
        fun estadoDe(otro: String) = activa()?.participantes?.firstOrNull { it.peerId == otro }?.estado
        fun fin() = estados.filterIsInstance<EstadoSala.Terminada>().lastOrNull()?.motivo
    }

    private val bus = Bus()
    private val red = Red()
    private val personas = ArrayList<Persona>()

    private fun persona(letra: Char, tono: Int, turno: TurnoDeVoz = TurnoDeVoz()) = Persona(id(letra), tono, turno).also { personas.add(it) }

    /** Alguien con cámara y pantallas: su «imagen» lleva su tono como marca. */
    private fun conVideo(letra: Char, tono: Int, maxDescodificadores: Int = 99, claveCada: Int = 30) =
        Persona(id(letra), tono, video = Video(tono, maxDescodificadores, claveCada)).also { personas.add(it) }

    private fun camaraDe(quien: Persona, visto: Persona) = quien.activa()?.participantes?.firstOrNull { it.peerId == visto.nombre }

    @AfterTest
    fun limpiar() {
        for (p in personas) runCatching { p.gestor.salir() }
    }

    private fun esperar(ms: Long, que: () -> Boolean): Boolean {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) {
            if (que()) return true
            Thread.sleep(20)
        }
        return que()
    }

    private fun idSala(p: Persona) = p.activa()!!.idSala

    /** Ana empieza y los demás se unen preguntándole a ella, de uno en uno. */
    private fun salaDe(vararg gente: Persona) {
        val ana = gente[0]
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.any { it == ana.nombre to Grupo.SALA_EMPIEZA } }, "Ana anuncia la llamada")
        for ((i, p) in gente.withIndex().drop(1)) {
            assertEquals(EntrarSala.HECHO, p.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre)))
            val esperados = gente.take(i + 1).map { it.nombre }.toSet()
            assertTrue(
                esperar(6000) { gente.take(i + 1).all { q -> q.enCurso() == esperados - q.nombre } },
                "tras entrar ${p.nombre.take(2)} todos se ven: " + gente.take(i + 1).joinToString { "${it.nombre.take(2)}→${it.enCurso().map { n -> n.take(2) }}" },
            )
        }
    }

    // ---------------- Entrar, oírse y salir ----------------

    @Test
    fun tresEntranTodosSeOyenYCadaEnlaceTieneSuClave() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        bus.grabar = true
        salaDe(ana, bruno, carla)
        // Quien entra se conecta al onion de quien ya estaba: Bruno al de Ana; Carla al de Ana y al de Bruno.
        assertEquals(
            setOf(bruno.nombre to ana.nombre, carla.nombre to ana.nombre, carla.nombre to bruno.nombre),
            bus.conexiones.toSet(),
        )
        // Cada uno oye la suma de los tonos de los otros dos.
        assertTrue(esperar(4000) { ana.medios.ultimoOido == oye(2, 4) && bruno.medios.ultimoOido == oye(1, 4) && carla.medios.ultimoOido == oye(1, 2) },
            "oídos: ${ana.medios.ultimoOido} ${bruno.medios.ultimoOido} ${carla.medios.ultimoOido}")
        // Y a todos se les ve hablar (la energía se mide aquí, no viaja).
        assertTrue(esperar(2000) { ana.activa()!!.participantes.all { it.hablando } })
        // Con sesión entre todos, «Aún no os oís» no se ha pintado en ningún momento.
        for (p in listOf(ana, bruno, carla)) {
            assertTrue(p.estados.filterIsInstance<EstadoSala.Activa>().none { a -> a.participantes.any { it.estado == EstadoEnlace.SIN_SESION } })
        }
        // El anuncio fue uno, y no hubo timbres.
        assertEquals(listOf(ana.nombre to Grupo.SALA_EMPIEZA), red.anuncios.toList())
        assertTrue(red.enviados.none { it.third is SalaPayload.Timbre })

        // Lo que pasa por el cable: la voz de Ana a Bruno y a Carla es la misma voz
        // y no hay dos mensajes iguales (una clave por enlace); todos miden lo mismo.
        Thread.sleep(600)
        val voz = bus.cable.filter { it.third[0] == GestorSala.AUDIO && it.third.size > 100 }
        assertTrue(voz.size > 20)
        assertEquals(1, voz.map { it.third.size }.toSet().size, "un solo tamaño de mensaje de voz")
        val aBruno = voz.filter { it.first == ana.nombre && it.second == bruno.nombre }.map { it.third.toList() }.toSet()
        val aCarla = voz.filter { it.first == ana.nombre && it.second == carla.nombre }.map { it.third.toList() }.toSet()
        assertTrue(aBruno.isNotEmpty() && aCarla.isNotEmpty())
        assertTrue(aBruno.intersect(aCarla).isEmpty(), "el mismo lote, cifrado distinto para cada enlace")
    }

    @Test
    fun conDosCalladosLosFlujosSonIndistinguibles() {
        // §11.3: en una sala de cinco con dos callados, los cinco flujos son
        // iguales en tamaño y en cadencia. Quién habla no se ve nunca.
        val gente = listOf(persona('a', 1), persona('b', 2), persona('c', 4), persona('d', 8), persona('e', 16))
        salaDe(*gente.toTypedArray())
        gente[1].gestor.silenciar(true)
        gente[3].gestor.silenciar(true)
        Thread.sleep(300)
        bus.cable.clear()
        bus.grabar = true
        Thread.sleep(2400)
        bus.grabar = false
        val voz = bus.cable.filter { it.third[0] == GestorSala.AUDIO && it.third.size > 100 }
        assertEquals(1, voz.map { it.third.size }.toSet().size, "un solo tamaño")
        val porEmisor = gente.associate { p -> p.nombre to voz.count { it.first == p.nombre } }
        // Cada uno manda a cuatro, por dos caminos, un mensaje cada 240 ms: ~80 en 2,4 s.
        for ((quien, n) in porEmisor) assertTrue(n in 60..100, "${quien.take(2)} mandó $n mensajes de voz")
        // Y a los callados no se les oye: Ana oye a Carla y a Eva nada más.
        assertTrue(esperar(2000) { gente[0].medios.ultimoOido == oye(4, 16) }, "Ana oye ${gente[0].medios.ultimoOido}")
    }

    @Test
    fun salirNoTocaElEnlaceDeLosDemasYElUltimoLoAnuncia() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno, carla)
        bruno.gestor.salir()
        assertEquals(FinSala.SALIDA, bruno.fin())
        assertTrue(esperar(3000) { ana.enCurso() == setOf(carla.nombre) && carla.enCurso() == setOf(ana.nombre) })
        assertTrue(ana.eventos.contains(EventoSala.Salio(bruno.nombre)) && carla.eventos.contains(EventoSala.Salio(bruno.nombre)))
        // Ana y Carla se siguen oyendo, y nadie ha dicho que la llamada haya terminado.
        assertTrue(esperar(2000) { ana.medios.ultimoOido == oye(4) && carla.medios.ultimoOido == oye(1) })
        assertTrue(red.anuncios.none { it.second == Grupo.SALA_TERMINA })
        // Sale Carla; Ana se queda sola y al rato se acaba, y es ella quien lo anuncia.
        carla.gestor.salir()
        assertTrue(esperar(5000) { ana.fin() == FinSala.SOLO }, "Ana: ${ana.fin()}")
        assertEquals(listOf(ana.nombre to Grupo.SALA_TERMINA), red.anuncios.filter { it.second == Grupo.SALA_TERMINA })
    }

    @Test
    fun quienSeFueDiceAQuienDejoDentro() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno)
        val sala = idSala(ana)
        ana.gestor.salir()
        assertTrue(esperar(2000) { bruno.enCurso().isEmpty() })
        // Carla pulsa «Unirse» en la tarjeta de Ana, que ya no está: Ana le dice que dentro quedó Bruno.
        assertEquals(EntrarSala.HECHO, carla.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        assertTrue(esperar(6000) { carla.enCurso() == setOf(bruno.nombre) && bruno.enCurso() == setOf(carla.nombre) })
        val no = red.enviados.first { it.first == ana.nombre && it.third is SalaPayload.No }.third as SalaPayload.No
        assertEquals(SalaPayload.MOTIVO_YA_NO_ESTOY, no.motivo)
        assertEquals(listOf(SalaPayload.peerCorto(bruno.nombre)), no.dentro)
    }

    @Test
    fun quienLaEmpezoPuedeVolverASuPropiaLlamada() {
        // Su tarjeta no tiene autor a quien preguntar (fue ella): vuelve por quienes dejó dentro.
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        salaDe(ana, bruno)
        val sala = idSala(ana)
        assertFalse(ana.gestor.puedoVolver(sala), "mientras está dentro no hay nada a lo que volver")
        ana.gestor.salir()
        assertTrue(esperar(2000) { bruno.enCurso().isEmpty() })
        assertTrue(ana.gestor.puedoVolver(sala))
        Thread.sleep(PLAZOS.entradaMinimaMs + 50)
        assertEquals(EntrarSala.HECHO, ana.gestor.unirse(GRUPO, sala, emptyList()))
        assertTrue(esperar(6000) { ana.enCurso() == setOf(bruno.nombre) && bruno.enCurso() == setOf(ana.nombre) })
        // Si se fue la última, no hay a dónde volver: ni se ofrece.
        bruno.gestor.salir()
        assertTrue(esperar(3000) { ana.enCurso().isEmpty() })
        ana.gestor.salir()
        assertFalse(ana.gestor.puedoVolver(sala))
        assertFalse(ana.gestor.puedoVolver("7".repeat(32)))
    }

    @Test
    fun unirseAUnaLlamadaQueYaNoExisteDiceQueHaTerminado() {
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        // Ana nunca estuvo en esa sala: contesta que no está, sin nadie dentro.
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, "5".repeat(32), listOf(ana.nombre)))
        assertTrue(esperar(3000) { bruno.fin() == FinSala.TERMINADA }, "Bruno: ${bruno.fin()}")
        assertTrue(red.anuncios.isEmpty(), "quien no llegó a entrar no anuncia nada")
        // Y si nadie contesta (Ana apagada), lo mismo a los 45 s (aquí, 4).
        red.gestores.remove(ana.nombre)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, "6".repeat(32), listOf(ana.nombre)))
        assertTrue(esperar(7000) { bruno.estados.count { it is EstadoSala.Terminada } == 2 && bruno.fin() == FinSala.TERMINADA })
    }

    // ---------------- Cruzarse ----------------

    @Test
    fun dosQueEntranALaVezAcabanEnlazadosUnaSolaVez() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.isNotEmpty() })
        val sala = idSala(ana)
        // Los dos pulsan «Unirse» a la vez: Ana contesta a cada uno sin el otro dentro.
        bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre))
        carla.gestor.unirse(GRUPO, sala, listOf(ana.nombre))
        assertTrue(
            esperar(8000) { bruno.enCurso() == setOf(ana.nombre, carla.nombre) && carla.enCurso() == setOf(ana.nombre, bruno.nombre) },
            "Bruno ve ${bruno.enCurso().map { it.take(2) }} y Carla ${carla.enCurso().map { it.take(2) }}",
        )
        // Entre Bruno y Carla hay un solo enlace: uno conectó y el otro atendió.
        assertEquals(1, bus.conexiones.count { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) })
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1, 4) && carla.medios.ultimoOido == oye(1, 2) })
    }

    @Test
    fun dosEntradasCruzadasValeLaDelPeerIdMenor() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.isNotEmpty() })
        val sala = idSala(ana)
        // Cada uno pregunta también al otro: sus SALA_ENTRO se cruzan de verdad.
        bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre, carla.nombre))
        carla.gestor.unirse(GRUPO, sala, listOf(ana.nombre, bruno.nombre))
        assertTrue(esperar(8000) { bruno.enCurso() == setOf(ana.nombre, carla.nombre) && carla.enCurso() == setOf(ana.nombre, bruno.nombre) })
        // Vale el de Bruno (peer_id menor): es él quien se conecta al onion de Carla, y no al revés.
        val entreEllos = bus.conexiones.filter { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) }
        assertEquals(listOf(bruno.nombre to carla.nombre), entreEllos)
    }

    // ---------------- Expulsar y la lista que cambia ----------------

    @Test
    fun soloUnModeradorQuitaAAlguienDeLaLlamada() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        red.moderadores.add(ana.nombre)
        salaDe(ana, bruno, carla)
        // Bruno no modera: su «quitar» no hace nada, y un SALA_FUERA suyo se ignora.
        assertFalse(bruno.gestor.quitar(carla.nombre))
        ana.gestor.alRecibir(bruno.nombre, SalaPayload.Fuera(idSala(ana).hexABytes(), SalaPayload.peerCorto(carla.nombre)))
        Thread.sleep(400)
        assertEquals(setOf(bruno.nombre, carla.nombre), ana.enCurso())
        // Ana sí.
        assertTrue(ana.gestor.quitar(carla.nombre))
        assertTrue(esperar(3000) { carla.fin() == FinSala.EXPULSADO }, "Carla: ${carla.fin()}")
        assertTrue(esperar(3000) { ana.enCurso() == setOf(bruno.nombre) && bruno.enCurso() == setOf(ana.nombre) })
        // A quien se echa no anuncia el final de la llamada de los demás.
        assertTrue(red.anuncios.none { it.second == Grupo.SALA_TERMINA })
    }

    @Test
    fun conUnaListaNuevaAMitadQuienYaNoEstaSeQuedaFuera() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno, carla)
        // El admin saca a Carla del grupo: nadie manda SALA_FUERA, manda la lista.
        red.miembros.remove(carla.nombre)
        assertTrue(esperar(3000) { ana.enCurso() == setOf(bruno.nombre) && bruno.enCurso() == setOf(ana.nombre) })
        assertTrue(esperar(3000) { carla.fin() == FinSala.FUERA_DEL_GRUPO }, "Carla: ${carla.fin()}")
        // Y no puede volver: quien no es del grupo recibe un no.
        carla.gestor.alCambiar = { carla.estados.add(it) }
        red.gestores[carla.nombre] = carla.gestor
        val antes = red.enviados.size
        assertEquals(EntrarSala.FUERA_DEL_GRUPO, carla.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre)))
        assertEquals(antes, red.enviados.size)
        // Un SALA_ENTRO suyo a mano (un cliente que no respeta la lista): motivo 2.
        ana.gestor.alRecibir(
            carla.nombre,
            SalaPayload.Entro(idSala(ana).hexABytes(), SalaPayload.huellaGrupo(GRUPO), 1, ByteArray(32) { 1 }, ByteArray(32) { 2 }, "a".repeat(56)),
        )
        assertTrue(esperar(2000) {
            red.enviados.any { it.first == ana.nombre && it.second == carla.nombre && (it.third as? SalaPayload.No)?.motivo == SalaPayload.MOTIVO_NO_ERES_DEL_GRUPO }
        })
    }

    // ---------------- Sin sesión 1:1 ----------------

    @Test
    fun dosSinSesionNoSeOyenSeDiceYLaPresentacionSeAdelanta() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        red.sinSesion.add(setOf(bruno.nombre, carla.nombre))
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.isNotEmpty() })
        val sala = idSala(ana)
        bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre))
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) })
        carla.gestor.unirse(GRUPO, sala, listOf(ana.nombre))
        // Carla oye a Ana; a Bruno lo ve «aún no os oís», y Bruno a ella también.
        assertTrue(esperar(6000) { carla.enCurso() == setOf(ana.nombre) && carla.estadoDe(bruno.nombre) == EstadoEnlace.SIN_SESION })
        assertTrue(esperar(4000) { bruno.estadoDe(carla.nombre) == EstadoEnlace.SIN_SESION }, "Bruno ve a Carla: ${bruno.estadoDe(carla.nombre)}")
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1) }, "Carla solo oye a Ana: ${carla.medios.ultimoOido}")
        // La presentación se empuja desde los dos lados, por Ana, que conoce a los dos; y se repite.
        assertTrue(esperar(3000) {
            red.presentaciones.any { it == Triple(carla.nombre, bruno.nombre, ana.nombre) } &&
                red.presentaciones.any { it == Triple(bruno.nombre, carla.nombre, ana.nombre) }
        }, "presentaciones: ${red.presentaciones.map { Triple(it.first.take(2), it.second.take(2), it.third?.take(2)) }}")
        assertTrue(esperar(3000) { red.presentaciones.count { it.first == carla.nombre } >= 2 }, "la presentación se repite mientras no cuaje")
        // No se ha mandado ningún SALA_* entre ellos: no hay por dónde.
        assertTrue(red.enviados.none { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) })
        // La presentación cuaja: se enlazan solos y se oyen.
        red.sinSesion.clear()
        assertTrue(esperar(8000) { bruno.enCurso() == setOf(ana.nombre, carla.nombre) && carla.enCurso() == setOf(ana.nombre, bruno.nombre) })
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1, 2) && bruno.medios.ultimoOido == oye(1, 4) })
        assertEquals(1, bus.conexiones.count { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) })
    }

    // ---------------- El enlace mudo (O169) ----------------

    @Test
    fun unEnlaceMudoSeDetectaEnLosDosExtremosYSeRehaceSinTocarLosDemas() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno, carla)
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1, 2) })
        val conexionesAntes = bus.conexiones.count { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) }
        ana.estados.clear(); bruno.estados.clear(); carla.estados.clear()
        ana.eventos.clear(); bruno.eventos.clear(); carla.eventos.clear()
        // Lo que Bruno manda a Carla deja de llegar. Los caminos siguen vivos y
        // lo de Carla a Bruno sigue llegando: nadie recibe un «camino caído».
        bus.enmudecer(bruno.nombre, carla.nombre)
        val t0 = System.currentTimeMillis()
        fun vio(p: Persona, otro: String, estado: EstadoEnlace) =
            p.estados.filterIsInstance<EstadoSala.Activa>().any { a -> a.participantes.any { it.peerId == otro && it.estado == estado } }
        // Los DOS lo notan: Carla, porque no le llega nada; Bruno, porque sus PING no vuelven.
        assertTrue(esperar(6000) { vio(carla, bruno.nombre, EstadoEnlace.RECONECTANDO) }, "Carla no lo nota")
        assertTrue(esperar(6000) { vio(bruno, carla.nombre, EstadoEnlace.RECONECTANDO) }, "Bruno no lo nota")
        val tardo = System.currentTimeMillis() - t0
        assertTrue(tardo in 1500..6000, "se notó a los $tardo ms con un plazo de ${PLAZOS.enlaceMudoMs}")
        // Y se rehace: lo rehace quien conectó (Carla), con una conexión nueva.
        assertTrue(esperar(8000) { bruno.enCurso() == setOf(ana.nombre, carla.nombre) && carla.enCurso() == setOf(ana.nombre, bruno.nombre) }, "no se rehízo")
        assertEquals(conexionesAntes + 1, bus.conexiones.count { it == carla.nombre to bruno.nombre })
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1, 2) }, "Carla vuelve a oír a Bruno: ${carla.medios.ultimoOido}")
        // Los demás enlaces no se han movido de «en curso» en ningún momento.
        for (p in listOf(ana, bruno, carla)) {
            for (a in p.estados.filterIsInstance<EstadoSala.Activa>()) {
                for (q in a.participantes) {
                    if (setOf(p.nombre, q.peerId) == setOf(bruno.nombre, carla.nombre)) continue
                    assertEquals(EstadoEnlace.EN_CURSO, q.estado, "el enlace ${p.nombre.take(2)}–${q.peerId.take(2)} se tocó")
                }
            }
        }
        // Nadie «se ha unido» dos veces: reconectar no es entrar.
        assertEquals(0, bruno.eventos.count { it is EventoSala.Entro } + carla.eventos.count { it is EventoSala.Entro })
        assertTrue(bruno.eventos.contains(EventoSala.SinConectar(carla.nombre)) || carla.eventos.contains(EventoSala.SinConectar(bruno.nombre)))
    }

    @Test
    fun quienDesapareceSinDespedirseAcabaSaliendoDeLaLista() {
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        salaDe(ana, bruno)
        // Bruno se queda sin red: ni manda ni recibe, y no se despide.
        bus.aislados.add(bruno.nombre)
        red.sinRed.add(bruno.nombre)
        assertTrue(esperar(25_000) { ana.fin() == FinSala.CORTADA }, "Ana: ${ana.fin()} ${ana.activa()?.participantes}")
        // A quien se le corta todo no le consta que los demás no sigan: no anuncia el final.
        assertTrue(red.anuncios.none { it.second == Grupo.SALA_TERMINA })
    }

    // ---------------- Topes, permisos y la persona impaciente ----------------

    @Test
    fun sinActivarlasNiSeEntraNiSeAceptaANadie() {
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        red.sinActivar.add(bruno.nombre)
        assertEquals(EntrarSala.SIN_ACTIVAR, bruno.gestor.empezar(GRUPO))
        assertEquals(EstadoSala.Libre, bruno.gestor.estado)
        // Quien no las tiene activadas contesta a un SALA_ENTRO con el motivo 3 y no abre nada.
        bruno.gestor.alRecibir(
            ana.nombre,
            SalaPayload.Entro(ByteArray(16) { 7 }, SalaPayload.huellaGrupo(GRUPO), 1, ByteArray(32) { 1 }, ByteArray(32) { 2 }, "a".repeat(56)),
        )
        assertTrue(esperar(2000) { red.enviados.any { (it.third as? SalaPayload.No)?.motivo == SalaPayload.MOTIVO_SIN_ACTIVAR } })
        // Y en solo lectura no se entra a hablar.
        red.sinActivar.clear()
        red.soloLectura.add(bruno.nombre)
        assertEquals(EntrarSala.SOLO_LECTURA, bruno.gestor.empezar(GRUPO))
        // Con el permiso de llamadas cerrado, Ana no empieza (ni anuncia nada); unirse sí puede.
        red.sinPermisoDeEmpezar.add(ana.nombre)
        assertEquals(EntrarSala.SIN_PERMISO, ana.gestor.empezar(GRUPO))
        assertTrue(red.anuncios.isEmpty())
        assertEquals(EstadoSala.Libre, ana.gestor.estado)
        val carla = persona('c', 4)
        assertEquals(EntrarSala.HECHO, carla.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.isNotEmpty() })
        assertEquals(EntrarSala.HECHO, ana.gestor.unirse(GRUPO, idSala(carla), listOf(carla.nombre)))
        assertTrue(esperar(5000) { ana.enCurso() == setOf(carla.nombre) })
        // Y a quien pasan a solo lectura a mitad no se le acaba la llamada: pasa a escuchar (§6.1), y se le dice.
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1) && ana.medios.ultimoOido == oye(4) })
        red.soloLectura.add(ana.nombre)
        assertTrue(esperar(3000) { ana.activa()?.hablo == false && ana.eventos.contains(EventoSala.SoloLectura) }, "Ana: ${ana.activa()}")
        assertTrue(esperar(3000) { !ana.medios.conMicro && carla.medios.ultimoOido == 0 && ana.medios.ultimoOido == oye(4) },
            "oyen ${ana.medios.ultimoOido} ${carla.medios.ultimoOido}")
        assertEquals(setOf(ana.nombre), carla.enCurso())
        assertEquals(false, carla.activa()!!.participantes.single().hablante)
        assertEquals(null, ana.fin())
        assertEquals(false, ana.activa()!!.puedoPedirPalabra)
        // Vuelve a poder hablar: no se le abre el micro solo; lo pide.
        red.soloLectura.remove(ana.nombre)
        assertTrue(esperar(3000) { ana.activa()!!.puedoPedirPalabra })
        assertFalse(ana.medios.conMicro)
        assertEquals(PedirPalabra.HABLANDO, ana.gestor.pedirPalabra())
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1) })
    }

    @Test
    fun laPersonaImpacientePulsaCuatroVecesYSaleYVuelveAMitad() {
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        // «Empezar» cuatro veces: una llamada, un anuncio.
        val r = (1..4).map { ana.gestor.empezar(GRUPO) }
        assertEquals(listOf(EntrarSala.HECHO, EntrarSala.EN_OTRA_LLAMADA, EntrarSala.EN_OTRA_LLAMADA, EntrarSala.EN_OTRA_LLAMADA), r)
        assertTrue(esperar(3000) { red.anuncios.isNotEmpty() })
        Thread.sleep(300)
        assertEquals(1, red.anuncios.size)
        val sala = idSala(ana)
        // «Unirse» cuatro veces: un solo SALA_ENTRO.
        val u = (1..4).map { bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre)) }
        assertEquals(listOf(EntrarSala.HECHO, EntrarSala.YA_DENTRO, EntrarSala.YA_DENTRO, EntrarSala.YA_DENTRO), u)
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) })
        assertEquals(1, red.enviados.count { it.first == bruno.nombre && it.third is SalaPayload.Entro })
        // «Salir» cuatro veces: una despedida.
        repeat(4) { bruno.gestor.salir() }
        assertTrue(esperar(3000) { ana.enCurso().isEmpty() })
        assertEquals(1, red.enviados.count { it.first == bruno.nombre && it.third is SalaPayload.Salgo })
        assertEquals(EstadoSala.Libre, bruno.gestor.estado)
        // Salir y volver a mitad: entra, sale mientras conecta, y vuelve a entrar.
        Thread.sleep(PLAZOS.entradaMinimaMs + 50)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        bruno.gestor.salir()
        Thread.sleep(PLAZOS.entradaMinimaMs + 50)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        assertTrue(esperar(6000) { bruno.enCurso() == setOf(ana.nombre) && ana.enCurso() == setOf(bruno.nombre) }, "Bruno: ${bruno.activa()?.participantes}")
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1) && ana.medios.ultimoOido == oye(2) })
        // Y Ana no ha dicho en ningún momento que la llamada haya terminado.
        assertTrue(red.anuncios.none { it.second == Grupo.SALA_TERMINA })
    }

    // ---------------- Fase 3: oyentes (§5.1, §6.1, §13.3) ----------------

    /** Los que cada uno tiene en la lista, con su papel: nombre → habla. */
    private fun papeles(p: Persona): Map<String, Boolean> = p.activa()?.participantes?.associate { it.peerId to it.hablante } ?: emptyMap()

    private fun vozDe(quien: Persona) = bus.cable.count { it.first == quien.nombre && it.third[0] == GestorSala.AUDIO && it.third.size > 100 }

    @Test
    fun quienEstaEnSoloLecturaEntraAEscucharYDeElNoSaleVoz() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        red.soloLectura.add(carla.nombre)
        red.soloLectura.add(dani.nombre)
        salaDe(ana, bruno)
        bus.grabar = true
        // Carla y Dani, en solo lectura, se unen: entran a escuchar (§6.1).
        assertEquals(EntrarSala.HECHO, carla.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre)))
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre)))
        assertTrue(esperar(6000) { carla.enCurso() == setOf(ana.nombre, bruno.nombre) && dani.enCurso() == setOf(ana.nombre, bruno.nombre) },
            "Carla: ${carla.activa()?.participantes} Dani: ${dani.activa()?.participantes}")
        assertFalse(carla.eventos.contains(EventoSala.SinMicro))
        assertEquals(false, carla.activa()!!.hablo)
        assertEquals(false, dani.activa()!!.hablo)
        // Oyen a los dos que hablan; y los que hablan no oyen nada de ellas.
        assertTrue(esperar(4000) { carla.medios.ultimoOido == oye(1, 2) && dani.medios.ultimoOido == oye(1, 2) }, "oyen ${carla.medios.ultimoOido} ${dani.medios.ultimoOido}")
        assertTrue(esperar(3000) { ana.medios.ultimoOido == oye(2) && bruno.medios.ultimoOido == oye(1) })
        // El micrófono de quien escucha no se ha abierto, y por el cable no sale ni voz ni silencio suyo.
        assertFalse(carla.medios.conMicro)
        assertFalse(dani.medios.conMicro)
        Thread.sleep(800)
        assertEquals(0, vozDe(carla) + vozDe(dani))
        assertTrue(vozDe(ana) > 10)
        // Quienes hablan las ven dentro, escuchando: «2 en la llamada · 2 escuchando».
        assertTrue(esperar(3000) { papeles(ana) == mapOf(bruno.nombre to true, carla.nombre to false, dani.nombre to false) }, "Ana ve ${papeles(ana)}")
        assertEquals(2, ana.activa()!!.hablantes)
        assertEquals(2, ana.activa()!!.oyentes)
        // Entre dos que escuchan no hay enlace (§5.1): Carla y Dani ni se conectan ni negocian clave, pero se ven.
        assertTrue(bus.conexiones.none { setOf(it.first, it.second) == setOf(carla.nombre, dani.nombre) })
        assertTrue(esperar(3000) { carla.estadoDe(dani.nombre) == EstadoEnlace.ESCUCHA && dani.estadoDe(carla.nombre) == EstadoEnlace.ESCUCHA },
            "Carla ve a Dani ${carla.estadoDe(dani.nombre)}; Dani a Carla ${dani.estadoDe(carla.nombre)}")
        assertEquals(2, carla.activa()!!.oyentes)
        // En solo lectura no se pide la palabra.
        assertEquals(false, carla.activa()!!.puedoPedirPalabra)
        assertEquals(PedirPalabra.NO_SE_PUEDE, carla.gestor.pedirPalabra())
        // Dani se va: Carla deja de verla sin haber tenido nunca enlace con ella.
        dani.gestor.salir()
        assertTrue(esperar(4000) { carla.estadoDe(dani.nombre) == null }, "Carla sigue viendo a Dani: ${carla.estadoDe(dani.nombre)}")
        // Salir quien escucha no acaba la llamada de nadie.
        assertTrue(red.anuncios.none { it.second == Grupo.SALA_TERMINA })
    }

    /**
     * 01-12-2026: el Mac mini de las pruebas no tiene micrófono (ni cámara). Entrando a escuchar (§13.3) no salía en el
     * mosaico de nadie ni tenía cámara, pantalla ni voz distorsionada. Ahora, en una llamada, entra hablando y manda
     * silencio al mismo ritmo (como la 1:1, decisión del 08-11); se le dice que no hay micrófono; puede encender la
     * cámara (si la tiene) y compartir pantalla. En un directo, como estaba.
     */
    @Test
    fun sinMicrofonoEnUnaLlamadaSeEntraHablandoConSilencioYConCamara() {
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        val dani = conVideo('d', 8)
        dani.medios.hayMicro = false
        salaDe(ana, bruno)
        bus.grabar = true
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre)))
        assertTrue(esperar(6000) { dani.enCurso() == setOf(ana.nombre, bruno.nombre) && ana.enCurso() == setOf(bruno.nombre, dani.nombre) })
        assertTrue(dani.eventos.contains(EventoSala.SinMicro), "se le dice que no hay micrófono")
        assertEquals(true, dani.activa()!!.hablo)
        // Los demás la ven hablando: tiene tesela en el mosaico de todos.
        assertTrue(esperar(3000) { papeles(ana)[dani.nombre] == true && papeles(bruno)[dani.nombre] == true }, "Ana ve ${papeles(ana)}")
        // Manda silencio, con el mismo tamaño y ritmo que la voz: por el cable no se distingue de un micro silenciado.
        Thread.sleep(800)
        assertTrue(vozDe(dani) > 10, "sale su silencio: ${vozDe(dani)}")
        assertTrue(esperar(3000) { ana.medios.ultimoOido == oye(2) }, "Ana oye a Bruno y el silencio de Dani: ${ana.medios.ultimoOido}")
        // Y tiene lo de quien habla: la cámara y la pantalla.
        assertTrue(dani.activa()!!.puedoEncenderCamara)
        assertEquals(CamaraSala.ENCENDIDA, dani.gestor.camara(true))
        assertTrue(esperar(6000) { ana.video!!.de(dani.nombre) >= 10 }, "a Dani la ven")
        assertEquals(PedirPalabra.HABLANDO, dani.gestor.pedirPalabra())
        // Si el micro no arranca de verdad (un fallo al abrirlo), escucha (como antes).
        val eva = persona('e', 16)
        eva.medios.microArranca = false
        assertEquals(EntrarSala.HECHO, eva.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre)))
        assertTrue(esperar(6000) { eva.activa()?.hablo == false && eva.enCurso().isNotEmpty() }, "Eva: ${eva.activa()}")
    }

    @Test
    fun pasarAEscucharCierraElMicroYPedirLaPalabraVuelveAAbrirlo() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno, carla)
        assertTrue(esperar(3000) { ana.medios.ultimoOido == oye(2, 4) })
        for (p in listOf(ana, bruno, carla)) p.eventos.clear()
        // Carla pasa a escuchar: deja de emitir (no es silenciar: el micro se cierra) y sigue oyendo.
        assertTrue(carla.activa()!!.puedoPasarAEscuchar)
        assertTrue(carla.gestor.pasarAEscuchar())
        assertTrue(esperar(3000) { ana.medios.ultimoOido == oye(2) && bruno.medios.ultimoOido == oye(1) && carla.medios.ultimoOido == oye(1, 2) },
            "oyen ${ana.medios.ultimoOido} ${bruno.medios.ultimoOido} ${carla.medios.ultimoOido}")
        assertFalse(carla.medios.conMicro)
        assertTrue(esperar(2000) { papeles(ana)[carla.nombre] == false && papeles(bruno)[carla.nombre] == false })
        bus.cable.clear()
        bus.grabar = true
        Thread.sleep(700)
        assertEquals(0, vozDe(carla), "quien escucha no manda nada")
        // Bruno también: entre él y Carla el enlace sobra y se cierra sin que nadie «salga».
        assertTrue(bruno.gestor.pasarAEscuchar())
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) && carla.enCurso() == setOf(ana.nombre) }, "Bruno: ${bruno.activa()?.participantes}")
        assertTrue(esperar(3000) { bruno.estadoDe(carla.nombre) == EstadoEnlace.ESCUCHA && carla.estadoDe(bruno.nombre) == EstadoEnlace.ESCUCHA })
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1) && carla.medios.ultimoOido == oye(1) && ana.medios.ultimoOido == 0 })
        assertEquals(0, listOf(ana, bruno, carla).sumOf { p -> p.eventos.count { it is EventoSala.Salio } })
        // Ana es la única que habla: no puede pasar a escuchar (la llamada se quedaría sin nadie a quien oír).
        assertFalse(ana.activa()!!.puedoPasarAEscuchar)
        assertFalse(ana.gestor.pasarAEscuchar())
        assertEquals(true, ana.activa()!!.hablo)
        assertEquals(1, ana.activa()!!.hablantes)
        assertEquals(2, ana.activa()!!.oyentes)
        // Carla pide la palabra: hay sitio, así que habla; y vuelve a enlazarse con Bruno, que la oye.
        val conexionesAntes = bus.conexiones.count { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) }
        assertEquals(PedirPalabra.HABLANDO, carla.gestor.pedirPalabra())
        assertTrue(carla.medios.conMicro)
        assertTrue(esperar(6000) { bruno.enCurso() == setOf(ana.nombre, carla.nombre) && carla.enCurso() == setOf(ana.nombre, bruno.nombre) }, "Carla: ${carla.activa()?.participantes}")
        assertEquals(conexionesAntes + 1, bus.conexiones.count { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) })
        assertTrue(esperar(3000) { ana.medios.ultimoOido == oye(4) && bruno.medios.ultimoOido == oye(1, 4) && carla.medios.ultimoOido == oye(1) },
            "oyen ${ana.medios.ultimoOido} ${bruno.medios.ultimoOido} ${carla.medios.ultimoOido}")
        // Pulsar dos y cuatro veces no hace nada más (la persona impaciente).
        val arranques = carla.medios.arranques
        repeat(4) { assertEquals(PedirPalabra.HABLANDO, carla.gestor.pedirPalabra()) }
        assertEquals(arranques, carla.medios.arranques)
        repeat(4) { carla.gestor.pasarAEscuchar() }
        assertTrue(esperar(3000) { !carla.medios.conMicro && ana.medios.ultimoOido == 0 })
        assertEquals(arranques + 1, carla.medios.arranques)
        // Nadie ha anunciado que la llamada terminara.
        assertTrue(red.anuncios.none { it.second == Grupo.SALA_TERMINA })
    }

    @Test
    fun conOchoHablandoLaNovenaEscuchaYSeLeAvisaCuandoQuedaSitio() {
        val gente = "abcdef12".map { persona(it, 1) }
        salaDe(*gente.toTypedArray())
        val nueve = persona('9', 1)
        assertEquals(EntrarSala.HECHO, nueve.gestor.unirse(GRUPO, idSala(gente[0]), listOf(gente[0].nombre)))
        // No se queda fuera: entra a escuchar a los ocho, y se le dice por qué no habla (§14.4).
        assertTrue(esperar(10_000) { nueve.enCurso().size == 8 }, "la novena: ${nueve.fin()} ${nueve.activa()?.participantes}")
        assertTrue(nueve.eventos.contains(EventoSala.SinSitio))
        assertEquals(false, nueve.activa()!!.hablo)
        assertEquals(true, nueve.activa()!!.pidoPalabra)
        assertFalse(nueve.medios.conMicro)
        assertTrue(esperar(3000) { nueve.medios.ultimoOido == oye(1, 1, 1, 1, 1, 1, 1, 1) })
        assertTrue(esperar(3000) { gente[0].activa()!!.hablantes == 8 && gente[0].activa()!!.oyentes == 1 }, "Ana: ${gente[0].activa()}")
        // Los demás ven que pide la palabra.
        assertTrue(esperar(3000) { gente[3].activa()!!.participantes.first { it.peerId == nueve.nombre }.pidePalabra })
        // Sigue sin haber sitio.
        nueve.gestor.dejarDePedir()
        assertEquals(PedirPalabra.SIN_SITIO, nueve.gestor.pedirPalabra())
        assertEquals(false, nueve.activa()!!.hablo)
        // Uno pasa a escuchar: queda sitio y se avisa. El micro no se abre solo.
        assertTrue(gente[5].gestor.pasarAEscuchar())
        assertTrue(esperar(5000) { nueve.eventos.contains(EventoSala.HaySitio) }, "sin aviso de sitio")
        assertFalse(nueve.medios.conMicro)
        assertEquals(PedirPalabra.HABLANDO, nueve.gestor.pedirPalabra())
        assertTrue(esperar(6000) { gente[0].activa()!!.hablantes == 8 && gente[0].activa()!!.oyentes == 1 && papeles(gente[0])[nueve.nombre] == true }, "Ana ve ${papeles(gente[0])}")
        // Y quien escucha ahora (el sexto) oye a los ocho que hablan, la novena entre ellos.
        assertTrue(esperar(6000) { gente[5].enCurso().size == 8 && gente[5].medios.ultimoOido == oye(1, 1, 1, 1, 1, 1, 1, 1) },
            "el sexto: ${gente[5].enCurso().size} oye ${gente[5].medios.ultimoOido}")
    }

    // ---------------- Fase 3: directo para un grupo (§10) ----------------

    /** Ana emite para el grupo; los demás entran a escuchar por su tarjeta. */
    private fun directoDeGrupo(ana: Persona, vararg oyentes: Persona) {
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO, directo = true))
        assertTrue(esperar(3000) { red.anuncios.any { it == ana.nombre to Grupo.SALA_EMPIEZA } })
        assertEquals(Grupo.SALA_MARCA_DIRECTO, red.marcasAnuncio.last())
        for (o in oyentes) assertEquals(EntrarSala.HECHO, o.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre), directoDe = ana.nombre))
        assertTrue(esperar(8000) { oyentes.all { it.enCurso() == setOf(ana.nombre) } && ana.enCurso() == oyentes.map { it.nombre }.toSet() },
            "Ana: ${ana.activa()?.participantes}")
    }

    @Test
    fun enUnDirectoParaElGrupoSoloEmiteQuienLoEmpiezaYDaYQuitaLaPalabra() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        bus.grabar = true
        directoDeGrupo(ana, bruno, carla)
        // Cada oyente tiene UN enlace, con quien emite; lo oye; y de él no sale voz.
        assertEquals(setOf(bruno.nombre to ana.nombre, carla.nombre to ana.nombre), bus.conexiones.toSet())
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1) && carla.medios.ultimoOido == oye(1) && ana.medios.ultimoOido == 0 })
        assertFalse(bruno.medios.conMicro)
        assertEquals(ClaseSala.DIRECTO_GRUPO, bruno.activa()!!.clase)
        assertEquals(ana.nombre, bruno.activa()!!.emisor)
        assertTrue(ana.activa()!!.soyEmisor)
        assertFalse(ana.activa()!!.puedoPasarAEscuchar)
        assertEquals(1, ana.activa()!!.hablantes)
        assertEquals(2, ana.activa()!!.oyentes)
        // En un directo de grupo los oyentes se ven (§14.6): son miembros del mismo grupo.
        assertTrue(esperar(3000) { bruno.estadoDe(carla.nombre) == EstadoEnlace.ESCUCHA && carla.estadoDe(bruno.nombre) == EstadoEnlace.ESCUCHA })
        Thread.sleep(600)
        assertEquals(0, vozDe(bruno) + vozDe(carla))

        // Bruno pide la palabra: no habla todavía; a Ana se le dice, una vez.
        assertEquals(PedirPalabra.PEDIDA, bruno.gestor.pedirPalabra())
        assertEquals(PedirPalabra.PEDIDA, bruno.gestor.pedirPalabra())
        assertTrue(esperar(3000) { ana.eventos.contains(EventoSala.PidePalabra(bruno.nombre)) })
        assertTrue(esperar(2000) { ana.activa()!!.participantes.first { it.peerId == bruno.nombre }.pidePalabra })
        assertEquals(1, ana.eventos.count { it == EventoSala.PidePalabra(bruno.nombre) })
        assertFalse(bruno.medios.conMicro)
        assertEquals(true, bruno.activa()!!.pidoPalabra)
        // «Ahora no» a quien no ha pedido nada no hace nada, ni se le dice nada.
        ana.gestor.ahoraNo(carla.nombre)
        // «Ahora no» a Bruno: Ana deja de verlo, y A BRUNO SE LE DICE (O202): su petición se retira sola, una vez.
        ana.gestor.ahoraNo(bruno.nombre)
        ana.gestor.ahoraNo(bruno.nombre)
        assertTrue(esperar(2000) { !ana.activa()!!.participantes.first { it.peerId == bruno.nombre }.pidePalabra })
        assertTrue(esperar(3000) { bruno.eventos.contains(EventoSala.AhoraNo) && bruno.activa()!!.pidoPalabra == false }, "a Bruno no se le ha dicho «Ahora no»")
        assertFalse(bruno.medios.conMicro)
        // En cuanto a Ana le consta que la petición está retirada, la negativa se levanta: Bruno puede volver a pedirla.
        assertTrue(esperar(3000) { bruno.activa()!!.palabraNegada == false && bruno.gestor.pedirPalabra() == PedirPalabra.PEDIDA })
        assertEquals(1, bruno.eventos.count { it == EventoSala.AhoraNo }, "se le dijo una vez")
        assertFalse(carla.eventos.contains(EventoSala.AhoraNo), "a Carla, que no pedía nada, no se le dice nada")
        assertTrue(esperar(3000) { ana.eventos.count { it == EventoSala.PidePalabra(bruno.nombre) } == 2 })

        // Ana se la da: Bruno lo sabe, pero SU MICRÓFONO NO SE ABRE SOLO.
        assertTrue(ana.gestor.darPalabra(bruno.nombre))
        assertTrue(esperar(3000) { bruno.eventos.contains(EventoSala.TienesPalabra) && bruno.activa()!!.tengoPalabra })
        Thread.sleep(500)
        assertFalse(bruno.medios.conMicro)
        assertEquals(false, bruno.activa()!!.hablo)
        // Bruno pulsa: ahora habla, se enlaza con Carla, y la sala tiene dos hablantes sin colgar nada.
        assertEquals(PedirPalabra.HABLANDO, bruno.gestor.pedirPalabra())
        assertTrue(bruno.medios.conMicro)
        assertTrue(esperar(6000) { carla.enCurso() == setOf(ana.nombre, bruno.nombre) && bruno.enCurso() == setOf(ana.nombre, carla.nombre) }, "Carla: ${carla.activa()?.participantes}")
        assertTrue(esperar(4000) { ana.medios.ultimoOido == oye(2) && carla.medios.ultimoOido == oye(1, 2) && bruno.medios.ultimoOido == oye(1) },
            "oyen ${ana.medios.ultimoOido} ${bruno.medios.ultimoOido} ${carla.medios.ultimoOido}")
        assertEquals(2, carla.activa()!!.hablantes)
        assertEquals(1, carla.activa()!!.oyentes)

        // Ana se la quita: Bruno vuelve a escuchar (su micro se cierra) y se le dice; Carla deja de oírle.
        ana.gestor.quitarPalabra(bruno.nombre)
        assertTrue(esperar(4000) { bruno.eventos.contains(EventoSala.SinPalabra) && !bruno.medios.conMicro && bruno.activa()!!.hablo == false })
        assertTrue(esperar(4000) { carla.medios.ultimoOido == oye(1) && ana.medios.ultimoOido == 0 }, "Carla oye ${carla.medios.ultimoOido}")
        assertTrue(esperar(5000) { carla.enCurso() == setOf(ana.nombre) && bruno.enCurso() == setOf(ana.nombre) }, "el enlace Bruno–Carla no se cerró")
        assertEquals(0, carla.eventos.count { it is EventoSala.Salio })

        // Ana termina: el directo se acaba para todos, y se dice al grupo.
        ana.gestor.salir()
        assertTrue(esperar(4000) { bruno.fin() == FinSala.TERMINADA && carla.fin() == FinSala.TERMINADA }, "Bruno: ${bruno.fin()} Carla: ${carla.fin()}")
        assertTrue(red.anuncios.contains(ana.nombre to Grupo.SALA_TERMINA))
        assertEquals(ClaseSala.DIRECTO_GRUPO, (bruno.estados.last { it is EstadoSala.Terminada } as EstadoSala.Terminada).clase)
    }

    @Test
    fun enUnDirectoQuienDiceQueHablaSinTenerLaPalabraNoSuena() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        directoDeGrupo(ana, bruno, carla)
        assertTrue(esperar(3000) { carla.medios.ultimoOido == oye(1) })
        // Bruno le manda a Carla un SALA_ENTRO a mano diciendo que habla, sin que Ana le haya dado la palabra
        // (un cliente que no respeta el directo). Carla acepta el enlace, pero su voz no entra en la mezcla.
        bruno.gestor.pruebaTomaLaPalabraSinPermiso = true
        assertEquals(PedirPalabra.HABLANDO, bruno.gestor.pedirPalabra())
        assertTrue(esperar(6000) { bruno.enCurso().contains(carla.nombre) }, "Bruno: ${bruno.activa()?.participantes}")
        Thread.sleep(1200)
        assertEquals(oye(1), carla.medios.ultimoOido, "Carla solo oye a quien emite")
        assertEquals(0, ana.medios.ultimoOido, "y Ana no oye a quien no le ha dado la palabra")
        assertEquals(false, papeles(carla)[bruno.nombre])
        assertEquals(false, papeles(ana)[bruno.nombre])
        // En cuanto Ana se la da de verdad, suena.
        assertTrue(ana.gestor.darPalabra(bruno.nombre))
        assertTrue(esperar(4000) { carla.medios.ultimoOido == oye(1, 2) && ana.medios.ultimoOido == oye(2) }, "Carla oye ${carla.medios.ultimoOido}")
    }

    // ---------------- Fase 3: directo para contactos (§10) ----------------

    @Test
    fun enUnDirectoParaContactosNoSaleNiUnPeerIdAjeno() {
        // Los oyentes de un directo para contactos no pueden saber quién más escucha, ni cuántos son: decírselo
        // sería enseñarles la agenda de quien emite. De quien emite no sale ni la lista de SALA_VALE, ni un
        // DENTRO, ni el «a quién dejé dentro» de un SALA_NO, ni el SALA_FUERA de otro.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        val eva = persona('e', 16)
        // Dani no tiene las llamadas activadas con Ana: no se le avisa. A Eva, Ana no la elige.
        red.sinLlamadas.add(setOf(ana.nombre, dani.nombre))
        bus.grabar = true
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(listOf(bruno.nombre, carla.nombre, dani.nombre)))
        assertTrue(esperar(3000) { red.avisosDirecto.size == 2 })
        assertEquals(setOf(bruno.nombre, carla.nombre), red.avisosDirecto.map { it.second }.toSet())
        assertTrue(red.anuncios.isEmpty(), "un directo para contactos no anuncia nada a ningún grupo")
        val sala = idSala(ana)
        assertEquals(ClaseSala.DIRECTO_CONTACTOS, ana.activa()!!.clase)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirseADirecto(ana.nombre, sala))
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) })
        assertEquals(EntrarSala.HECHO, carla.gestor.unirseADirecto(ana.nombre, sala))
        assertTrue(esperar(5000) { carla.enCurso() == setOf(ana.nombre) && ana.enCurso() == setOf(bruno.nombre, carla.nombre) })
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1) && carla.medios.ultimoOido == oye(1) && ana.medios.ultimoOido == 0 })
        assertFalse(bruno.medios.conMicro)
        // Se deja pasar de sobra el margen en el que, en una sala de grupo, Bruno y Carla habrían sabido el uno del otro.
        Thread.sleep(PLAZOS.graciaEnlazarMs + PLAZOS.reintentoEnlazarMs + 800)
        assertEquals(listOf(ana.nombre), bruno.activa()!!.participantes.map { it.peerId }, "Bruno solo ve a quien emite")
        assertEquals(listOf(ana.nombre), carla.activa()!!.participantes.map { it.peerId })
        assertTrue(bus.conexiones.none { setOf(it.first, it.second) == setOf(bruno.nombre, carla.nombre) })
        // Quien emite sí ve quién escucha: son sus contactos.
        assertEquals(2, ana.activa()!!.oyentes)
        // Aquí no se pide la palabra: hablar sería enlazarse con los demás oyentes.
        assertEquals(false, bruno.activa()!!.puedoPedirPalabra)
        assertEquals(PedirPalabra.NO_SE_PUEDE, bruno.gestor.pedirPalabra())

        // Quien no fue avisado no entra: Dani no pasa de su propio aparato, y a Eva, que lo intenta a mano, Ana le dice que no.
        assertEquals(EntrarSala.SIN_LLAMADAS, dani.gestor.unirseADirecto(ana.nombre, sala))
        assertEquals(EntrarSala.HECHO, eva.gestor.unirseADirecto(ana.nombre, sala))
        assertTrue(esperar(4000) { eva.fin() == FinSala.TERMINADA }, "Eva: ${eva.fin()}")
        assertEquals(setOf(bruno.nombre, carla.nombre), ana.enCurso())

        // Ana quita a Bruno: el SALA_FUERA va solo a él.
        assertTrue(ana.gestor.quitar(bruno.nombre))
        assertTrue(esperar(3000) { bruno.fin() == FinSala.EXPULSADO }, "Bruno: ${bruno.fin()}")
        assertTrue(red.enviados.none { it.second != bruno.nombre && it.third is SalaPayload.Fuera })
        // Y para él el directo ha terminado: se le dice a él (y solo a él), que es lo que cierra su tarjeta.
        assertEquals(listOf(bruno.nombre), red.avisosDirecto.filter { it.third == Grupo.SALA_TERMINA }.map { it.second })
        // Y no puede volver a entrar.
        Thread.sleep(PLAZOS.entradaMinimaMs + 50)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirseADirecto(ana.nombre, sala))
        assertTrue(esperar(4000) { bruno.estados.count { it is EstadoSala.Terminada } == 2 }, "Bruno volvió a entrar")
        assertEquals(setOf(carla.nombre), ana.enCurso())

        // ---- Lo que ha salido de Ana, byte a byte ----
        val cortos = listOf(bruno, carla, dani, eva).associate { it.nombre to SalaPayload.peerCorto(it.nombre).hexABytes().toList() }
        fun contiene(bytes: ByteArray, trozo: List<Byte>) = (0..bytes.size - trozo.size).any { i -> trozo.indices.all { bytes[i + it] == trozo[it] } }
        val deAna = red.enviados.filter { it.first == ana.nombre }
        assertTrue(deAna.any { it.third is SalaPayload.Vale } && deAna.any { it.third is SalaPayload.No } && deAna.any { it.third is SalaPayload.DirectoAviso })
        for ((_, a, m) in deAna) {
            val bytes = SalaPayload.encode(m)
            for ((otro, corto) in cortos) {
                // El único peer_id que puede ir en lo que recibe alguien es el suyo (el SALA_FUERA que lo echa).
                if (otro == a) continue
                assertFalse(contiene(bytes, corto), "un ${m::class.simpleName} de Ana a ${a.take(2)} lleva el peer_id de ${otro.take(2)}")
            }
            if (m is SalaPayload.Vale) assertTrue(m.dentro.isEmpty(), "SALA_VALE con lista")
            if (m is SalaPayload.No) assertTrue(m.dentro.isEmpty(), "SALA_NO con lista")
        }
        // Por el enlace: de nadie ha salido un DENTRO (lo que sale cifrado lleva el tipo delante, en claro).
        assertEquals(0, bus.cable.count { it.third[0] == GestorSala.DENTRO && it.third.size < 100 })
        // El ESTADO sí viaja (es el papel de cada uno, por su enlace), y no lleva a nadie más.
        assertTrue(bus.cable.any { it.third[0] == GestorSala.ESTADO && it.third.size < 100 })

        // Ana termina: se avisa a quienes se avisó al empezar, a nadie más, y a quien escucha se le acaba.
        ana.gestor.salir()
        assertTrue(esperar(4000) { carla.fin() == FinSala.TERMINADA }, "Carla: ${carla.fin()}")
        assertTrue(esperar(2000) { red.avisosDirecto.count { it.third == Grupo.SALA_TERMINA } == 2 })
        assertEquals(
            listOf(bruno.nombre, carla.nombre), red.avisosDirecto.filter { it.third == Grupo.SALA_TERMINA }.map { it.second },
            "a quien se quitó ya se le dijo entonces: no se le vuelve a avisar al final",
        )
        // Y al irse, a quien pregunte no le dice a quién dejó dentro.
        val tarde = persona('f', 32)
        ana.gestor.alRecibir(
            tarde.nombre,
            SalaPayload.Entro(sala.hexABytes(), SalaPayload.SIN_GRUPO, 0, ByteArray(32) { 1 }, ByteArray(32) { 2 }, "a".repeat(56)),
        )
        assertTrue(esperar(3000) { red.enviados.any { it.first == ana.nombre && it.second == tarde.nombre && it.third is SalaPayload.No } })
        assertTrue((red.enviados.first { it.first == ana.nombre && it.second == tarde.nombre && it.third is SalaPayload.No }.third as SalaPayload.No).dentro.isEmpty())
    }

    @Test
    fun aUnOyenteAlQueDejaDeLlegarleElDirectoLoNotaElLoNotaElEmisorYElEnlaceSeRehace() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(listOf(bruno.nombre, carla.nombre)))
        assertTrue(esperar(3000) { red.avisosDirecto.size == 2 })
        val sala = idSala(ana)
        bruno.gestor.unirseADirecto(ana.nombre, sala)
        carla.gestor.unirseADirecto(ana.nombre, sala)
        assertTrue(esperar(6000) { ana.enCurso() == setOf(bruno.nombre, carla.nombre) && bruno.medios.ultimoOido == oye(1) && carla.medios.ultimoOido == oye(1) })
        ana.estados.clear(); bruno.estados.clear(); carla.estados.clear()
        ana.eventos.clear(); bruno.eventos.clear()
        // Lo que Ana manda a Bruno deja de llegar: sus caminos siguen vivos y nadie recibe un «camino caído».
        // Bruno no manda voz (escucha), así que lo único que cruza ese enlace son los latidos.
        bus.enmudecer(ana.nombre, bruno.nombre)
        val t0 = System.currentTimeMillis()
        fun vio(p: Persona, otro: String, estado: EstadoEnlace) =
            p.estados.filterIsInstance<EstadoSala.Activa>().any { a -> a.participantes.any { it.peerId == otro && it.estado == estado } }
        assertTrue(esperar(6000) { vio(bruno, ana.nombre, EstadoEnlace.RECONECTANDO) }, "el oyente no lo nota")
        assertTrue(esperar(6000) { vio(ana, bruno.nombre, EstadoEnlace.RECONECTANDO) }, "quien emite no lo nota")
        val tardo = System.currentTimeMillis() - t0
        assertTrue(tardo in 1500..6000, "se notó a los $tardo ms con un plazo de ${PLAZOS.enlaceMudoMs}")
        // Se rehace (lo rehace quien conectó: el oyente), y vuelve a oír.
        assertTrue(esperar(8000) { bruno.enCurso() == setOf(ana.nombre) && ana.enCurso() == setOf(bruno.nombre, carla.nombre) }, "no se rehízo")
        assertEquals(2, bus.conexiones.count { it == bruno.nombre to ana.nombre })
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1) }, "Bruno vuelve a oír: ${bruno.medios.ultimoOido}")
        // El otro oyente no se ha enterado de nada: su enlace no se ha movido de «en curso», ni ha dejado de oír.
        for (a in carla.estados.filterIsInstance<EstadoSala.Activa>()) assertEquals(listOf(EstadoEnlace.EN_CURSO), a.participantes.map { it.estado })
        for (a in ana.estados.filterIsInstance<EstadoSala.Activa>()) {
            assertEquals(EstadoEnlace.EN_CURSO, a.participantes.first { it.peerId == carla.nombre }.estado)
        }
        assertEquals(oye(1), carla.medios.ultimoOido)
        // Reconectar no es entrar, y el directo no ha terminado para nadie.
        assertEquals(0, ana.eventos.count { it is EventoSala.Entro } + bruno.eventos.count { it is EventoSala.Entro })
        assertEquals(null, bruno.fin())
        assertTrue(red.avisosDirecto.none { it.third == Grupo.SALA_TERMINA })
    }

    @Test
    fun alQuitadoDeUnDirectoParaContactosSeLeDiceLoMismoLlegueAntesElFueraOElAviso() {
        // Con motores de verdad (SalaMotorJvmTest), dos de cada siete pasadas el aviso de fin que cierra su
        // tarjeta llegaba antes que el SALA_FUERA y el quitado veía «el directo ha terminado». Aquí, el orden
        // malo a propósito: solo el aviso, con y sin la marca «quitado».
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(listOf(bruno.nombre, carla.nombre)))
        assertTrue(esperar(3000) { red.avisosDirecto.size == 2 })
        val sala = idSala(ana)
        bruno.gestor.unirseADirecto(ana.nombre, sala)
        carla.gestor.unirseADirecto(ana.nombre, sala)
        assertTrue(esperar(6000) { ana.enCurso() == setOf(bruno.nombre, carla.nombre) })
        val id = sala.hexABytes()
        val ahora = System.currentTimeMillis()
        // De quien no emite no vale, lleve la marca que lleve.
        bruno.gestor.alRecibir(carla.nombre, SalaPayload.DirectoAviso(id, Grupo.SALA_TERMINA, Grupo.SALA_MARCA_DIRECTO or Grupo.SALA_MARCA_QUITADO, ahora))
        Thread.sleep(300)
        assertEquals(null, bruno.fin())
        // Con la marca: me han quitado. Sin ella: el directo ha terminado.
        bruno.gestor.alRecibir(ana.nombre, SalaPayload.DirectoAviso(id, Grupo.SALA_TERMINA, Grupo.SALA_MARCA_DIRECTO or Grupo.SALA_MARCA_QUITADO, ahora))
        assertTrue(esperar(3000) { bruno.fin() != null })
        assertEquals(FinSala.EXPULSADO, bruno.fin())
        carla.gestor.alRecibir(ana.nombre, SalaPayload.DirectoAviso(id, Grupo.SALA_TERMINA, Grupo.SALA_MARCA_DIRECTO, ahora))
        assertTrue(esperar(3000) { carla.fin() != null })
        assertEquals(FinSala.TERMINADA, carla.fin())
        // Y el que manda Ana al quitar lleva la marca; el del final de verdad, no.
        val dani = persona('d', 8)
        ana.gestor.salir()
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(listOf(dani.nombre)))
        assertTrue(esperar(3000) { red.enviados.any { it.second == dani.nombre && it.third is SalaPayload.DirectoAviso } })
        assertTrue(ana.gestor.quitar(dani.nombre))
        ana.gestor.salir()
        assertTrue(esperar(3000) { red.enviados.count { it.second == dani.nombre && (it.third as? SalaPayload.DirectoAviso)?.accion == Grupo.SALA_TERMINA } == 1 })
        val fines = red.enviados.mapNotNull { it.third as? SalaPayload.DirectoAviso }.filter { it.accion == Grupo.SALA_TERMINA }
        assertEquals(1, fines.count { it.marcas and Grupo.SALA_MARCA_QUITADO != 0 }, "solo el del quitado lleva la marca")
        assertTrue(fines.size >= 3, "los dos del primer final y el del quitado: ${fines.size}")
    }

    // ---------------- Vídeo en la sala (fase 4, §7) ----------------

    // ---------------- El tope por quien mira (01-12-2026, ESTADO_NO_ME_MANDES_VIDEO) ----------------

    /** De quién le llega vídeo de cámara a [quien] en [ms] (por el cable, sin contar el suyo). */
    private fun camarasQueLlegan(quien: Persona, ms: Long): Set<String> {
        bus.cable.clear()
        Thread.sleep(ms)
        return bus.cable.filter { it.second == quien.nombre && it.third[0] == GestorSala.VIDEO }.map { it.first }.toSet()
    }

    /** A quién le sale vídeo de cámara de [quien] en [ms]. */
    private fun aQuienLeSale(quien: Persona, ms: Long): Set<String> {
        bus.cable.clear()
        Thread.sleep(ms)
        return bus.cable.filter { it.first == quien.nombre && it.third[0] == GestorSala.VIDEO }.map { it.second }.toSet()
    }

    @Test
    fun conNueveYSeisCamarasCadaUnoRecibeComoMuchoCuatroYNadieSubeMasQueAntes() {
        // Nueve en la sala; seis encienden la cámara: ya no hay tope de cámaras encendidas (antes la quinta no podía).
        val gente = (0 until 9).map { conVideo(LETRAS[it], it + 1) }
        val conCamara = gente.take(6)
        bus.grabar = true
        salaDe(*gente.toTypedArray())
        for (p in conCamara) assertEquals(CamaraSala.ENCENDIDA, p.gestor.camara(true))
        assertTrue(esperar(6000) { gente.all { it.activa()!!.camaras == 6 } }, "todos ven seis encendidas: ${gente.map { it.activa()!!.camaras }}")
        // Y quien habla sin cámara puede encenderla (la novena escucha: el tope de hablantes es 8, y la cámara es de quien habla).
        assertTrue(gente.all { it.activa()!!.let { a -> a.camara || a.puedoEncenderCamara || !a.hablo } }, "y el que no la tiene, puede encenderla")
        assertEquals(1, gente.count { !it.activa()!!.hablo })
        Thread.sleep(PLAZOS.asentarCamaraMs + 1500)
        // Cada uno baja como mucho cuatro (quien no tiene cámara, justo cuatro); y pinta esas.
        for (yo in gente) {
            val llegan = camarasQueLlegan(yo, 1500)
            assertTrue(llegan.size <= GestorSala.MAX_CAMARAS, "a ${yo.nombre.take(1)} le llegan ${llegan.size}: $llegan")
            if (yo !in conCamara) assertEquals(GestorSala.MAX_CAMARAS, llegan.size, "a ${yo.nombre.take(1)}, las cuatro")
            val sinRecibir = yo.activa()!!.participantes.count { it.camaraSinRecibir }
            assertEquals(conCamara.count { it !== yo } - llegan.size, sinRecibir, "las que no recibe salen como «toca para verla» (${yo.nombre.take(1)})")
        }
        // Estable: con todos hablando a la vez (aquí suenan los nueve sin parar), las cuatro que recibe cada uno no rotan.
        val a1 = gente.associate { it.nombre to camarasQueLlegan(it, 1000) }
        Thread.sleep(PLAZOS.asentarCamaraMs * 2)
        val a2 = gente.associate { it.nombre to camarasQueLlegan(it, 1000) }
        assertEquals(a1, a2, "con todos hablando, las cámaras que recibe cada uno no saltan")
        // Nadie sube más que antes: antes cada cámara iba a los otros ocho; ahora, solo a quien la quiere.
        for (p in conCamara) assertTrue(aQuienLeSale(p, 1500).size <= gente.size - 1)
        val subidas = conCamara.sumOf { aQuienLeSale(it, 1500).size }
        assertTrue(subidas <= gente.size * GestorSala.MAX_CAMARAS, "flujos de cámara en la sala: $subidas (antes, ${6 * 8})")
    }

    @Test
    fun tocarUnaTeselaRecibeSuCamaraSaleLaMasAntiguaYNuncaEnciendeLaDeOtro() {
        val gente = (0 until 7).map { conVideo(LETRAS[it], it + 1) }
        val conCamara = gente.take(6)
        val yo = gente[6]
        val sinCamara = conVideo(LETRAS[7], 8)
        bus.grabar = true
        salaDe(*(gente + sinCamara).toTypedArray())
        for (p in conCamara) assertEquals(CamaraSala.ENCENDIDA, p.gestor.camara(true))
        Thread.sleep(PLAZOS.asentarCamaraMs + 1500)
        val antes = camarasQueLlegan(yo, 1500)
        assertEquals(4, antes.size)
        val fuera = conCamara.first { it.nombre !in antes }
        assertEquals(true, camaraDe(yo, fuera)?.camaraSinRecibir, "su tesela dice «toca para ver su cámara»")
        // La elijo: entra al momento y sale una de las automáticas.
        yo.gestor.verCamara(fuera.nombre)
        assertTrue(esperar(4000) { yo.video!!.de(fuera.nombre) >= 10 }, "la pinto")
        val despues = camarasQueLlegan(yo, 1500)
        assertTrue(fuera.nombre in despues && despues.size == 4, "ahora llegan $despues")
        assertEquals(false, camaraDe(yo, fuera)?.camaraSinRecibir)
        // Elegirla no enciende la de nadie: quien no tiene cámara sigue sin ella.
        yo.gestor.verCamara(sinCamara.nombre)
        Thread.sleep(800)
        assertEquals(0, sinCamara.video!!.arranquesCamara.get(), "nunca se enciende la cámara de otro")
        assertFalse(sinCamara.activa()!!.camara)
        assertEquals(4, camarasQueLlegan(yo, 1500).size)
        // La suelto: vuelve a decidir lo automático, y siguen siendo cuatro.
        yo.gestor.soltarCamara(fuera.nombre)
        Thread.sleep(PLAZOS.asentarCamaraMs + 1500)
        assertEquals(4, camarasQueLlegan(yo, 1500).size)
    }

    @Test
    fun unaCamaraQueVuelveAEntrarEnMisCuatroSeVeAlMomentoAunqueSuFlujoEmpieceDeCero() {
        // 02-12-2026 (sala de nueve en Android: dos cámaras en negro 55-85 s al volver a la página 1). Al salir de mis
        // cuatro, quien emite deja su flujo; al volver, empieza uno nuevo desde la secuencia 0. Si mi receptor sigue con la
        // cuenta vieja, lo tira todo hasta que la nueva la alcanza: tantos segundos como llevaba el flujo viejo.
        val gente = (0 until 7).map { conVideo(LETRAS[it], it + 1) }
        val conCamara = gente.take(6)
        val yo = gente[6]
        bus.grabar = true
        salaDe(*gente.toTypedArray())
        for (p in conCamara) assertEquals(CamaraSala.ENCENDIDA, p.gestor.camara(true))
        Thread.sleep(PLAZOS.asentarCamaraMs + 1500)
        val antes = camarasQueLlegan(yo, 1500)
        assertEquals(4, antes.size)
        val vieja = conCamara.first { it.nombre in antes }
        // Que su flujo lleve un rato (unos 120 mensajes)...
        Thread.sleep(12_000)
        assertTrue(yo.video!!.de(vieja.nombre) >= 100, "llega la de ${vieja.nombre}")
        // ...y sale de mis cuatro: elijo las otras cuatro.
        for (o in conCamara.filter { it !== vieja }.take(4)) yo.gestor.verCamara(o.nombre)
        assertTrue(esperar(4000) { camaraDe(yo, vieja)?.camaraSinRecibir == true }, "ya no la recibo")
        Thread.sleep(2000)
        // Vuelve: la elijo otra vez. Quien emite empieza un flujo nuevo, desde cero.
        val pintadas = yo.video!!.de(vieja.nombre)
        val t = System.currentTimeMillis()
        yo.gestor.verCamara(vieja.nombre)
        assertTrue(esperar(5000) { yo.video!!.de(vieja.nombre) >= pintadas + 10 }, "vuelve a verse al momento, no cuando el flujo nuevo alcance al viejo")
        println("vuelve a verse en ${System.currentTimeMillis() - t} ms")
    }

    @Test
    fun unaVersionViejaQueNoConoceElBitLoRecibeTodoYLasNuevasSoloCuatro() {
        val gente = (0 until 8).map { conVideo(LETRAS[it], it + 1) }
        val conCamara = gente.take(6)
        val vieja = gente[6]
        val nueva = gente[7]
        vieja.gestor.pruebaVersionSinElBit = true
        bus.grabar = true
        salaDe(*gente.toTypedArray())
        for (p in conCamara) assertEquals(CamaraSala.ENCENDIDA, p.gestor.camara(true))
        Thread.sleep(PLAZOS.asentarCamaraMs + 1500)
        // La vieja nunca dice «no me la mandes»: le llegan las seis (como antes con todas); pinta cuatro.
        assertEquals(6, camarasQueLlegan(vieja, 1500).size)
        assertTrue(vieja.video!!.abiertos.size <= GestorSala.MAX_CAMARAS, "pinta ${vieja.video!!.abiertos.size}")
        assertEquals(4, camarasQueLlegan(nueva, 1500).size)
        // Y si la vieja tiene cámara, no mira el bit: se la manda a todos; quien la recibe de más no la descodifica.
        assertEquals(CamaraSala.ENCENDIDA, vieja.gestor.camara(true))
        Thread.sleep(PLAZOS.asentarCamaraMs + 1500)
        assertEquals((gente - vieja).map { it.nombre }.toSet(), aQuienLeSale(vieja, 1500))
        assertTrue(nueva.video!!.abiertos.size <= GestorSala.MAX_CAMARAS, "la nueva pinta ${nueva.video!!.abiertos.size}")
    }

    @Test
    fun lasPantallasSiguenConSuTopeYPasarAEscucharApagaCamaraYPantalla() {
        val gente = (0 until 6).map { conVideo(LETRAS[it], it + 1) }
        val (ana, bruno) = gente[0] to gente[1]
        salaDe(*gente.toTypedArray())
        // Cinco cámaras: ya se puede.
        for (p in gente.take(5)) assertEquals(CamaraSala.ENCENDIDA, p.gestor.camara(true))
        // Cuatro pantallas sí; la quinta, no (el bit no corta las pantallas: siguen con su tope).
        for (p in gente.take(4)) assertEquals(CamaraSala.ENCENDIDA, p.gestor.pantalla(FuenteDePrueba))
        assertTrue(esperar(4000) { gente[4].activa()!!.participantes.count { it.pantalla } == 4 })
        assertEquals(CamaraSala.COMPLETO, gente[4].gestor.pantalla(FuenteDePrueba))
        assertFalse(gente[4].activa()!!.puedoCompartirPantalla)
        assertTrue(gente[4].activa()!!.camara, "su cámara, encendida igual")
        // Bruno pasa a escuchar: se le apagan las dos.
        assertTrue(bruno.gestor.pasarAEscuchar())
        assertFalse(bruno.video!!.pantallaViva)
        assertFalse(bruno.video!!.camaraViva)
        assertEquals(CamaraSala.NO_HABLAS, bruno.gestor.pantalla(FuenteDePrueba))
        assertTrue(esperar(4000) { camaraDe(ana, bruno)?.let { !it.camara && !it.pantalla } == true })
        // Ya hay sitio para una pantalla más.
        assertTrue(esperar(4000) { gente[4].activa()!!.puedoCompartirPantalla })
    }

    // ---------------- Compartir pantalla (bloque 6) ----------------

    private object FuenteDePrueba : FuentePantalla

    @Test
    fun laPantallaVaPorSuPropioFlujoJuntoALaCamaraYApagarUnaNoApagaLaOtra() {
        val (ana, bruno, carla) = Triple(conVideo('a', 1), conVideo('b', 2), conVideo('c', 4))
        bus.grabar = true
        salaDe(ana, bruno, carla)
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.camara(true))
        assertTrue(esperar(6000) { bruno.video!!.de(ana.nombre) >= 10 && bruno.video!!.marcaDe[ana.nombre] == 1 })
        assertEquals(false, camaraDe(bruno, ana)?.pantalla)

        // Ana comparte además su pantalla (opción B): la cámara sigue. La persona impaciente: cuatro pulsaciones, una.
        repeat(4) { assertEquals(CamaraSala.ENCENDIDA, ana.gestor.pantalla(FuenteDePrueba)) }
        assertEquals(1, ana.video!!.arranquesPantalla.get())
        assertTrue(ana.video!!.camaraViva, "la cámara sigue encendida")
        assertTrue(ana.activa()!!.let { it.camara && it.pantalla && it.camaras == 2 })
        assertTrue(esperar(4000) { listOf(bruno, carla).all { camaraDe(it, ana)?.let { p -> p.camara && p.pantalla } == true } },
            "Bruno ve ${camaraDe(bruno, ana)} · Carla ve ${camaraDe(carla, ana)}")
        assertTrue(listOf(bruno, carla).all { it.activa()!!.camaras == 2 }, "cuentan como dos de las cuatro")
        assertTrue(esperar(2000) { bruno.eventos.any { it == EventoSala.Pantalla(ana.nombre, true) } })
        // Quien mira ve las dos imágenes de Ana: la cámara (marca 1) y la pantalla (marca 1 + 64), cada una por su lado.
        // Los claves de la pantalla (60 000 B) son mayores que la cola del emisor (43 840): llegan porque no se le da
        // otro fotograma hasta que el anterior ha salido entero.
        val camaraAntes = bruno.video!!.de(ana.nombre)
        assertTrue(esperar(10_000) { bruno.video!!.dePantalla(ana.nombre) >= 40 && bruno.video!!.marcaPantallaDe[ana.nombre] == 65 },
            "Bruno pinta ${bruno.video!!.dePantalla(ana.nombre)} de la pantalla de Ana")
        assertTrue(bruno.video!!.de(ana.nombre) >= camaraAntes + 40, "la cámara se sigue pintando a la vez")
        assertEquals(1, bruno.video!!.marcaDe[ana.nombre])
        assertTrue(carla.video!!.dePantalla(ana.nombre) >= 10)
        assertTrue(ana.video!!.esperasPantalla.get() > 0, "la pantalla esperó al cable")
        // En el cable, dos flujos de Ana hacia Bruno, al mismo ritmo cada uno (un mensaje de 2 200 B cada 100 ms).
        bus.cable.clear()
        Thread.sleep(2_000)
        val camaraEnCable = bus.cable.count { it.first == ana.nombre && it.second == bruno.nombre && it.third[0] == GestorSala.VIDEO }
        val pantallaEnCable = bus.cable.count { it.first == ana.nombre && it.second == bruno.nombre && it.third[0] == GestorSala.VIDEO_PANTALLA }
        assertTrue(camaraEnCable in 15..25 && pantallaEnCable in 15..25, "cámara $camaraEnCable y pantalla $pantallaEnCable mensajes en 2 s")

        // Apaga la cámara: la pantalla sigue.
        assertEquals(CamaraSala.APAGADA, ana.gestor.camara(false))
        assertFalse(ana.video!!.camaraViva)
        assertTrue(ana.video!!.pantallaViva)
        assertTrue(esperar(4000) { camaraDe(bruno, ana)?.let { !it.camara && it.pantalla } == true && bruno.activa()!!.camaras == 1 })
        val pantallaAntes = bruno.video!!.dePantalla(ana.nombre)
        assertTrue(esperar(6000) { bruno.video!!.dePantalla(ana.nombre) >= pantallaAntes + 5 }, "la pantalla sigue llegando")
        // Vuelve la cámara y deja de compartir: la cámara sigue.
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.camara(true))
        assertEquals(CamaraSala.APAGADA, ana.gestor.pantalla(null))
        assertFalse(ana.video!!.pantallaViva)
        assertTrue(ana.video!!.camaraViva)
        assertTrue(ana.activa()!!.let { it.camara && !it.pantalla && it.camaras == 1 })
        assertTrue(esperar(4000) { camaraDe(bruno, ana)?.let { it.camara && !it.pantalla } == true })
        assertTrue(esperar(2000) { bruno.eventos.any { it == EventoSala.Pantalla(ana.nombre, false) } })
        val camaraDespues = bruno.video!!.de(ana.nombre)
        assertTrue(esperar(6000) { bruno.video!!.de(ana.nombre) >= camaraDespues + 10 }, "la cámara sigue llegando")
    }

    @Test
    fun quienNoPintaVideoSigueEnLaSalaConVozYNadieLeMandaNinguno() {
        // El snap (sin H.264) o una versión anterior a la fase 4: no dice «puedo ver vídeo» al enlazarse.
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        val sin = persona('f', 4)
        bus.grabar = true
        salaDe(ana, bruno, sin)
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.camara(true))
        assertEquals(CamaraSala.ENCENDIDA, bruno.gestor.camara(true))
        assertTrue(
            esperar(6000) { ana.video!!.de(bruno.nombre) >= 15 && bruno.video!!.de(ana.nombre) >= 15 },
            "entre los que pintan, el vídeo va: Ana pinta ${ana.video!!.de(bruno.nombre)} de Bruno y Bruno ${bruno.video!!.de(ana.nombre)} de Ana; " +
                "Ana ve ${ana.activa()} · Bruno ve ${bruno.activa()} · vídeo en el cable ${bus.cable.filter { it.third[0] == GestorSala.VIDEO }.groupingBy { it.first.take(1) + ">" + it.second.take(1) }.eachCount()}",
        )
        // A quien no lo pinta no le ha salido ni un mensaje de vídeo, de ninguno de los dos.
        assertEquals(0, bus.cable.count { it.second == sin.nombre && it.third[0] == GestorSala.VIDEO })
        assertTrue(bus.cable.any { it.second == bruno.nombre && it.third[0] == GestorSala.VIDEO })
        // Para él es una llamada de voz: oye a los dos, no ve cámaras, y la suya dice «No disponible».
        assertTrue(esperar(3000) { sin.medios.ultimoOido == oye(1, 2) && ana.medios.ultimoOido == oye(2, 4) })
        val a = sin.activa()!!
        assertFalse(a.videoDisponible)
        assertEquals(0, a.participantes.count { it.camara || it.videoNoDisponible })
        assertEquals(CamaraSala.NO_DISPONIBLE, sin.gestor.camara(true))
        // Y los demás lo ven hablando, sin cámara, y siguen contando dos cámaras.
        assertEquals(false, camaraDe(ana, sin)?.camara)
        assertEquals(2, ana.activa()!!.camaras)
        assertEquals(setOf(ana.nombre, bruno.nombre), sin.enCurso())
    }

    @Test
    fun siNoSePuedeAbrirElTercerDescodificadorEsaCamaraSePintaNoDisponibleYLaLlamadaSigue() {
        val (ana, bruno, carla) = Triple(conVideo('a', 1), conVideo('b', 2), conVideo('c', 4))
        // El aparato de Dani solo puede abrir dos descodificadores a la vez.
        val dani = conVideo('d', 8, maxDescodificadores = 2)
        salaDe(ana, bruno, carla, dani)
        for (p in listOf(ana, bruno)) assertEquals(CamaraSala.ENCENDIDA, p.gestor.camara(true))
        assertTrue(esperar(6000) { dani.video!!.de(ana.nombre) >= 10 && dani.video!!.de(bruno.nombre) >= 10 })
        assertEquals(CamaraSala.ENCENDIDA, carla.gestor.camara(true))
        // La tercera no cabe: su tesela dice «Cámara no disponible», las otras dos siguen pintándose y la voz de los tres se oye.
        assertTrue(esperar(6000) { camaraDe(dani, carla)?.videoNoDisponible == true }, "Dani ve a Carla como ${camaraDe(dani, carla)}")
        assertEquals(true, camaraDe(dani, carla)?.camara)
        assertEquals(0, dani.video!!.de(carla.nombre))
        val antes = dani.video!!.de(ana.nombre)
        assertTrue(esperar(3000) { dani.video!!.de(ana.nombre) >= antes + 10 }, "la de Ana se sigue pintando")
        assertEquals(false, camaraDe(dani, ana)?.videoNoDisponible)
        assertTrue(esperar(3000) { dani.medios.ultimoOido == oye(1, 2, 4) }, "se oye a los tres: ${dani.medios.ultimoOido}")
        assertEquals(null, dani.fin())
        assertEquals(3, dani.activa()!!.camaras, "las cámaras encendidas son tres, las pinte o no")
        // No se insiste: tras el primer intento fallido no se le vuelve a dar ese vídeo al descodificador.
        val rechazos = dani.video!!.rechazados.get()
        Thread.sleep(700)
        assertEquals(rechazos, dani.video!!.rechazados.get())
        // Los demás, que sí pueden, la ven.
        assertTrue(esperar(4000) { ana.video!!.de(carla.nombre) >= 10 })
        // Ana apaga la suya: queda un descodificador libre y la de Carla pasa a pintarse.
        ana.gestor.camara(false)
        assertTrue(esperar(8000) { dani.video!!.de(carla.nombre) >= 10 && camaraDe(dani, carla)?.videoNoDisponible == false },
            "la de Carla: ${dani.video!!.de(carla.nombre)} ${camaraDe(dani, carla)}")
    }

    @Test
    fun alRehacerseElDescodificadorAlGirarSePideUnClaveYSeVuelveAVerSinEsperarAlPeriodico() {
        // 02-12-2026 (Android, sala, al girar: hasta 85 s en negro). Claves periódicos cada 40 s: sin pedirlo, Bruno
        // tendría que esperarlos para volver a ver a Ana.
        val (ana, bruno) = conVideo('a', 1, claveCada = 600) to conVideo('b', 2, claveCada = 600)
        salaDe(ana, bruno)
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.camara(true))
        assertTrue(esperar(6000) { bruno.video!!.de(ana.nombre) >= 10 })
        // En reposo nadie pide claves por esto.
        Thread.sleep(1500)
        val enReposo = ana.video!!.clavesPedidas.get()
        Thread.sleep(2000)
        assertEquals(enReposo, ana.video!!.clavesPedidas.get(), "en reposo no se piden claves")
        // Bruno gira: su descodificador de Ana se rehace y espera un clave. Una petición, y vuelve a verla enseguida.
        val antes = bruno.video!!.de(ana.nombre)
        val t = System.currentTimeMillis()
        bruno.video!!.rehacer(ana.nombre)
        assertTrue(esperar(4000) { bruno.video!!.de(ana.nombre) >= antes + 5 }, "vuelve a ver a Ana sin esperar al periódico")
        val tarda = System.currentTimeMillis() - t
        Thread.sleep(1500)
        val unaVez = ana.video!!.clavesPedidas.get() - enReposo
        assertTrue(unaVez in 1..2, "una petición por el giro, no una por fotograma: $unaVez")
        // Si el clave no llega (o no vale), se sigue pidiendo, pero como mucho una vez por segundo: 3,5 s, de 2 a 5.
        val antesDeLaFalta = ana.video!!.clavesPedidas.get()
        bruno.video!!.ignorarClaves = true
        bruno.video!!.rehacer(ana.nombre)
        Thread.sleep(3500)
        bruno.video!!.ignorarClaves = false
        val enLaFalta = ana.video!!.clavesPedidas.get() - antesDeLaFalta
        assertTrue(enLaFalta in 2..5, "una falta de 3,5 s pide entre 2 y 5 veces: $enLaFalta")
        assertTrue(esperar(4000) { bruno.video!!.rehechos.isEmpty() }, "y en cuanto llega uno, vuelve")
        println("giro: vuelve en $tarda ms con $unaVez petición(es); falta de 3,5 s: $enLaFalta peticiones")
    }

    @Test
    fun alRehacerseElDescodificadorDeUnaPantallaSePideSuClaveYSeVuelveAVer() {
        // 02-12-2026 (final-10): en Android, al cambiar de sitio la pantalla compartida (de la tira al escenario, o al
        // volver de «Pantalla completa»), su descodificador se rehace y espera un clave. La pantalla solo saca claves al
        // empezar y cuando se le piden: sin pedirlo, quien mira se queda en negro.
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        salaDe(ana, bruno)
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.pantalla(FuenteDePrueba))
        assertTrue(esperar(10_000) { bruno.video!!.dePantalla(ana.nombre) >= 20 }, "Bruno ve la pantalla de Ana")
        Thread.sleep(1500)
        val enReposo = ana.video!!.clavesPantallaPedidas.get()
        Thread.sleep(2000)
        assertEquals(enReposo, ana.video!!.clavesPantallaPedidas.get(), "en reposo no se piden claves de pantalla")
        // Bruno la cambia de sitio: su descodificador se rehace. Una petición, y vuelve a verse.
        val antes = bruno.video!!.dePantalla(ana.nombre)
        val t = System.currentTimeMillis()
        bruno.video!!.rehacerPantalla(ana.nombre)
        assertTrue(esperar(6000) { bruno.video!!.dePantalla(ana.nombre) >= antes + 5 }, "vuelve a ver la pantalla de Ana")
        val tarda = System.currentTimeMillis() - t
        Thread.sleep(1500)
        val pedidas = ana.video!!.clavesPantallaPedidas.get() - enReposo
        assertTrue(pedidas in 1..3, "una petición (o pocas: una por segundo como mucho), no una por fotograma: $pedidas")
        println("pantalla: vuelve en $tarda ms con $pedidas petición(es)")
    }

    @Test
    fun laCamaraEsDeQuienHablaQuienEscuchaLasVeYAlPasarAEscucharSeApaga() {
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        val oyente = conVideo('f', 4)
        red.soloLectura.add(oyente.nombre)
        salaDe(ana, bruno, oyente)
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.camara(true))
        assertEquals(CamaraSala.ENCENDIDA, bruno.gestor.camara(true))
        // Quien escucha (aquí, en solo lectura) ve las cámaras de quienes hablan y no puede encender la suya.
        assertTrue(esperar(6000) { oyente.video!!.de(ana.nombre) >= 10 && oyente.video!!.de(bruno.nombre) >= 10 })
        assertFalse(oyente.activa()!!.hablo)
        assertFalse(oyente.activa()!!.puedoEncenderCamara)
        assertEquals(CamaraSala.NO_HABLAS, oyente.gestor.camara(true))
        assertEquals(0, oyente.video!!.arranquesCamara.get())
        // Bruno pasa a escuchar: su cámara se apaga sola, y los demás dejan de contarla.
        assertTrue(bruno.gestor.pasarAEscuchar())
        assertFalse(bruno.video!!.camaraViva)
        assertFalse(bruno.activa()!!.camara)
        assertTrue(esperar(3000) { ana.activa()!!.camaras == 1 && oyente.activa()!!.camaras == 1 }, "queda la de Ana")
        assertEquals(false, camaraDe(ana, bruno)?.camara)
        // Y la de Ana la siguen viendo los dos que escuchan.
        val antes = bruno.video!!.de(ana.nombre)
        assertTrue(esperar(3000) { bruno.video!!.de(ana.nombre) >= antes + 10 })
    }

    @Test
    fun laVideollamadaSeAnunciaComoTalYSoloQuienLaEmpiezaEntraConLaCamaraEncendida() {
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        val sin = persona('f', 4)
        // O217: el timbre dice si la llamada lleva vídeo, para que el aviso y el diálogo lo digan.
        val timbreConVideo = CopyOnWriteArrayList<Boolean>()
        bruno.gestor.alTimbre = { _, _, _, conVideo -> timbreConVideo.add(conVideo) }
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO, timbrar = listOf(bruno.nombre), conVideo = true))
        assertTrue(esperar(3000) { timbreConVideo.toList() == listOf(true) }, "el timbre de la videollamada dijo $timbreConVideo")
        assertTrue(esperar(3000) { red.marcasAnuncio.isNotEmpty() })
        assertEquals(Grupo.SALA_MARCA_VIDEO, red.marcasAnuncio.first())
        assertTrue(esperar(2000) { red.enviados.any { it.second == bruno.nombre && (it.third as? SalaPayload.Timbre)?.marcas == (SalaPayload.MARCA_HABLANTE or SalaPayload.MARCA_MANDO_VIDEO) } })
        assertTrue(ana.activa()!!.conVideo)
        // Sola, su cámara aún no emite a nadie. Entra Bruno, y se enciende.
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre), conVideo = true))
        assertTrue(esperar(6000) { ana.activa()?.camara == true }, "la cámara de quien empezó la videollamada")
        assertEquals(1, ana.video!!.arranquesCamara.get())
        assertTrue(esperar(6000) { bruno.video!!.de(ana.nombre) >= 10 })
        // Quien se une entra con la suya apagada: la enciende él si quiere.
        assertTrue(bruno.activa()!!.conVideo)
        assertFalse(bruno.activa()!!.camara)
        assertEquals(0, bruno.video!!.arranquesCamara.get())
        // Quien no tiene vídeo, si la empieza «con vídeo», empieza una llamada de voz: no la anuncia como lo que no es.
        ana.gestor.salir(); bruno.gestor.salir()
        red.marcasAnuncio.clear()
        assertTrue(esperar(2000) { sin.gestor.estado is EstadoSala.Libre })
        assertEquals(EntrarSala.HECHO, sin.gestor.empezar(GRUPO, conVideo = true))
        assertTrue(esperar(3000) { red.marcasAnuncio.isNotEmpty() })
        assertEquals(0, red.marcasAnuncio.first())
        assertFalse(sin.activa()!!.conVideo)
    }

    @Test
    fun siLaCamaraNoArrancaSeDiceYLaLlamadaSigue() {
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        salaDe(ana, bruno)
        ana.video!!.sinCamara = true
        assertEquals(CamaraSala.SIN_CAMARA, ana.gestor.camara(true))
        assertTrue(ana.eventos.any { it is EventoSala.SinCamara })
        assertFalse(ana.activa()!!.camara)
        assertEquals(0, bruno.activa()!!.camaras)
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1) })
        // Bruno sí puede, y Ana lo ve aunque su cámara no vaya.
        assertEquals(CamaraSala.ENCENDIDA, bruno.gestor.camara(true))
        assertTrue(esperar(6000) { ana.video!!.de(bruno.nombre) >= 10 })
    }

    @Test
    fun elVideoLlegaEnOrdenAunqueUnCaminoTardeMasQueElOtro() {
        // Visto por Tor el 27-11 (seis en la sala, cuatro cámaras): la voz, perfecta; del vídeo, el 51 %. Y partido
        // en dos: de quien había CONECTADO llegaba el 81–97 %; de quien ATENDÍA (los caminos del otro, en su onion de
        // sala), entre el 0 y el 49 %. Quien atiende repartía los mensajes de vídeo por turno entre los dos caminos
        // del enlace; cada camino es un circuito y no tardan lo mismo, así que llegaban desordenados, y el receptor
        // del encuadre tira lo que llega tarde y pide un fotograma clave. El bus de estas pruebas entregaba al
        // instante y no lo veía: aquí el segundo camino tarda 150 ms más.
        val (ana, bruno) = conVideo('a', 1) to conVideo('b', 2)
        salaDe(ana, bruno)
        assertTrue(esperar(3000) { camaraDe(ana, bruno)?.caminos == 2 && camaraDe(bruno, ana)?.caminos == 2 })
        bus.retrasoDeCamino = { camino -> if (camino % 2 == 1) 150L else 0L }
        // Los dos sentidos: Ana atiende (Bruno conectó con su onion) y Bruno conectó.
        assertEquals(CamaraSala.ENCENDIDA, ana.gestor.camara(true))
        assertEquals(CamaraSala.ENCENDIDA, bruno.gestor.camara(true))
        esperar(4000) { bruno.video!!.de(ana.nombre) >= 5 && ana.video!!.de(bruno.nombre) >= 5 }
        val (emitidosA, pintadosA) = ana.video!!.emitidos.get() to bruno.video!!.de(ana.nombre)
        val (emitidosB, pintadosB) = bruno.video!!.emitidos.get() to ana.video!!.de(bruno.nombre)
        Thread.sleep(6_000)
        val deAna = (bruno.video!!.de(ana.nombre) - pintadosA) * 100 / (ana.video!!.emitidos.get() - emitidosA)
        val deBruno = (ana.video!!.de(bruno.nombre) - pintadosB) * 100 / (bruno.video!!.emitidos.get() - emitidosB)
        assertTrue(deAna >= 90, "de la cámara de Ana (que atiende) llegó el $deAna %; claves pedidas: ${ana.video!!.clavesPedidas.get()}")
        assertTrue(deBruno >= 90, "de la cámara de Bruno (que conectó) llegó el $deBruno %; claves pedidas: ${bruno.video!!.clavesPedidas.get()}")
        // Y la voz, que va por los dos caminos, ni se entera.
        assertEquals(oye(2), ana.medios.ultimoOido)
        assertEquals(oye(1), bruno.medios.ultimoOido)
    }

    @Test
    fun alOyenteCuyoPrimerEnlaceNoConectaNoSeLeDaElDirectoPorTerminado() {
        // Visto por Tor el 26-11 (un directo a ocho oyentes): al séptimo no le conectó el primer intento, a los
        // 60 s el gestor lo rehízo y, con el enlace nuevo aún sin clave, la regla de «pulsé Unirse y nadie
        // contesta» le dio el directo por terminado. Quien emite SÍ había contestado: lo que toca es reintentar.
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(listOf(bruno.nombre)))
        assertTrue(esperar(3000) { red.avisosDirecto.size == 1 })
        // Bruno no llega al onion de Ana: la señalización pasa (va por el ratchet), los caminos no. Y la
        // señalización tarda, como por Tor: con ella instantánea el enlace rehecho vuelve a tener clave en
        // milisegundos y el fallo no se ve (comprobado: sin el arreglo, la prueba sin retraso pasaba).
        red.retrasoMs = 500
        bus.aislados.add(bruno.nombre)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirseADirecto(ana.nombre, idSala(ana)))
        // Pasa el plazo de «nadie contesta» (y el primer reintento del enlace) y Bruno sigue dentro, conectando.
        Thread.sleep(PLAZOS.unirseMs + 1_200)
        assertEquals(null, bruno.fin(), "se le dio por terminado con quien emite contestándole")
        assertEquals(EstadoEnlace.CONECTANDO, bruno.estadoDe(ana.nombre))
        assertTrue(red.enviados.count { it.first == bruno.nombre && it.third is SalaPayload.Entro } >= 2, "no reintentó")
        // Vuelve la red: el siguiente intento conecta y oye el directo.
        bus.aislados.remove(bruno.nombre)
        assertTrue(esperar(12_000) { bruno.enCurso() == setOf(ana.nombre) && bruno.medios.ultimoOido == oye(1) }, "Bruno: ${bruno.fin()} ${bruno.activa()?.participantes}")
        assertEquals(setOf(bruno.nombre), ana.enCurso())
        // Y si no vuelve nunca, se acaba diciendo que se ha cortado (no «ha terminado»): otro oyente, sin red.
        val carla = persona('c', 4)
        ana.gestor.salir()
        assertTrue(esperar(3000) { bruno.fin() == FinSala.TERMINADA })
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(listOf(carla.nombre)))
        assertTrue(esperar(3000) { ana.activa() != null && red.avisosDirecto.count { it.second == carla.nombre } == 1 })
        bus.aislados.add(carla.nombre)
        assertEquals(EntrarSala.HECHO, carla.gestor.unirseADirecto(ana.nombre, idSala(ana)))
        assertTrue(esperar(PLAZOS.enlaceMs * 8) { carla.fin() == FinSala.CORTADA }, "Carla: ${carla.fin()} ${carla.activa()?.participantes}")
    }

    @Test
    fun unDirectoAguantaTreintaYUnOyentesYAlSiguienteLeDiceQueEstaLleno() {
        // Los topes (§5.1): 32 en la sala contando a quien emite. Un directo son 1 y hasta 31 oyentes.
        val ana = persona('a', 1)
        val oyentes = (0 until 32).map { Persona("%016x".format(0x1000 + it) + "0".repeat(16), 2).also { p -> personas.add(p) } }
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO, directo = true))
        assertTrue(esperar(3000) { red.anuncios.isNotEmpty() })
        val sala = idSala(ana)
        for (o in oyentes.take(31)) assertEquals(EntrarSala.HECHO, o.gestor.unirse(GRUPO, sala, listOf(ana.nombre), directoDe = ana.nombre))
        assertTrue(esperar(30_000) { ana.enCurso().size == 31 && oyentes.take(31).all { it.medios.ultimoOido == oye(1) } }, "en curso: ${ana.enCurso().size}")
        assertEquals(31, ana.activa()!!.oyentes)
        // Cada oyente tiene un solo enlace y ve a los otros treinta escuchando.
        assertTrue(esperar(6000) { oyentes[7].activa()!!.participantes.count { it.estado == EstadoEnlace.ESCUCHA } == 30 },
            "el octavo ve ${oyentes[7].activa()!!.participantes.size}")
        assertEquals(setOf(ana.nombre), oyentes[7].enCurso())
        // El siguiente no cabe, y se le dice con el tope.
        val ultimo = oyentes[31]
        assertEquals(EntrarSala.HECHO, ultimo.gestor.unirse(GRUPO, sala, listOf(ana.nombre), directoDe = ana.nombre))
        assertTrue(esperar(4000) { ultimo.fin() == FinSala.LLENA }, "el 32: ${ultimo.fin()}")
        assertEquals(GestorSala.MAX_PERSONAS, (ultimo.estados.last { it is EstadoSala.Terminada } as EstadoSala.Terminada).tope)
        assertEquals(31, ana.enCurso().size)
    }

    @Test
    fun unDirectoParaContactosAvisaComoMuchoATreintaYUno() {
        val ana = persona('a', 1)
        val contactos = (0 until 40).map { "%016x".format(0x2000 + it) + "0".repeat(16) }
        assertEquals(EntrarSala.HECHO, ana.gestor.empezarDirecto(contactos))
        assertTrue(esperar(4000) { red.avisosDirecto.size == 31 }, "avisos: ${red.avisosDirecto.size}")
        Thread.sleep(300)
        assertEquals(31, red.avisosDirecto.size)
        // Sin nadie a quien avisar (nadie con las llamadas activadas en los dos lados) no hay directo.
        val bruno = persona('b', 2)
        red.sinLlamadas.add(setOf(bruno.nombre, ana.nombre))
        assertEquals(EntrarSala.SIN_CONTACTOS, bruno.gestor.empezarDirecto(listOf(ana.nombre)))
        assertEquals(EstadoSala.Libre, bruno.gestor.estado)
        // Y sin micrófono no se emite: ni para contactos ni para un grupo.
        val carla = persona('c', 4)
        carla.medios.hayMicro = false
        assertEquals(EntrarSala.SIN_MICRO, carla.gestor.empezarDirecto(listOf(bruno.nombre)))
        assertEquals(EntrarSala.SIN_MICRO, carla.gestor.empezar(GRUPO, directo = true))
        assertEquals(EstadoSala.Libre, carla.gestor.estado)
    }

    // ---------------- Convivencia con las llamadas 1:1 (§6.6) ----------------

    @Test
    fun unaLlamadaEntranteDuranteUnaSalaDaOcupadoYEnUnaLlamadaNoSeEntra() {
        val turno = TurnoDeVoz()
        val (ana, bruno) = persona('a', 1, turno) to persona('b', 2)
        val senalizado = CopyOnWriteArrayList<LlamadaPayload.Mensaje>()
        val anotadas = CopyOnWriteArrayList<String>()
        val llamadas = GestorLlamadas(
            object : SenalizacionLlamadas {
                override fun aceptaLlamadas(peerId: String) = true
                override fun enviar(peerId: String, mensaje: LlamadaPayload.Mensaje) { senalizado.add(mensaje) }
                override fun anotar(peerId: String, saliente: Boolean, resultado: String, segundos: Long, conVideo: Boolean) { anotadas.add(resultado) }
            },
            bus.transporte(ana.nombre), { error("no debe abrir medios") }, turno = turno,
        )
        salaDe(ana, bruno)
        // Carla llama a Ana por privado mientras Ana está en la sala.
        llamadas.alRecibir(id('c'), LlamadaPayload.Oferta(ByteArray(16) { 3 }, false, ByteArray(32) { 1 }, ByteArray(32) { 2 }, "b".repeat(56)))
        assertTrue(esperar(2000) { senalizado.any { it is LlamadaPayload.Ocupado } }, "no contestó OCUPADO: $senalizado")
        assertEquals(listOf("perdida"), anotadas.toList())
        assertEquals(EstadoLlamada.Libre, llamadas.estado)
        // Y desde la sala no se puede llamar.
        assertFalse(llamadas.llamar(id('c')))
        assertEquals(setOf(bruno.nombre), ana.enCurso(), "la sala sigue")
        // Al salir de la sala el turno queda libre: ya se puede llamar; y con la llamada en marcha no se entra en una sala.
        ana.gestor.salir()
        assertTrue(llamadas.llamar(id('c')))
        assertEquals(EntrarSala.EN_OTRA_LLAMADA, ana.gestor.empezar(GRUPO))
        llamadas.colgar()
        assertTrue(esperar(2000) { llamadas.estado == EstadoLlamada.Libre })
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
    }

    @Test
    fun elTimbreSoloSuenaAQuienSeEligeYNoEnOtraLlamada() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val suena = CopyOnWriteArrayList<String>()
        val conVideo = CopyOnWriteArrayList<Boolean>()
        bruno.gestor.alTimbre = { g, _, de, v -> suena.add("bruno:$g:$de"); conVideo.add(v) }
        carla.gestor.alTimbre = { g, _, de, _ -> suena.add("carla:$g:$de") }
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO, timbrar = listOf(bruno.nombre)))
        assertTrue(esperar(3000) { suena.isNotEmpty() })
        Thread.sleep(300)
        assertEquals(listOf("bruno:$GRUPO:${ana.nombre}"), suena.toList())
        assertEquals(listOf(false), conVideo.toList(), "una llamada de voz no se anuncia como videollamada (O217)")
        assertEquals(1, red.enviados.count { it.third is SalaPayload.Timbre })
        // A quien ya está en una llamada no le suena otra: queda la tarjeta en su chat.
        bruno.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre))
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) })
        bruno.gestor.alRecibir(carla.nombre, SalaPayload.Timbre(ByteArray(16) { 9 }, SalaPayload.huellaGrupo(GRUPO), 1))
        Thread.sleep(200)
        assertEquals(1, suena.size)
    }

    // ---------------- El fin de la llamada cuando los últimos cuelgan a la vez (O213) ----------------

    /**
     * Los de [gente] cuelgan a la vez. Lo que va por los enlaces y por el
     * ratchet tarda (por Tor son segundos; aquí, 300 ms), así que al colgar
     * ninguno ha visto irse a los demás: todos «dejan a alguien dentro».
     */
    private fun cuelganALaVez(vararg gente: Persona) {
        bus.retrasoDeCamino = { 300L }
        red.retrasoMs = 300
        val salida = java.util.concurrent.CountDownLatch(1)
        val hilos = gente.map { p -> thread { salida.await(); p.gestor.salir() } }
        salida.countDown()
        hilos.forEach { it.join() }
        for (p in gente) assertEquals(FinSala.SALIDA, p.fin())
    }

    private fun terminas() = red.anuncios.filter { it.second == Grupo.SALA_TERMINA }

    private fun entrosDe(quien: Persona) =
        red.enviados.filter { it.first == quien.nombre && it.third is SalaPayload.Entro }.groupingBy { it.second.take(2) }.eachCount()

    @Test
    fun siLosUltimosCuelganALaVezElFinSeAnunciaIgual() {
        // «Venga, adiós»: los tres cuelgan en el mismo segundo. Cada uno, al salir, ve a los otros dos dentro.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        cuelganALaVez(ana, bruno, carla)
        assertTrue(esperar(4000) { terminas().isNotEmpty() }, "alguien anuncia que la llamada ha terminado: ${red.anuncios}")
        // Lo dice una sola: la del peer_id menor, en cuanto los otros dos le dicen que también se han ido.
        // Bruno y Carla le ceden el turno, y cuando les toca la tarjeta ya está cerrada.
        Thread.sleep(PLAZOS.cederFinMs * 2 + 800)
        assertEquals(listOf(ana.nombre to Grupo.SALA_TERMINA), terminas())
        assertTrue(red.cerradasSinAnuncio.isEmpty())
        // Ya nadie «dejó a alguien dentro»: ni se ofrece volver, ni se le dice a quien pregunte.
        for (p in listOf(ana, bruno, carla)) assertFalse(p.gestor.puedoVolver(sala), "${p.nombre.take(2)} cree que puede volver")
        red.enviados.clear()
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        assertTrue(esperar(2500) { dani.fin() == FinSala.TERMINADA }, "Dani: ${dani.fin()}")
        // Ana contesta «ya no estoy» sin lista, que en el cable es lo mismo que diría si hubiera reiniciado la app y no
        // supiera nada (O226): antes de darla por terminada se pregunta, una vez, a los otros dos. (Antes de O226: solo a Ana.)
        assertEquals(mapOf("aa" to 1, "bb" to 1, "cc" to 1), entrosDe(dani))
        assertEquals(emptyList(), (red.enviados.first { it.first == ana.nombre && it.third is SalaPayload.No }.third as SalaPayload.No).dentro)
    }

    @Test
    fun siCuelganDosALaVezYQuedaOtroDentroElFinLoDiceElUltimoYNadieMas() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        cuelganALaVez(ana, bruno)
        // A Ana le llega el adiós de Bruno y a Bruno el de Ana, pero los dos dejaron dentro a Carla, que no ha dicho nada.
        assertTrue(esperar(3000) { carla.enCurso().isEmpty() })
        Thread.sleep(PLAZOS.cederFinMs + 600)
        assertTrue(terminas().none { it.first != carla.nombre }, "nadie que dejó a alguien dentro dice que ha terminado: ${terminas()}")
        // Y siguen sabiendo a quién dejaron: por ella se vuelve.
        assertTrue(ana.gestor.puedoVolver(sala) && bruno.gestor.puedoVolver(sala))
        // Carla se queda sola, al rato se acaba y lo dice ella.
        assertTrue(esperar(5000) { carla.fin() == FinSala.SOLO }, "Carla: ${carla.fin()}")
        Thread.sleep(PLAZOS.cederFinMs + 600)
        assertEquals(listOf(carla.nombre to Grupo.SALA_TERMINA), terminas())
    }

    @Test
    fun siQuienIbaDelanteNoLoDiceLoDiceElSiguienteYSoloEl() {
        // Ana tiene el árbol de antes del arreglo: cuelga a la vez que los otros y no anuncia nada.
        // Bruno le cede el turno; pasado el plazo la tarjeta sigue abierta y lo dice él. Carla, que va detrás, ya no.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        ana.gestor.pruebaComoAntesDeO213 = true
        salaDe(ana, bruno, carla)
        cuelganALaVez(ana, bruno, carla)
        Thread.sleep(PLAZOS.cederFinMs / 2)
        assertTrue(terminas().isEmpty(), "antes de su turno nadie dice nada: ${terminas()}")
        assertTrue(esperar(PLAZOS.cederFinMs + 1500) { terminas().isNotEmpty() })
        Thread.sleep(PLAZOS.cederFinMs * 2 + 800)
        assertEquals(listOf(bruno.nombre to Grupo.SALA_TERMINA), terminas())
    }

    @Test
    fun conDosSinSesionEntreSiQueCuelganALaVezElFinLoDiceQuienLosTeniaALosDos() {
        // Ana y Carla solo se conocen por el grupo y no tienen sesión: en la llamada no se oían, y al irse
        // ninguna puede decirle a la otra que se va. Bruno sí lo oye de las dos.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        red.sinSesion.add(setOf(ana.nombre, carla.nombre))
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.any { it == ana.nombre to Grupo.SALA_EMPIEZA } })
        bruno.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre))
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) })
        carla.gestor.unirse(GRUPO, idSala(ana), listOf(bruno.nombre))
        assertTrue(esperar(5000) { carla.enCurso() == setOf(bruno.nombre) && carla.estadoDe(ana.nombre) == EstadoEnlace.SIN_SESION && ana.estadoDe(carla.nombre) == EstadoEnlace.SIN_SESION },
            "Carla: ${carla.activa()?.participantes?.map { it.peerId.take(2) to it.estado }} Ana: ${ana.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}")
        cuelganALaVez(ana, bruno, carla)
        Thread.sleep(PLAZOS.cederFinMs * 3 + 1500)
        assertEquals(listOf(bruno.nombre to Grupo.SALA_TERMINA), terminas())
    }

    // ---------------- El par a medias cuyo saludo tarda minutos en entrar (O212) ----------------

    @Test
    fun elParAMediasSeEnlazaCuandoPorFinEntraElSaludoAunqueHayaTardadoMasQueLosReintentos() {
        // Bruno y Carla solo se conocen por el grupo, y su par se quedó a medias: Bruno (quien inicia) tiene
        // sesión con Carla; Carla, con él, todavía no. Y lo que Bruno le manda a Carla no entra: por Tor, su
        // conexión al onion de ella se queda esperando minutos (medido el 27-11: hasta ocho).
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        red.sinSesionCon.add(carla.nombre to bruno.nombre)
        red.retenidos.add(bruno.nombre to carla.nombre)
        assertEquals(EntrarSala.HECHO, ana.gestor.empezar(GRUPO))
        assertTrue(esperar(3000) { red.anuncios.any { it == ana.nombre to Grupo.SALA_EMPIEZA } })
        bruno.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre))
        assertTrue(esperar(5000) { bruno.enCurso() == setOf(ana.nombre) })
        carla.gestor.unirse(GRUPO, idSala(ana), listOf(ana.nombre))
        assertTrue(esperar(5000) { carla.enCurso() == setOf(ana.nombre) && carla.estadoDe(bruno.nombre) == EstadoEnlace.SIN_SESION }, "Carla: ${carla.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}")
        // Bruno lo intenta (tiene sesión): su SALA_ENTRO sale y no entra. Se rehace las veces que toca.
        assertTrue(esperar(4000) { red.enviados.any { it.first == bruno.nombre && it.second == carla.nombre && it.third is SalaPayload.Entro } }, "Bruno llama a la puerta de Carla")
        Thread.sleep(PLAZOS.enlaceMs * (GestorSala.INTENTOS_ENLACE + 2))
        assertFalse(bruno.enCurso().contains(carla.nombre) || carla.enCurso().contains(bruno.nombre))

        // Por fin entra lo de Bruno: con el primer sobre, Carla ya tiene sesión con él.
        red.soltar(bruno.nombre, carla.nombre)
        assertTrue(
            esperar(PLAZOS.enlaceMs * 4 + PLAZOS.reintentoEnlazarMs * 2) { bruno.enCurso() == setOf(ana.nombre, carla.nombre) && carla.enCurso() == setOf(ana.nombre, bruno.nombre) },
            "ya pueden hablarse y siguen los dos en la llamada: tienen que acabar enlazados. Bruno: ${bruno.activa()?.participantes?.map { it.peerId.take(2) to it.estado }} " +
                "Carla: ${carla.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}",
        )
        assertTrue(esperar(3000) { bruno.medios.ultimoOido == oye(1, 4) && carla.medios.ultimoOido == oye(1, 2) }, "y se oyen")
    }

    @Test
    fun quienLlegaAUnaSalaDeLaQueSalieronTodosALaVezSeEnteraEnseguidaSinMarearANadie() {
        // Los tres tienen el árbol de antes: colgaron a la vez y nadie anunció el fin. La tarjeta sigue «viva»
        // y Dani pulsa «Unirse»: pregunta a Ana, que la empezó.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        for (p in listOf(ana, bruno, carla)) p.gestor.pruebaComoAntesDeO213 = true
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        cuelganALaVez(ana, bruno, carla)
        Thread.sleep(1200)
        assertTrue(terminas().isEmpty(), "con el árbol de antes nadie lo anuncia: ${terminas()}")
        red.enviados.clear()
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        // Los tres le dicen que ya no están: no queda nadie a quien preguntar, y se sabe mucho antes del plazo de «nadie contesta».
        assertTrue(esperar(PLAZOS.unirseMs - 1000) { dani.fin() == FinSala.TERMINADA }, "Dani: ${dani.fin()} ${dani.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}")
        // A cada uno se le pregunta una vez: que Ana diga «dejé dentro a Bruno» y Bruno «dejé dentro a Ana» no es motivo para volver a llamar a su puerta.
        assertEquals(mapOf("aa" to 1, "bb" to 1, "cc" to 1), entrosDe(dani))
        // Su tarjeta se cierra en su aparato, sin decir nada al grupo: lo sabe de oídas.
        assertEquals(listOf(dani.nombre to sala), red.cerradasSinAnuncio.toList())
        assertTrue(terminas().isEmpty())
        assertFalse(dani.gestor.sinRespuesta(sala))
    }

    @Test
    fun siNadieContestaLaTarjetaNoSeCierraPeroElBotonDelGrupoYaNoVuelveAEsaSala() {
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        val sala = "6".repeat(32)
        // Ana, apagada: ni que sí ni que no. A los 45 s (aquí, 4) se da por terminada, pero no consta.
        red.gestores.remove(ana.nombre)
        assertFalse(bruno.gestor.sinRespuesta(sala))
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        assertTrue(esperar(7000) { bruno.fin() == FinSala.TERMINADA })
        assertTrue(red.cerradasSinAnuncio.isEmpty(), "sin que nadie diga que no está, la tarjeta no se toca")
        assertTrue(bruno.gestor.sinRespuesta(sala))
        assertFalse(bruno.gestor.sinRespuesta("7".repeat(32)))
        // En cuanto alguien de esa sala da señales (un timbre), se olvida.
        bruno.gestor.alRecibir(ana.nombre, SalaPayload.Timbre(sala.hexABytes(), SalaPayload.huellaGrupo(GRUPO), SalaPayload.MARCA_HABLANTE))
        assertFalse(bruno.gestor.sinRespuesta(sala))
    }

    @Test
    fun siQuienEmitiaUnDirectoDiceQueYaNoEstaSuTarjetaSeCierraAqui() {
        // A Ana se le cerró la app a mitad de su directo: no anunció el fin y, al volver, no sabe nada de él.
        val (ana, bruno) = persona('a', 1) to persona('b', 2)
        val sala = "7".repeat(32)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre), directoDe = ana.nombre))
        assertTrue(esperar(3000) { bruno.fin() == FinSala.TERMINADA }, "Bruno: ${bruno.fin()}")
        assertEquals(listOf(bruno.nombre to sala), red.cerradasSinAnuncio.toList())
        assertTrue(red.anuncios.isEmpty())
    }

    // ---------------- O226: «Unirse» cuando quien empezó ya no sabe nada de la llamada ----------------

    /** [p] cierra la app y la vuelve a abrir: su gestor nuevo no recuerda nada (ni la sala, ni a quién dejó dentro). */
    private fun reinicia(p: Persona): Persona = Persona(p.nombre, 1).also { personas.add(it) }

    @Test
    fun siQuienLaEmpezoSalioYReinicioLaAppQuienLlegaEntraIgualConLosQueSiguen() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        ana.gestor.salir()
        assertTrue(esperar(3000) { bruno.enCurso() == setOf(carla.nombre) && carla.enCurso() == setOf(bruno.nombre) })
        reinicia(ana)
        // Dani pulsa «Unirse» en la tarjeta, que dice que la empezó Ana. Ana le contesta «ya no estoy», sin lista.
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        assertTrue(
            esperar(PLAZOS.unirseMs + 4000) { dani.enCurso() == setOf(bruno.nombre, carla.nombre) },
            "Dani tenía que acabar dentro con Bruno y Carla: fin=${dani.fin()} ${dani.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}",
        )
        assertTrue(esperar(3000) { bruno.enCurso() == setOf(carla.nombre, dani.nombre) && carla.enCurso() == setOf(bruno.nombre, dani.nombre) })
        assertTrue(esperar(3000) { dani.medios.ultimoOido == oye(2, 4) }, "y los oye: ${dani.medios.ultimoOido}")
        assertTrue(red.cerradasSinAnuncio.isEmpty(), "la tarjeta de una llamada que sigue no se cierra: ${red.cerradasSinAnuncio}")
        assertTrue(terminas().isEmpty(), "y nadie la da por terminada")
        assertNull(dani.fin())
    }

    @Test
    fun siQuienLaEmpezoSalioYNoContestaQuienLlegaEntraIgualConLosQueSiguen() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        ana.gestor.salir()
        assertTrue(esperar(3000) { bruno.enCurso() == setOf(carla.nombre) && carla.enCurso() == setOf(bruno.nombre) })
        // Ana apaga el teléfono: ni que sí ni que no.
        red.gestores.remove(ana.nombre)
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        // Antes del plazo de «nadie contesta» (aquí, 4 s) ya está dentro con los que siguen.
        assertTrue(
            esperar(PLAZOS.unirseMs - 500) { dani.enCurso() == setOf(bruno.nombre, carla.nombre) },
            "Dani tenía que acabar dentro con Bruno y Carla: fin=${dani.fin()} ${dani.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}",
        )
        // Y sigue dentro pasado ese plazo, aunque Ana no haya contestado nunca.
        Thread.sleep(1500)
        assertNull(dani.fin())
        assertEquals(setOf(bruno.nombre, carla.nombre), dani.enCurso())
        assertFalse(dani.gestor.sinRespuesta(sala))
    }

    @Test
    fun quienLaEmpezoYReinicioLaAppVuelveASuLlamadaPreguntandoAlGrupo() {
        // Su tarjeta no dice a quién preguntar (la empezó ella) y, reiniciada, no recuerda a quién dejó dentro.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        ana.gestor.salir()
        assertTrue(esperar(3000) { bruno.enCurso() == setOf(carla.nombre) })
        val otraVez = reinicia(ana)
        assertFalse(otraVez.gestor.puedoVolver(sala), "no recuerda nada: la pantalla no le ofrece volver (eso no cambia)")
        Thread.sleep(PLAZOS.entradaMinimaMs + 50)
        assertEquals(EntrarSala.HECHO, otraVez.gestor.unirse(GRUPO, sala, emptyList()))
        assertTrue(esperar(6000) { otraVez.enCurso() == setOf(bruno.nombre, carla.nombre) }, "Ana: fin=${otraVez.fin()} ${otraVez.enCurso().map { it.take(2) }}")
    }

    @Test
    fun siNadieDelGrupoEstaSePreguntaATodosUnaVezYLaTarjetaSeCierra() {
        // La llamada murió sin anuncio (se les cerró la app a los últimos) y Ana, que la empezó, ya no sabe nada de ella.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        val sala = "5".repeat(32)
        red.retrasoMs = 100
        // La persona impaciente: cuatro pulsaciones de «Unirse».
        val pulsaciones = (1..4).map { dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)) }
        assertEquals(listOf(EntrarSala.HECHO, EntrarSala.YA_DENTRO, EntrarSala.YA_DENTRO, EntrarSala.YA_DENTRO), pulsaciones)
        assertTrue(esperar(PLAZOS.unirseMs - 1000) { dani.fin() == FinSala.TERMINADA }, "se sabe antes del plazo de «nadie contesta»: ${dani.fin()}")
        // A cada uno, una pregunta: primero a Ana y, cuando dice que no sabe nada, a los otros dos.
        assertEquals(mapOf("aa" to 1, "bb" to 1, "cc" to 1), entrosDe(dani))
        // Los tres han dicho que no están y son el grupo entero: consta que está vacía. La tarjeta se cierra aquí, sin anuncio.
        assertEquals(listOf(dani.nombre to sala), red.cerradasSinAnuncio.toList())
        assertTrue(terminas().isEmpty())
        assertFalse(dani.gestor.sinRespuesta(sala))
        // A Bruno y a Carla, a quienes solo se les preguntó por si estaban, no se les pintó «Conectando…» en ningún momento.
        assertTrue(
            dani.estados.filterIsInstance<EstadoSala.Activa>().none { a -> a.participantes.any { it.peerId == bruno.nombre || it.peerId == carla.nombre } },
            "pintados: ${dani.estados.filterIsInstance<EstadoSala.Activa>().map { a -> a.participantes.map { it.peerId.take(2) } }.distinct()}",
        )
    }

    @Test
    fun siNoSePuedePreguntarATodoElGrupoLaTarjetaNoSeCierraYNoConsta() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        // Un grupo mayor que el tope: aquí, el tope a uno.
        dani.gestor.maxPreguntarAlResto = 1
        val sala = "5".repeat(32)
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        assertTrue(esperar(PLAZOS.unirseMs - 1000) { dani.fin() == FinSala.TERMINADA }, "Dani: ${dani.fin()}")
        assertEquals(2, entrosDe(dani).values.sum(), "a Ana y a uno más: ${entrosDe(dani)}")
        // Los dos preguntados dicen que no están, pero queda uno sin preguntar: no consta. La tarjeta no se toca…
        assertTrue(red.cerradasSinAnuncio.isEmpty(), "cerradas: ${red.cerradasSinAnuncio}")
        // …y el botón de llamada del grupo ya no le mete en esa sala (como cuando nadie contesta).
        assertTrue(dani.gestor.sinRespuesta(sala))

        // Lo mismo si con uno del grupo no hay sesión: a ese no se le puede preguntar.
        dani.gestor.maxPreguntarAlResto = GestorSala.MAX_PREGUNTAR_AL_RESTO
        red.sinSesion.add(setOf(dani.nombre, carla.nombre))
        red.enviados.clear()
        val otra = "6".repeat(32)
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, otra, listOf(ana.nombre)))
        assertTrue(esperar(PLAZOS.unirseMs - 1000) { dani.estados.count { it is EstadoSala.Terminada } == 2 }, "Dani: ${dani.estados.takeLast(3)}")
        assertEquals(mapOf("aa" to 1, "bb" to 1), entrosDe(dani))
        assertTrue(red.cerradasSinAnuncio.isEmpty(), "cerradas: ${red.cerradasSinAnuncio}")
        assertTrue(dani.gestor.sinRespuesta(otra))
        assertTrue(red.presentaciones.isEmpty(), "preguntar por si está no adelanta presentaciones: ${red.presentaciones}")
    }

    @Test
    fun aQuienSePreguntoPorSiEstabaYOtroDiceQueSiSeLePintaYSeLeEsperaComoATodos() {
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val dani = persona('d', 8)
        salaDe(ana, bruno, carla)
        val sala = idSala(ana)
        ana.gestor.salir()
        assertTrue(esperar(3000) { bruno.enCurso() == setOf(carla.nombre) })
        reinicia(ana)
        // Lo que Carla le conteste a Dani tarda (su onion va lento): Dani le pregunta «por si está» y no llega su «vale».
        red.retenidos.add(carla.nombre to dani.nombre)
        assertEquals(EntrarSala.HECHO, dani.gestor.unirse(GRUPO, sala, listOf(ana.nombre)))
        // Bruno sí contesta, y dice que dentro está también Carla: Carla deja de ser «por si acaso» y se le pinta conectando.
        assertTrue(esperar(4000) { dani.enCurso() == setOf(bruno.nombre) }, "Dani con Bruno: ${dani.enCurso().map { it.take(2) }} fin=${dani.fin()}")
        assertTrue(
            esperar(2000) { dani.estadoDe(carla.nombre) == EstadoEnlace.CONECTANDO },
            "a Carla, que está dentro según Bruno, se le pinta «Conectando…»: ${dani.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}",
        )
        // Pasa el plazo de un enlace que no conecta: a Carla no se la quita en silencio; se la sigue esperando.
        Thread.sleep(PLAZOS.enlaceMs + 800)
        assertTrue(dani.activa()?.participantes?.any { it.peerId == carla.nombre } == true, "Carla sigue en la lista: ${dani.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}")
        // Y cuando por fin entra lo suyo, se oyen.
        red.soltar(carla.nombre, dani.nombre)
        assertTrue(esperar(8000) { dani.enCurso() == setOf(bruno.nombre, carla.nombre) }, "Dani: ${dani.activa()?.participantes?.map { it.peerId.take(2) to it.estado }}")
    }

    @Test
    fun aUnDirectoNoSeEntraPreguntandoAlResto() {
        // En un directo, sin quien emite no hay nada a lo que entrar: si dice que ya no está, no se pregunta a nadie más.
        val (ana, bruno, carla) = Triple(persona('a', 1), persona('b', 2), persona('c', 4))
        val sala = "7".repeat(32)
        assertEquals(EntrarSala.HECHO, bruno.gestor.unirse(GRUPO, sala, listOf(ana.nombre), directoDe = ana.nombre))
        assertTrue(esperar(3000) { bruno.fin() == FinSala.TERMINADA }, "Bruno: ${bruno.fin()}")
        assertEquals(mapOf("aa" to 1), entrosDe(bruno))
        assertTrue(red.enviados.none { it.second == carla.nombre })
    }

    private fun String.hexABytes(): ByteArray = ByteArray(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
