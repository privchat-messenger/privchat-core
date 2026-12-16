package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.transport.TransporteLlamadas
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * El transporte de llamadas de mentira para las pruebas de sala con motores
 * de mensajes de verdad: un onion por publicación y dos colas por camino. Es
 * el mismo bus de `GestorSalaJvmTest`, sin lo de enmudecer.
 */
internal class BusSala {
    private val siguiente = AtomicLong(1)
    private val colas = ConcurrentHashMap<Long, LinkedBlockingQueue<ByteArray>>()
    private val enlaces = ConcurrentHashMap<Pair<Long, Int>, Pair<Long, Int>>()
    private val publicadas = ConcurrentHashMap<String, Long>()
    private val caminosDe = ConcurrentHashMap<Long, AtomicInteger>()
    private val duenoDe = ConcurrentHashMap<Long, String>()

    /** Quién se conectó al onion de quién. */
    val conexiones = CopyOnWriteArrayList<Pair<String, String>>()

    /** Lo que tarda en llegar lo que se manda por un enlace (por Tor, décimas de segundo o más); aquí, cero salvo que la prueba lo pida. */
    @Volatile
    var retrasoMs = 0L
    private val planificador = java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "bus-sala-retraso").apply { isDaemon = true } }

    private fun nueva(dueno: String): Long {
        val id = siguiente.getAndIncrement()
        colas[id] = LinkedBlockingQueue()
        caminosDe[id] = AtomicInteger(0)
        duenoDe[id] = dueno
        return id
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
                val mensaje = byteArrayOf(0, suyo.toByte()) + datos
                val retraso = retrasoMs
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
                colas[otro.first]?.add(byteArrayOf(2, otro.second.toByte()))
            }
            publicadas.entries.removeIf { it.value == llamada }
        }
    }
}

/** Micro y altavoz de mentira: mi «voz» es [tono]; lo que oigo ([oido]) es la suma de los tonos de los demás, por 700. */
internal class MediosDePrueba(val tono: Int) : MediosLlamada {
    @Volatile private var vivo = false
    @Volatile private var silenciado = false

    @Volatile
    var oido = 0
        private set

    override fun empezar(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarTrama: () -> ByteArray?) = error("una sala no usa empezar()")

    /** Cómo se arrancó la última vez: true = micro y altavoz; false = solo altavoz. */
    @Volatile
    var conMicro = false
        private set
    private val vuelta = AtomicInteger(0)

    override fun empezarMezcla(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarPcm: () -> ShortArray): Boolean {
        arrancar(true, alTrama, sacarPcm)
        return true
    }

    override fun empezarEscucha(sacarPcm: () -> ShortArray): Boolean {
        arrancar(false, {}, sacarPcm)
        return true
    }

    private fun arrancar(micro: Boolean, alTrama: (ByteArray) -> Unit, sacarPcm: () -> ShortArray) {
        val mia = vuelta.incrementAndGet()
        conMicro = micro
        vivo = true
        thread(isDaemon = true) {
            while (vivo && vuelta.get() == mia) {
                if (micro) alTrama(ByteArray(30) { (if (silenciado) 0 else tono).toByte() })
                oido = sacarPcm()[0].toInt()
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

    companion object {
        fun oye(vararg tonos: Int): Int = tonos.sum() * 700
    }
}
