package es.secureaudit.p2pmsg.transport

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

/**
 * Un [MedioCerca] de pruebas: el «descubrimiento» es un registro en memoria
 * (cada medio ve los sellos que anuncian los demás), pero los canales son
 * sockets TCP de verdad sobre 127.0.0.1. Así el enlace se ejercita con
 * flujos reales, cierres reales y escrituras que bloquean, sin depender de
 * una red ni de una radio.
 */
object RedDePrueba {
    val medios = CopyOnWriteArrayList<MedioTcpPrueba>()
    val canales = CopyOnWriteArrayList<CanalCerca>()

    /** Milisegundos de espera por cada 64 KB escritos: 0 = a toda velocidad. Para que «alejarse» pille algo a medias. */
    @Volatile
    var frenoMsPor64KB: Long = 0

    /** Corta todos los canales abiertos: «el otro se alejó». */
    fun cortarTodo() {
        canales.forEach { runCatching { it.cerrar() } }
        canales.clear()
    }

    fun limpiar() {
        medios.toList().forEach { it.desactivar() }
        medios.clear()
        cortarTodo()
        frenoMsPor64KB = 0
    }
}

/** [tipo]: solo se ven medios del mismo tipo (una «wifi» no ve un «Bluetooth»). */
class MedioTcpPrueba(override val nombre: String, private val tipo: String = "tcp") : MedioCerca {
    private var anuncios: (() -> List<ByteArray>)? = null
    private var alVer: ((ByteArray, () -> CanalCerca?) -> Unit)? = null
    private var alEntrante: ((CanalCerca) -> Unit)? = null
    private var servidor: ServerSocket? = null

    @Volatile
    var activo = false
        private set

    /** Con false, este medio deja de anunciar aunque siga activo: «apagó el Bluetooth». */
    @Volatile
    var anuncia = true

    val puerto: Int get() = servidor?.localPort ?: -1

    override fun activar(
        anuncios: () -> List<ByteArray>,
        alVer: (sello: ByteArray, abrir: () -> CanalCerca?) -> Unit,
        alEntrante: (CanalCerca) -> Unit,
    ) {
        this.anuncios = anuncios
        this.alVer = alVer
        this.alEntrante = alEntrante
        val s = ServerSocket(0, 8, InetAddress.getLoopbackAddress()).also { servidor = it }
        activo = true
        RedDePrueba.medios.add(this)
        thread(isDaemon = true, name = "medio-$nombre-servidor") {
            while (activo) {
                val socket = runCatching { s.accept() }.getOrNull() ?: break
                socket.soTimeout = 60_000
                val canal = canalDe(socket, "tcp←${socket.port}")
                RedDePrueba.canales.add(canal)
                alEntrante(canal)
            }
        }
        thread(isDaemon = true, name = "medio-$nombre-escaner") {
            while (activo) {
                for (otro in RedDePrueba.medios) {
                    if (otro === this || !otro.activo || !otro.anuncia || otro.tipo != tipo) continue
                    for (sello in otro.anunciosAhora()) {
                        alVer(sello) { conectar(otro) }
                    }
                }
                Thread.sleep(150)
            }
        }
    }

    fun anunciosAhora(): List<ByteArray> = if (anuncia) anuncios?.invoke().orEmpty() else emptyList()

    private fun conectar(otro: MedioTcpPrueba): CanalCerca? {
        val socket = runCatching { Socket(InetAddress.getLoopbackAddress(), otro.puerto) }.getOrNull() ?: return null
        socket.soTimeout = 60_000
        return canalDe(socket, "tcp→${otro.puerto}").also { RedDePrueba.canales.add(it) }
    }

    private fun canalDe(socket: Socket, descripcion: String): CanalCerca {
        val interior = CanalFlujos(socket.getInputStream(), socket.getOutputStream(), { socket.close() }, descripcion)
        return object : CanalCerca by interior {
            override fun escribir(datos: ByteArray) {
                val freno = RedDePrueba.frenoMsPor64KB
                if (freno <= 0) return interior.escribir(datos)
                var desde = 0
                while (desde < datos.size) {
                    val hasta = minOf(datos.size, desde + 65_536)
                    interior.escribir(datos.copyOfRange(desde, hasta))
                    Thread.sleep(freno)
                    desde = hasta
                }
            }
        }
    }

    override fun desactivar() {
        activo = false
        RedDePrueba.medios.remove(this)
        runCatching { servidor?.close() }
    }
}
