package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.StandardSocketOptions
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

/**
 * «En persona» por la red local (docs/diseno-sin-internet.md §6.3): el mismo
 * router sin salida, o el punto de acceso de un teléfono. Vale para Android
 * y para el escritorio, que comparten esta JVM.
 *
 * - **Baliza**: cada dos segundos, un datagrama multicast por cada sello que
 *   haya que anunciar: `version(1) ‖ instancia(8) ‖ puerto(2) ‖ sello(16)`.
 *   Sin nombre, sin `peer_id`, sin mDNS: quien escuche la red ve bytes
 *   aleatorios que cambian cada diez minutos hacia un puerto fijo, y eso es
 *   todo lo que ve. La instancia es aleatoria por arranque y solo sirve para
 *   no hacerle caso a la propia baliza, que vuelve por el bucle local.
 * - **Canal**: quien reconoce un sello abre TCP al puerto que dice la
 *   baliza, en la dirección de la que vino. El apretón de [EnlaceCerca] hace
 *   el resto; a un desconocido se le cierra sin contestar.
 *
 * Lo que no hace: no descubre nada que no sea un sello esperado, no publica
 * el nombre del aparato y no abre ningún puerto hasta que hay un objetivo.
 */
class MedioRedLocal(
    override val nombre: String = "red-local",
    private val grupo: String = GRUPO,
    private val puertoBaliza: Int = PUERTO_BALIZA,
    private val periodoBalizaMs: Long = 2_000,
    /** Con true también se anuncia por la interfaz de bucle local: dos instancias en la misma máquina (pruebas). */
    private val incluirBucleLocal: Boolean = false,
) : MedioCerca {

    private val instancia = CryptoPrimitives.randomBytes(INSTANCIA_BYTES)

    @Volatile
    private var activo = false
    private var servidor: ServerSocket? = null
    private var baliza: MulticastSocket? = null
    private val hilos = CopyOnWriteArrayList<Thread>()

    override fun activar(
        anuncios: () -> List<ByteArray>,
        alVer: (sello: ByteArray, abrir: () -> CanalCerca?) -> Unit,
        alEntrante: (CanalCerca) -> Unit,
    ) {
        if (activo) return
        val direccionGrupo = InetAddress.getByName(grupo)
        // Si algo de esto falla (el puerto de la baliza lo tiene otro programa,
        // el sistema no deja escuchar) se deja todo cerrado y se lanza: el
        // transporte lo apunta y la interfaz lo dice, en vez de quedarse
        // «buscando…» para siempre.
        val servidor: ServerSocket
        val baliza: MulticastSocket
        try {
            servidor = ServerSocket(0, 8).also { this.servidor = it }
            baliza = MulticastSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(puertoBaliza))
                timeToLive = 1
                soTimeout = 1_000
            }.also { this.baliza = it }
        } catch (e: Exception) {
            runCatching { this.servidor?.close() }
            runCatching { this.baliza?.close() }
            this.servidor = null
            this.baliza = null
            throw e
        }
        activo = true
        // Las interfaces se vuelven a mirar en cada vuelta de la baliza: la red
        // puede aparecer DESPUÉS de encender el modo («Crear red aquí», o unirse
        // a una wifi), y una lista tomada al principio no la escucharía nunca.
        val unidas = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        fun unirseALasNuevas(): List<NetworkInterface> {
            val actuales = interfacesDeRed()
            for (iface in actuales) {
                if (iface.name in unidas) continue
                runCatching { baliza.joinGroup(InetSocketAddress(direccionGrupo, puertoBaliza), iface) }
                    .onSuccess { unidas.add(iface.name); Log.i(TAG, "Escuchando la baliza por ${iface.name}") }
                    .onFailure { Log.w(TAG, "No se pudo unir al grupo por ${iface.name}: ${it.message}") }
            }
            unidas.retainAll(actuales.map { it.name }.toSet())
            return actuales
        }
        val iniciales = unirseALasNuevas()
        Log.i(TAG, "Red local activa: TCP ${servidor.localPort}, baliza $grupo:$puertoBaliza por ${iniciales.size} interfaz(es)")

        hilos += thread(isDaemon = true, name = "cerca-red-servidor") {
            while (activo) {
                val socket = runCatching { servidor.accept() }.getOrNull() ?: break
                runCatching {
                    socket.soTimeout = PLAZO_LECTURA_MS
                    socket.tcpNoDelay = true
                    alEntrante(canalDe(socket, "tcp←${socket.inetAddress.hostAddress}:${socket.port}"))
                }.onFailure { runCatching { socket.close() } }
            }
        }

        hilos += thread(isDaemon = true, name = "cerca-red-baliza") {
            while (activo) {
                val interfaces = runCatching { unirseALasNuevas() }.getOrDefault(emptyList())
                val sellos = runCatching { anuncios() }.getOrDefault(emptyList())
                for (sello in sellos) {
                    if (sello.size != Cerca.SELLO_BYTES) continue
                    val datos = ByteArray(BALIZA_BYTES)
                    datos[0] = Cerca.VERSION
                    instancia.copyInto(datos, 1)
                    datos[1 + INSTANCIA_BYTES] = (servidor.localPort shr 8).toByte()
                    datos[2 + INSTANCIA_BYTES] = servidor.localPort.toByte()
                    sello.copyInto(datos, 3 + INSTANCIA_BYTES)
                    val paquete = DatagramPacket(datos, datos.size, direccionGrupo, puertoBaliza)
                    for (iface in interfaces) {
                        runCatching {
                            baliza.setOption(StandardSocketOptions.IP_MULTICAST_IF, iface)
                            baliza.send(paquete)
                        }
                    }
                }
                try {
                    Thread.sleep(periodoBalizaMs)
                } catch (e: InterruptedException) {
                    break
                }
            }
        }

        hilos += thread(isDaemon = true, name = "cerca-red-oidos") {
            val buffer = ByteArray(64)
            while (activo) {
                val paquete = DatagramPacket(buffer, buffer.size)
                try {
                    baliza.receive(paquete)
                } catch (e: java.net.SocketTimeoutException) {
                    continue
                } catch (e: Exception) {
                    if (activo) Log.w(TAG, "La baliza dejó de escuchar: ${e.message}")
                    break
                }
                if (paquete.length != BALIZA_BYTES || buffer[0] != Cerca.VERSION) continue
                if (buffer.copyOfRange(1, 1 + INSTANCIA_BYTES).contentEquals(instancia)) continue // la propia
                val puerto = ((buffer[1 + INSTANCIA_BYTES].toInt() and 0xff) shl 8) or (buffer[2 + INSTANCIA_BYTES].toInt() and 0xff)
                val sello = buffer.copyOfRange(3 + INSTANCIA_BYTES, BALIZA_BYTES)
                val origen = paquete.address
                alVer(sello) { abrir(origen, puerto) }
            }
        }
    }

    private fun abrir(origen: InetAddress, puerto: Int): CanalCerca? = runCatching {
        val socket = Socket()
        socket.connect(InetSocketAddress(origen, puerto), PLAZO_CONEXION_MS)
        socket.soTimeout = PLAZO_LECTURA_MS
        socket.tcpNoDelay = true
        canalDe(socket, "tcp→${origen.hostAddress}:$puerto")
    }.onFailure { Log.w(TAG, "No se pudo abrir hacia ${origen.hostAddress}:$puerto: ${it.message}") }.getOrNull()

    private fun canalDe(socket: Socket, descripcion: String): CanalCerca =
        CanalFlujos(socket.getInputStream(), socket.getOutputStream(), { socket.close() }, descripcion)

    private fun interfacesDeRed(): List<NetworkInterface> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList().filter { iface ->
            runCatching { iface.isUp && iface.supportsMulticast() && (incluirBucleLocal || !iface.isLoopback) }.getOrDefault(false) &&
                iface.inetAddresses.toList().any { it is java.net.Inet4Address }
        }
    }.getOrDefault(emptyList())

    override fun desactivar() {
        if (!activo) return
        activo = false
        runCatching { servidor?.close() }
        runCatching { baliza?.close() }
        hilos.forEach { it.interrupt() }
        hilos.clear()
        Log.i(TAG, "Red local apagada")
    }

    companion object {
        private const val TAG = "MedioRedLocal"
        const val GRUPO = "239.77.42.1"
        const val PUERTO_BALIZA = 47142
        private const val INSTANCIA_BYTES = 8
        private const val BALIZA_BYTES = 1 + INSTANCIA_BYTES + 2 + Cerca.SELLO_BYTES
        private const val PLAZO_CONEXION_MS = 3_000
        /** Más que el latido del transporte (30 s) y menos que su silencio muerto (120 s). */
        private const val PLAZO_LECTURA_MS = 90_000
    }
}
