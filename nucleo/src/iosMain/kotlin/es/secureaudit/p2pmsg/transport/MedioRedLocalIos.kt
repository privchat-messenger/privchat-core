@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.conjuntoConcurrente
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocPointerTo
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readValue
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.darwin.DISPATCH_QUEUE_PRIORITY_DEFAULT
import platform.darwin.dispatch_async
import platform.darwin.dispatch_get_global_queue
import platform.posix.AF_INET
import platform.posix.EINPROGRESS
import platform.posix.F_GETFL
import platform.posix.F_SETFL
import platform.posix.IFF_LOOPBACK
import platform.posix.IFF_MULTICAST
import platform.posix.IFF_UP
import platform.posix.INADDR_ANY
import platform.posix.IPPROTO_IP
import platform.posix.IPPROTO_TCP
import platform.posix.IP_ADD_MEMBERSHIP
import platform.posix.IP_MULTICAST_IF
import platform.posix.IP_MULTICAST_LOOP
import platform.posix.IP_MULTICAST_TTL
import platform.posix.O_NONBLOCK
import platform.posix.POLLOUT
import platform.posix.SOCK_DGRAM
import platform.posix.SOCK_STREAM
import platform.posix.SOL_SOCKET
import platform.posix.SO_ERROR
import platform.posix.SO_NOSIGPIPE
import platform.posix.SO_RCVTIMEO
import platform.posix.SO_REUSEADDR
import platform.posix.SO_REUSEPORT
import platform.posix.TCP_NODELAY
import platform.posix.accept
import platform.posix.bind
import platform.posix.close
import platform.posix.connect
import platform.posix.errno
import platform.posix.fcntl
import platform.darwin.freeifaddrs
import platform.darwin.getifaddrs
import platform.posix.getsockname
import platform.posix.getsockopt
import platform.darwin.ifaddrs
import platform.posix.in_addr
import platform.darwin.inet_addr
import platform.darwin.inet_ntoa
import platform.posix.ip_mreq
import platform.posix.listen
import platform.posix.poll
import platform.posix.pollfd
import platform.posix.recv
import platform.posix.recvfrom
import platform.posix.send
import platform.posix.sendto
import platform.posix.setsockopt
import platform.posix.shutdown
import platform.posix.SHUT_RDWR
import platform.posix.sockaddr
import platform.posix.sockaddr_in
import platform.posix.socket
import platform.posix.socklen_tVar
import platform.posix.timeval
import platform.posix.usleep
import kotlin.concurrent.AtomicInt

/**
 * «En persona» por la red local en el iPhone (docs/diseno-sin-internet.md
 * §6.3, fase 2): lo mismo que `MedioRedLocal` de la JVM, byte a byte —la
 * misma baliza multicast `239.77.42.1:47142` de 27 bytes y el mismo TCP—,
 * así que un iPhone se encuentra con un Android o un ordenador en la misma
 * wifi. Va con sockets POSIX, que iOS deja usar como la red de Apple.
 *
 * **El permiso de Apple.** En un iPhone de verdad, iOS no deja ni **escuchar**
 * multicast sin el derecho `com.apple.developer.networking.multicast`, que
 * Apple concede caso por caso (TN3179; solicitud en
 * `docs/solicitud-multicast-apple.md`). Sin él, unirse al grupo falla y el
 * transporte dice «sin medio»; el simulador no lo exige. Además, el sistema
 * pregunta una vez por la red local (`NSLocalNetworkUsageDescription`).
 *
 * Y la regla de Apple de siempre: solo con la app abierta. En segundo plano
 * iOS suspende la app y con ella los sockets.
 */
class MedioRedLocalIos(
    override val nombre: String = "red-local",
    private val grupo: String = GRUPO,
    private val puertoBaliza: Int = PUERTO_BALIZA,
    private val periodoBalizaMs: Long = 2_000,
    /** Con true también se anuncia por el bucle local: dos instancias en el mismo aparato (pruebas). */
    private val incluirBucleLocal: Boolean = false,
) : MedioCerca {

    private val instancia = CryptoPrimitives.randomBytes(INSTANCIA_BYTES)

    /** 0 apagado, 1 activo. Lo miran los bucles, que corren en hilos de GCD. */
    private val activo = AtomicInt(0)
    private var servidor = -1
    private var baliza = -1
    private var puertoTcp = 0

    override fun activar(
        anuncios: () -> List<ByteArray>,
        alVer: (sello: ByteArray, abrir: () -> CanalCerca?) -> Unit,
        alEntrante: (CanalCerca) -> Unit,
    ) {
        if (activo.value == 1) return
        // Como en la JVM: si algo no se puede abrir, todo queda cerrado y se
        // lanza, y la interfaz dice «sin medio» en vez de buscar para siempre.
        try {
            servidor = abrirServidor()
            baliza = abrirBaliza()
        } catch (e: Exception) {
            cerrarFd(servidor)
            cerrarFd(baliza)
            servidor = -1
            baliza = -1
            throw e
        }
        val unidas = conjuntoConcurrente<String>()
        fun unirseALasNuevas(): List<Pair<String, UInt>> {
            val actuales = interfacesDeRed()
            for ((nombreIf, direccion) in actuales) {
                if (nombreIf in unidas) continue
                if (unirse(baliza, direccion)) {
                    unidas.add(nombreIf)
                    Log.i(TAG, "Escuchando la baliza por $nombreIf")
                } else {
                    Log.w(TAG, "No se pudo unir al grupo por $nombreIf (errno $errno): sin el derecho de multicast de Apple, iOS no deja")
                }
            }
            unidas.retainAll(actuales.map { it.first }.toSet())
            return actuales
        }
        val iniciales = unirseALasNuevas()
        if (unidas.isEmpty() && iniciales.isNotEmpty()) {
            cerrarFd(servidor)
            cerrarFd(baliza)
            servidor = -1
            baliza = -1
            throw IllegalStateException("iOS no deja unirse al grupo multicast (¿falta el derecho de Apple?)")
        }
        activo.value = 1
        Log.i(TAG, "Red local activa: TCP $puertoTcp, baliza $grupo:$puertoBaliza por ${iniciales.size} interfaz(es)")

        val srv = servidor
        enHilo {
            while (activo.value == 1) {
                val fd = accept(srv, null, null)
                if (fd < 0) {
                    if (activo.value == 1) usleep(100_000u)
                    continue
                }
                runCatching {
                    configurarTcp(fd)
                    alEntrante(CanalFd(fd, "tcp←${direccionDe(fd, remoto = true)}"))
                }.onFailure { cerrarFd(fd) }
            }
        }

        val bal = baliza
        val destino = inet_addr(grupo)
        enHilo {
            while (activo.value == 1) {
                val interfaces = runCatching { unirseALasNuevas() }.getOrDefault(emptyList())
                val sellos = runCatching { anuncios() }.getOrDefault(emptyList())
                for (sello in sellos) {
                    if (sello.size != Cerca.SELLO_BYTES) continue
                    val datos = ByteArray(BALIZA_BYTES)
                    datos[0] = Cerca.VERSION
                    instancia.copyInto(datos, 1)
                    datos[1 + INSTANCIA_BYTES] = (puertoTcp shr 8).toByte()
                    datos[2 + INSTANCIA_BYTES] = puertoTcp.toByte()
                    sello.copyInto(datos, 3 + INSTANCIA_BYTES)
                    for ((_, direccionIf) in interfaces) enviarBaliza(bal, direccionIf, destino, datos)
                }
                usleep((periodoBalizaMs * 1000).toUInt())
            }
        }

        enHilo {
            val buffer = ByteArray(64)
            memScoped {
                val origen = alloc<sockaddr_in>()
                val largo = alloc<socklen_tVar>()
                while (activo.value == 1) {
                    largo.value = sizeOf<sockaddr_in>().convert()
                    val n = buffer.usePinned { p ->
                        recvfrom(bal, p.addressOf(0), buffer.size.convert(), 0, origen.ptr.reinterpret(), largo.ptr)
                    }.toInt()
                    if (n < 0) continue // plazo de un segundo agotado: vuelta a mirar si sigue activo
                    if (n != BALIZA_BYTES || buffer[0] != Cerca.VERSION) continue
                    if (buffer.copyOfRange(1, 1 + INSTANCIA_BYTES).contentEquals(instancia)) continue // la propia
                    val puerto = ((buffer[1 + INSTANCIA_BYTES].toInt() and 0xff) shl 8) or (buffer[2 + INSTANCIA_BYTES].toInt() and 0xff)
                    val sello = buffer.copyOfRange(3 + INSTANCIA_BYTES, BALIZA_BYTES)
                    val ip = origen.sin_addr.s_addr
                    alVer(sello) { abrir(ip, puerto) }
                }
            }
        }
    }

    override fun desactivar() {
        if (!activo.compareAndSet(1, 0)) return
        // Cerrar los descriptores despierta a los bucles bloqueados (accept y recvfrom vuelven con error).
        shutdown(servidor, SHUT_RDWR)
        cerrarFd(servidor)
        cerrarFd(baliza)
        servidor = -1
        baliza = -1
        Log.i(TAG, "Red local apagada")
    }

    // ---------------- Sockets ----------------

    private fun abrirServidor(): Int {
        val fd = socket(AF_INET, SOCK_STREAM, 0)
        check(fd >= 0) { "socket TCP: errno $errno" }
        opcion(fd, SOL_SOCKET, SO_REUSEADDR, 1)
        memScoped {
            val dir = alloc<sockaddr_in>()
            dir.sin_len = sizeOf<sockaddr_in>().convert()
            dir.sin_family = AF_INET.convert()
            dir.sin_port = 0u
            dir.sin_addr.s_addr = INADDR_ANY
            if (bind(fd, dir.ptr.reinterpret(), sizeOf<sockaddr_in>().convert()) != 0 || listen(fd, 8) != 0) {
                cerrarFd(fd)
                error("no se pudo escuchar por TCP: errno $errno")
            }
            val largo = alloc<socklen_tVar>().apply { value = sizeOf<sockaddr_in>().convert() }
            getsockname(fd, dir.ptr.reinterpret(), largo.ptr)
            puertoTcp = puertoDe(dir.sin_port)
        }
        return fd
    }

    private fun abrirBaliza(): Int {
        val fd = socket(AF_INET, SOCK_DGRAM, 0)
        check(fd >= 0) { "socket UDP: errno $errno" }
        opcion(fd, SOL_SOCKET, SO_REUSEADDR, 1)
        opcion(fd, SOL_SOCKET, SO_REUSEPORT, 1)
        memScoped {
            val dir = alloc<sockaddr_in>()
            dir.sin_len = sizeOf<sockaddr_in>().convert()
            dir.sin_family = AF_INET.convert()
            dir.sin_port = redDe(puertoBaliza)
            dir.sin_addr.s_addr = INADDR_ANY
            if (bind(fd, dir.ptr.reinterpret(), sizeOf<sockaddr_in>().convert()) != 0) {
                cerrarFd(fd)
                error("no se pudo abrir el puerto de la baliza $puertoBaliza: errno $errno")
            }
            val ttl = alloc<ByteVar>().apply { value = 1 }
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, ttl.ptr, 1u)
            // El bucle local solo hace falta en las pruebas; la propia baliza se descarta igual por la instancia.
            val bucle = alloc<ByteVar>().apply { value = if (incluirBucleLocal) 1 else 0 }
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, bucle.ptr, 1u)
            val plazo = alloc<timeval>().apply { tv_sec = 1; tv_usec = 0 }
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, plazo.ptr, sizeOf<timeval>().convert())
        }
        return fd
    }

    private fun unirse(fd: Int, interfaz: UInt): Boolean = memScoped {
        val m = alloc<ip_mreq>()
        m.imr_multiaddr.s_addr = inet_addr(grupo)
        m.imr_interface.s_addr = interfaz
        setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, m.ptr, sizeOf<ip_mreq>().convert()) == 0
    }

    private fun enviarBaliza(fd: Int, interfaz: UInt, destinoGrupo: UInt, datos: ByteArray) = memScoped {
        val porDonde = alloc<in_addr>().apply { s_addr = interfaz }
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, porDonde.ptr, sizeOf<in_addr>().convert())
        val dir = alloc<sockaddr_in>()
        dir.sin_len = sizeOf<sockaddr_in>().convert()
        dir.sin_family = AF_INET.convert()
        dir.sin_port = redDe(puertoBaliza)
        dir.sin_addr.s_addr = destinoGrupo
        datos.usePinned { p ->
            sendto(fd, p.addressOf(0), datos.size.convert(), 0, dir.ptr.reinterpret<sockaddr>(), sizeOf<sockaddr_in>().convert())
        }
    }

    private fun abrir(ip: UInt, puerto: Int): CanalCerca? {
        val fd = socket(AF_INET, SOCK_STREAM, 0)
        if (fd < 0) return null
        val ok = memScoped {
            val dir = alloc<sockaddr_in>()
            dir.sin_len = sizeOf<sockaddr_in>().convert()
            dir.sin_family = AF_INET.convert()
            dir.sin_port = redDe(puerto)
            dir.sin_addr.s_addr = ip
            // connect con plazo: no bloqueante + poll, y vuelta a bloqueante para el canal.
            val banderas = fcntl(fd, F_GETFL, 0)
            fcntl(fd, F_SETFL, banderas or O_NONBLOCK)
            val r = connect(fd, dir.ptr.reinterpret(), sizeOf<sockaddr_in>().convert())
            val conectado = if (r == 0) {
                true
            } else if (errno == EINPROGRESS) {
                val p = alloc<pollfd>().apply { this.fd = fd; events = POLLOUT.convert() }
                if (poll(p.ptr, 1u, PLAZO_CONEXION_MS) == 1) {
                    val err = alloc<IntVar>()
                    val largo = alloc<socklen_tVar>().apply { value = sizeOf<IntVar>().convert() }
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, err.ptr, largo.ptr)
                    err.value == 0
                } else {
                    false
                }
            } else {
                false
            }
            fcntl(fd, F_SETFL, banderas)
            conectado
        }
        if (!ok) {
            Log.w(TAG, "No se pudo abrir hacia ${ipTexto(ip)}:$puerto")
            cerrarFd(fd)
            return null
        }
        configurarTcp(fd)
        return CanalFd(fd, "tcp→${ipTexto(ip)}:$puerto")
    }

    private fun configurarTcp(fd: Int) {
        // Sin esto, escribir en un socket que el otro cerró mata la app con SIGPIPE.
        opcion(fd, SOL_SOCKET, SO_NOSIGPIPE, 1)
        opcion(fd, IPPROTO_TCP, TCP_NODELAY, 1)
        memScoped {
            val plazo = alloc<timeval>().apply { tv_sec = PLAZO_LECTURA_S.convert(); tv_usec = 0 }
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, plazo.ptr, sizeOf<timeval>().convert())
        }
    }

    /** Las interfaces con IPv4 que admiten multicast: (nombre, dirección en orden de red). */
    private fun interfacesDeRed(): List<Pair<String, UInt>> = memScoped {
        val lista = allocPointerTo<ifaddrs>()
        if (getifaddrs(lista.ptr) != 0) return@memScoped emptyList()
        val out = mutableListOf<Pair<String, UInt>>()
        try {
            var p: CPointer<ifaddrs>? = lista.value
            while (p != null) {
                val ifa = p.pointed
                val banderas = ifa.ifa_flags.toInt()
                val dir = ifa.ifa_addr
                val arriba = banderas and IFF_UP != 0 && banderas and IFF_MULTICAST != 0
                val bucle = banderas and IFF_LOOPBACK != 0
                if (dir != null && dir.pointed.sa_family.toInt() == AF_INET && arriba && (incluirBucleLocal || !bucle)) {
                    val nombreIf = ifa.ifa_name?.toKString() ?: "?"
                    if (out.none { it.first == nombreIf }) out.add(nombreIf to dir.reinterpret<sockaddr_in>().pointed.sin_addr.s_addr)
                }
                p = ifa.ifa_next
            }
        } finally {
            freeifaddrs(lista.value)
        }
        out
    }

    private fun direccionDe(fd: Int, remoto: Boolean): String = memScoped {
        val dir = alloc<sockaddr_in>()
        val largo = alloc<socklen_tVar>().apply { value = sizeOf<sockaddr_in>().convert() }
        val r = if (remoto) platform.posix.getpeername(fd, dir.ptr.reinterpret(), largo.ptr) else getsockname(fd, dir.ptr.reinterpret(), largo.ptr)
        if (r == 0) "${ipTexto(dir.sin_addr.s_addr)}:${puertoDe(dir.sin_port)}" else "?"
    }

    private fun opcion(fd: Int, nivel: Int, nombreOpcion: Int, valor: Int) = memScoped {
        val v = alloc<IntVar>().apply { value = valor }
        setsockopt(fd, nivel, nombreOpcion, v.ptr, sizeOf<IntVar>().convert())
    }

    companion object {
        private const val TAG = "MedioRedLocal"
        const val GRUPO = "239.77.42.1"
        const val PUERTO_BALIZA = 47142
        private const val INSTANCIA_BYTES = 8
        private const val BALIZA_BYTES = 1 + INSTANCIA_BYTES + 2 + Cerca.SELLO_BYTES
        private const val PLAZO_CONEXION_MS = 3_000
        /** Más que el latido del transporte (30 s) y menos que su silencio muerto (120 s). */
        private const val PLAZO_LECTURA_S = 90

        /** El puerto en orden de red (big-endian). */
        internal fun redDe(puerto: Int): UShort = (((puerto and 0xff) shl 8) or ((puerto shr 8) and 0xff)).toUShort()

        internal fun puertoDe(red: UShort): Int = ((red.toInt() and 0xff) shl 8) or ((red.toInt() shr 8) and 0xff)

        internal fun ipTexto(ip: UInt): String = memScoped {
            val a = alloc<in_addr>().apply { s_addr = ip }
            inet_ntoa(a.readValue())?.toKString() ?: "?"
        }

        internal fun cerrarFd(fd: Int) {
            if (fd >= 0) close(fd)
        }

        /** Un bucle que bloquea (accept, recvfrom, read) va en un hilo de GCD aparte. */
        internal fun enHilo(bucle: () -> Unit) {
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT.convert(), 0u)) { bucle() }
        }
    }
}

/** Un [CanalCerca] sobre un descriptor de socket TCP. */
class CanalFd(private val fd: Int, override val descripcion: String) : CanalCerca {
    private val cerrado = AtomicInt(0)

    override fun leerExacto(n: Int): ByteArray {
        val b = ByteArray(n)
        var leidos = 0
        while (leidos < n) {
            val r = b.usePinned { p -> recv(fd, p.addressOf(leidos), (n - leidos).convert(), 0) }.toInt()
            if (r <= 0) throw IllegalStateException("el otro extremo cerró o no contesta ($descripcion)")
            leidos += r
        }
        return b
    }

    override fun escribir(datos: ByteArray) {
        var escritos = 0
        while (escritos < datos.size) {
            val r = datos.usePinned { p -> send(fd, p.addressOf(escritos), (datos.size - escritos).convert(), 0) }.toInt()
            if (r <= 0) throw IllegalStateException("no se pudo escribir ($descripcion): errno $errno")
            escritos += r
        }
    }

    override fun cerrar() {
        if (!cerrado.compareAndSet(0, 1)) return
        shutdown(fd, SHUT_RDWR)
        close(fd)
    }
}
