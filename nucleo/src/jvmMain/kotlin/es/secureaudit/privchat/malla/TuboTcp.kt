package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.Registro as Log
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.concurrent.thread

/**
 * El «tubo» hacia un nodo Meshtastic por TCP (puerto 4403 del nodo con wifi,
 * o `meshtasticd` en Linux, o un puente serie↔TCP en las pruebas), con la
 * cabecera de cable `0x94 0xC3 largo` ([Meshtastic.Cable]). El escritorio y
 * el bot lo usan; Android y el iPhone ponen su tubo Bluetooth.
 */
class TuboTcp private constructor(private val socket: Socket, private val alMensaje: (ByteArray) -> Unit) : TuboMalla {
    private val salida = socket.getOutputStream()
    @Volatile private var abierto = true

    init {
        thread(isDaemon = true, name = "malla-tcp-lector") {
            val desenvolvedor = Meshtastic.Cable.Desenvolvedor { m -> runCatching { alMensaje(m) }.onFailure { Log.w(TAG, "Mensaje del nodo descartado", it) } }
            val buf = ByteArray(4096)
            try {
                val entrada = socket.getInputStream()
                while (abierto) {
                    val n = entrada.read(buf)
                    if (n < 0) break
                    desenvolvedor.recibir(buf.copyOf(n))
                }
            } catch (e: IOException) {
                if (abierto) Log.w(TAG, "Tubo TCP cerrado: ${e.message}")
            } finally {
                abierto = false
                runCatching { socket.close() }
                alCerrar?.invoke()
            }
        }
    }

    @Volatile var alCerrar: (() -> Unit)? = null

    override val activo: Boolean get() = abierto

    override fun enviar(mensaje: ByteArray): Boolean {
        if (!abierto) return false
        return try {
            synchronized(salida) {
                salida.write(Meshtastic.Cable.envolver(mensaje))
                salida.flush()
            }
            true
        } catch (e: IOException) {
            Log.w(TAG, "No se pudo escribir al nodo: ${e.message}")
            false
        }
    }

    override fun cerrar() {
        abierto = false
        runCatching { socket.close() }
    }

    companion object {
        private const val TAG = "TuboTcp"

        /** Conecta con plazo; null si no hay nodo ahí. */
        fun conectar(host: String, puerto: Int, alMensaje: (ByteArray) -> Unit, plazoMs: Int = 5_000): TuboTcp? = runCatching {
            val s = Socket()
            s.connect(InetSocketAddress(host, puerto), plazoMs)
            s.tcpNoDelay = true
            TuboTcp(s, alMensaje)
        }.onFailure { Log.w(TAG, "Sin nodo en $host:$puerto: ${it.message}") }.getOrNull()
    }
}
