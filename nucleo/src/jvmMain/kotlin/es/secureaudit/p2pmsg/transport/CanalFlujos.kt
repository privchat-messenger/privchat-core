package es.secureaudit.p2pmsg.transport

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

/**
 * Un [CanalCerca] sobre dos flujos de bytes: el socket TCP de la red local
 * en el escritorio y en Android, y el `BluetoothSocket` de un canal L2CAP,
 * que también da `InputStream`/`OutputStream`. El enlace no distingue uno
 * de otro, que es la gracia.
 */
class CanalFlujos(
    private val entrada: InputStream,
    private val salida: OutputStream,
    private val alCerrar: () -> Unit,
    override val descripcion: String,
) : CanalCerca {

    override fun leerExacto(n: Int): ByteArray {
        val b = ByteArray(n)
        var leidos = 0
        while (leidos < n) {
            val r = entrada.read(b, leidos, n - leidos)
            if (r < 0) throw EOFException("el otro extremo cerró ($descripcion)")
            leidos += r
        }
        return b
    }

    override fun escribir(datos: ByteArray) {
        salida.write(datos)
        salida.flush()
    }

    override fun cerrar() {
        runCatching { entrada.close() }
        runCatching { salida.close() }
        runCatching { alCerrar() }
    }
}
