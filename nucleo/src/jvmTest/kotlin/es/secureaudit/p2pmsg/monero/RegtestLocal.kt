package es.secureaudit.p2pmsg.monero

import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.nio.file.Files

/**
 * Un `monerod --regtest` local para las pruebas del monedero: cadena local,
 * falsa y sin valor. [arrancar] se omite (assume) si no están la biblioteca
 * (`monero-jni/construir-linux.sh`) o `monerod` (variable `MONEROD`, o
 * `~/monero-fase0/bin/monerod`). Con `MONERO_REGTEST_PUERTO` usa uno que ya
 * esté corriendo en 127.0.0.1 (desde Windows, el de WSL).
 */
class RegtestLocal : AutoCloseable {

    private var proceso: Process? = null
    private val datos: File = Files.createTempDirectory("regtest-datos").toFile()
    var puerto = 0
        private set

    val nodo: String get() = "127.0.0.1:$puerto"

    fun arrancar(): RegtestLocal {
        assumeTrue("privchat_monero no compilada en esta máquina", biblioteca())
        // Uno que ya corre (en Windows: el de WSL, que reenvía localhost).
        System.getenv("MONERO_REGTEST_PUERTO")?.toIntOrNull()?.let { puerto = it; return this }
        val exe = (System.getenv("MONEROD")?.let { File(it) } ?: File(System.getProperty("user.home"), "monero-fase0/bin/monerod"))
            .takeIf { it.canExecute() }
        assumeTrue("sin monerod (MONEROD o ~/monero-fase0/bin/monerod)", exe != null)
        puerto = ServerSocket(0).use { it.localPort }
        proceso = ProcessBuilder(
            exe!!.absolutePath, "--regtest", "--offline", "--fixed-difficulty", "1",
            "--data-dir", datos.absolutePath, "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", puerto.toString(),
            "--p2p-bind-port", ServerSocket(0).use { it.localPort }.toString(), "--no-zmq", "--non-interactive", "--log-level", "0",
        ).redirectErrorStream(true).redirectOutput(File(datos, "monerod.log")).start()
        val fin = System.currentTimeMillis() + 60_000
        while (System.currentTimeMillis() < fin) {
            if (runCatching { abrir("/get_height").inputStream.readBytes() }.isSuccess) return this
            Thread.sleep(300)
        }
        error("monerod --regtest no arrancó")
    }

    private fun abrir(ruta: String) = (URI("http://127.0.0.1:$puerto$ruta").toURL().openConnection() as HttpURLConnection)
        .apply { connectTimeout = 2000; readTimeout = 30_000 }

    fun minar(direccion: String, bloques: Int) {
        val c = abrir("/json_rpc")
        c.requestMethod = "POST"
        c.doOutput = true
        c.outputStream.write(
            """{"jsonrpc":"2.0","id":"0","method":"generateblocks","params":{"amount_of_blocks":$bloques,"wallet_address":"$direccion"}}"""
                .toByteArray(),
        )
        val r = c.inputStream.bufferedReader().readText()
        assertTrue("generateblocks: $r", r.contains("\"height\""))
    }

    /** TCP simple, solo a 127.0.0.1: el papel de arti en la app. */
    val tcp = TransporteMonero { host, port, peticion, plazoMs, _ ->
        if (host != "127.0.0.1" && host != "localhost") return@TransporteMonero null
        runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port.toInt()), 5000)
                s.soTimeout = plazoMs.coerceAtLeast(1000)
                s.getOutputStream().write(peticion)
                s.getInputStream().readBytes()
            }
        }.getOrNull()
    }

    override fun close() {
        proceso?.destroy()
        proceso?.waitFor()
        datos.deleteRecursively()
    }

    companion object {
        fun biblioteca(): Boolean {
            if (MoneroNativo.disponible) return true
            val so = System.getProperty("os.name").lowercase()
            val (carpeta, nombre) = if (so.startsWith("windows")) "windows-x86_64" to "privchat_monero.dll" else "linux-x86_64" to "libprivchat_monero.so"
            for (base in listOf("nativo/$carpeta", "../nativo/$carpeta")) {
                val f = File(base, nombre)
                if (f.isFile) {
                    MoneroNativo.ruta = f.absolutePath
                    if (MoneroNativo.cargar()) return true
                }
            }
            return false
        }
    }
}
