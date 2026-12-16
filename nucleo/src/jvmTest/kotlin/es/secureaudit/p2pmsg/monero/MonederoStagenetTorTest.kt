package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.transport.ArtiNative
import es.secureaudit.p2pmsg.transport.TorStatus
import es.secureaudit.p2pmsg.transport.TorTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * El monedero por **Tor real, dentro del proceso** (docs/diseno-monedero-monero.md
 * §4.1, fase 1): arti de la app ([TorTransport]) y la petición cruda nueva
 * (`nativeTorPeticionCruda`), contra un nodo de **stagenet** `.onion`. Crea un
 * monedero empezando en la altura del nodo (§13.5) y mide lo que baja.
 *
 * No corre sola: hace falta red y tarda minutos.
 *
 *     MONERO_STAGENET_TOR=1 gradlew :nucleo:jvmTest --tests '*MonederoStagenetTor*'
 *
 * Stagenet: monedas de prueba sin valor. No envía nada.
 */
class MonederoStagenetTorTest {

    private val nodos = (System.getenv("MONERO_NODOS")
        ?: "y7cwtar2aoie6gl4xr26p7i2ywaamvcqq2w3xvqb5g3t3nm5khcufmqd.onion:38089").split(' ', ',').filter { it.isNotBlank() }

    private fun nativa(nombre: String): File? {
        val so = System.getProperty("os.name").lowercase()
        val (carpeta, fichero) = when {
            so.startsWith("windows") -> "windows-x86_64" to "$nombre.dll"
            so.startsWith("mac") -> "macos-aarch64" to "lib$nombre.dylib"
            else -> "linux-x86_64" to "lib$nombre.so"
        }
        return listOf("nativo/$carpeta", "../nativo/$carpeta").map { File(it, fichero) }.firstOrNull { it.isFile }
    }

    @Test
    fun crear_y_sincronizar_por_tor_dentro_del_proceso() {
        assumeTrue("solo con MONERO_STAGENET_TOR=1", System.getenv("MONERO_STAGENET_TOR") == "1")
        val monero = nativa("privchat_monero")
        val arti = nativa("privchat_arti")
        assumeTrue("faltan las bibliotecas nativas", monero != null && arti != null)
        MoneroNativo.ruta = monero!!.absolutePath
        ArtiNative.ruta = arti!!.absolutePath
        val dir = Files.createTempDirectory("monero-stagenet").toFile()
        val tor = TorTransport(
            stateDir = File(dir, "tor_state"),
            cacheDir = File(dir, "tor_cache"),
            onionKeyVault = File(dir, "tor_hsid.bin"),
            contentKey = ByteArray(32).also { SecureRandom().nextBytes(it) },
        )
        try {
            val t0 = System.currentTimeMillis()
            val estado = tor.start()
            println(">>> arti: $estado en ${(System.currentTimeMillis() - t0) / 1000} s")
            assumeTrue("Tor no arrancó: $estado", estado is TorStatus.Online)

            val peticiones = AtomicInteger()
            val recibidos = AtomicLong()
            val destinos = ConcurrentHashMap.newKeySet<String>()
            val porTor = TransporteMoneroTor { tor }
            val contado = TransporteMonero { host, puerto, peticion, plazoMs, paraEmitir ->
                destinos += "$host:$puerto"
                peticiones.incrementAndGet()
                porTor.peticion(host, puerto, peticion, plazoMs, paraEmitir)?.also { recibidos.addAndGet(it.size.toLong()) }
            }
            // Clearnet: ni lo intenta.
            assertEquals(null, porTor.peticion("node.monerodevs.org", "38089", "GET / HTTP/1.1\r\n\r\n".encodeToByteArray(), 5000, false))

            var nodo: String? = null
            var altura: Long? = null
            for (n in nodos) {
                val t1 = System.currentTimeMillis()
                altura = runCatching { NodoMonero.altura(contado, n) }.getOrNull()
                println(">>> $n: altura=$altura en ${(System.currentTimeMillis() - t1) / 1000.0} s")
                if (altura != null) { nodo = n; break }
            }
            assumeTrue("ningún nodo .onion de stagenet contestó", nodo != null)

            val inicio = altura!! - NodoMonero.MARGEN_INICIO
            val m = MotorMoneroJni.crear(File(dir, "monedero").absolutePath, "c".repeat(64).toByteArray(),
                RedMonero.STAGENET, inicio, "English", contado)
            try {
                m.conectar(nodo!!)
                val t2 = System.currentTimeMillis()
                val antes = recibidos.get()
                val bloques = m.sincronizar()
                val s = (System.currentTimeMillis() - t2) / 1000.0
                val mb = (recibidos.get() - antes) / 1e6
                println(">>> monedero nuevo desde $inicio: bloques=$bloques en $s s, $mb MB por Tor, ${peticiones.get()} peticiones")
                assertEquals("empieza donde se le dijo", inicio, m.alturaInicio())
                assertTrue("sincronizó hasta la punta", m.alturaSincronizada >= altura)
                assertEquals(SaldoMonero(0, 0), m.saldo())
                val (_, sub) = m.subdireccionNueva("prueba")
                assertEquals(2, MotorMoneroJni.validarDireccion(RedMonero.STAGENET, sub))
            } finally {
                m.cerrar()
            }
            assertEquals("solo el nodo .onion", setOf(nodo), destinos.toSet())
        } finally {
            runCatching { tor.stop() }
            dir.deleteRecursively()
        }
    }
}
