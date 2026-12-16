package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Before
import org.junit.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * La descarga de un paquete de idioma (docs/diseno-traduccion-chats.md §5.3):
 * por trozos, comprobada trozo a trozo contra la huella de la app, cifrada en
 * disco, y que sigue donde se quedó si el proceso muere. La red es un espía.
 */
class GestorModelosJvmTest {

    private lateinit var dir: File
    private lateinit var storage: SecureStorage
    private val clave = ByteArray(32) { (it + 1).toByte() }
    private val trozos = 4

    // Un paquete de prueba de 4 MiB con dos ficheros dentro; el segundo cruza de un trozo a otro.
    private val f1 = ByteArray(700_000) { (it * 7).toByte() }
    private val f2 = ByteArray(2_500_000) { (it * 13 + 5).toByte() }
    private val paquete: ByteArray = PaqueteIdioma.montar(listOf("ruen.modelo" to f1, "ruen.lista" to f2)).copyOf(trozos * GestorModelos.TROZO)
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
    private fun trozo(n: Int) = paquete.copyOfRange(n * GestorModelos.TROZO, (n + 1) * GestorModelos.TROZO)
    private val indiceTrozos = (0 until trozos).map { sha(trozo(it)) }.reduce { a, b -> a + b }
    private val huella = sha(indiceTrozos).joinToString("") { "%02x".format(it) }
    private val conocidos = listOf(ModelosConocidos.Paquete("texto-ru", "ru", huella, trozos))

    /** El servidor de mentira: cuenta lo pedido y puede fallar o mentir. */
    private inner class Espia : DescargadorModelos {
        val pedidos = ArrayList<String>()
        var morirEn: String? = null
        var mentirEn: String? = null
        var mentiras = 0
        @Synchronized override fun obtener(huella: String, que: String): ByteArray? {
            assertEquals(this@GestorModelosJvmTest.huella, huella)
            pedidos.add(que)
            if (que == morirEn) return null
            if (que == mentirEn && mentiras-- > 0) return ByteArray(GestorModelos.TROZO) { 1 }
            return if (que == "i") indiceTrozos else trozo(que.toInt())
        }
    }

    @Before fun preparar() {
        dir = File.createTempFile("privchat-modelos", "").also { it.delete(); it.mkdirs() }
        storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "a.db").absolutePath, "clave".toCharArray()))
    }

    @After fun limpiar() {
        storage.close()
        dir.deleteRecursively()
    }

    private fun gestor(red: DescargadorModelos, tor: () -> Boolean = { true }) =
        GestorModelos(Fichero(File(dir, GestorModelos.CARPETA).absolutePath), IndiceTraduccion(storage), { clave }, red, tor, Dispatchers.IO, conocidos)

    private fun esperar(g: GestorModelos, hasta: (GestorModelos.Estado) -> Boolean) = runBlocking {
        withTimeout(60_000) { g.estados.first { hasta(it["texto-ru"] ?: GestorModelos.Estado.Ausente) } }["texto-ru"]!!
    }

    @Test fun baja_entero_cifra_y_devuelve_los_ficheros() {
        val red = Espia()
        val g = gestor(red)
        assertIs<GestorModelos.Estado.Ausente>(g.estado("texto-ru"))
        assertNull(g.leer("texto-ru", "ruen.modelo"), "sin bajar no hay nada")
        g.descargar("texto-ru")
        assertIs<GestorModelos.Estado.Listo>(esperar(g) { it is GestorModelos.Estado.Listo || it is GestorModelos.Estado.Fallo })
        assertEquals(listOf("i", "0", "1", "2", "3"), red.pedidos)
        assertContentEquals(f1, g.leer("texto-ru", "ruen.modelo"))
        assertContentEquals(f2, g.leer("texto-ru", "ruen.lista"))
        assertNull(g.leer("texto-ru", "otro"))
        // En disco: un solo fichero de nombre al azar, y ni un trozo en claro.
        val ficheros = File(dir, GestorModelos.CARPETA).listFiles()!!
        assertEquals(1, ficheros.size)
        assertTrue(ficheros[0].name.matches(Regex("[0-9a-f]{32}")))
        val crudo = ficheros[0].readBytes()
        assertFalse(String(crudo, Charsets.ISO_8859_1).contains("PCIDIOMA"), "la cabecera no está en claro")
        assertFalse(String(crudo, Charsets.ISO_8859_1).contains(String(f1.copyOfRange(1000, 1064), Charsets.ISO_8859_1)))
        // Otro gestor sobre la misma base (otro arranque): sigue listo y no pide nada.
        val red2 = Espia()
        val g2 = gestor(red2)
        assertIs<GestorModelos.Estado.Listo>(g2.estado("texto-ru"))
        assertContentEquals(f1, g2.leer("texto-ru", "ruen.modelo"))
        assertTrue(red2.pedidos.isEmpty())
    }

    @Test fun muere_a_la_mitad_y_sigue_donde_se_quedo() {
        // Primera vida: el trozo 2 no llega nunca.
        val red = Espia().apply { morirEn = "2" }
        val g = gestor(red)
        g.descargar("texto-ru")
        // Se «mata» en cuanto hay dos trozos en disco.
        esperar(g) { it is GestorModelos.Estado.Bajando && it.hechos == 2 }
        g.cancelar("texto-ru")
        esperar(g) { it is GestorModelos.Estado.Ausente }
        // Segunda vida: otro gestor, la red buena. No vuelve a pedir el 0 ni el 1.
        val red2 = Espia()
        val g2 = gestor(red2)
        assertIs<GestorModelos.Estado.Ausente>(g2.estado("texto-ru"), "a medias no cuenta como descargado")
        assertNull(g2.leer("texto-ru", "ruen.modelo"))
        g2.descargar("texto-ru")
        assertIs<GestorModelos.Estado.Listo>(esperar(g2) { it is GestorModelos.Estado.Listo || it is GestorModelos.Estado.Fallo })
        assertEquals(listOf("i", "2", "3"), red2.pedidos)
        assertContentEquals(f2, g2.leer("texto-ru", "ruen.lista"))
    }

    @Test fun un_trozo_falso_no_llega_al_disco_y_se_vuelve_a_pedir() {
        val red = Espia().apply { mentirEn = "1"; mentiras = 1 }
        val g = gestor(red)
        g.descargar("texto-ru")
        assertIs<GestorModelos.Estado.Listo>(esperar(g) { it is GestorModelos.Estado.Listo || it is GestorModelos.Estado.Fallo })
        assertEquals(2, red.pedidos.count { it == "1" })
        assertContentEquals(f1, g.leer("texto-ru", "ruen.modelo"))
    }

    @Test fun un_indice_que_no_sale_de_la_huella_no_baja_nada() {
        val red = object : DescargadorModelos {
            val pedidos = ArrayList<String>()
            @Synchronized override fun obtener(huella: String, que: String): ByteArray? {
                pedidos.add(que)
                return if (que == "i") ByteArray(trozos * 32) { 9 } else trozo(que.toInt())
            }
        }
        val g = GestorModelos(Fichero(File(dir, GestorModelos.CARPETA).absolutePath), IndiceTraduccion(storage), { clave }, red, { true }, Dispatchers.IO, conocidos)
        g.descargar("texto-ru")
        val fin = esperar(g) { it is GestorModelos.Estado.Listo || it is GestorModelos.Estado.Fallo }
        assertEquals(GestorModelos.Estado.Fallo(GestorModelos.Motivo.NO_CUADRA), fin)
        assertTrue(red.pedidos.all { it == "i" }, "no se pidió ningún trozo: ${red.pedidos}")
    }

    @Test fun sin_tor_espera_y_no_pide() {
        val red = Espia()
        var tor = false
        val g = gestor(red) { tor }
        g.descargar("texto-ru")
        val e = esperar(g) { it is GestorModelos.Estado.Bajando && it.esperando }
        assertIs<GestorModelos.Estado.Bajando>(e)
        Thread.sleep(500)
        assertTrue(red.pedidos.isEmpty(), "sin Tor no sale ninguna petición")
        tor = true
        assertIs<GestorModelos.Estado.Listo>(esperar(g) { it is GestorModelos.Estado.Listo || it is GestorModelos.Estado.Fallo })
    }

    @Test fun borrar_tritura_el_fichero_y_la_fila() = runBlocking {
        val g = gestor(Espia())
        g.descargar("texto-ru")
        esperar(g) { it is GestorModelos.Estado.Listo }
        g.borrar("texto-ru")
        assertIs<GestorModelos.Estado.Ausente>(g.estado("texto-ru"))
        assertEquals(0, File(dir, GestorModelos.CARPETA).listFiles()!!.size)
        assertTrue(IndiceTraduccion(storage).paquetes().isEmpty())
    }
}
