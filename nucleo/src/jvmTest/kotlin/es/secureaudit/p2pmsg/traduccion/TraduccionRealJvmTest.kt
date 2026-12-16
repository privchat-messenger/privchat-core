package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * De punta a punta con el **motor real** (bergamot por JNI) y los **paquetes
 * reales** de `herramientas/modelos/empaquetar.py`: se «descargan» de una
 * carpeta (la red es lo único de mentira), se cifran en el ContentVault, se
 * cargan desde memoria y se traduce.
 *
 * Hace falta la biblioteca (variable `PRIVCHAT_TRADUCTOR=<ruta>` o
 * `nativo/<plataforma>/`) y los paquetes (`PRIVCHAT_PAQUETES=<carpeta con m/>`).
 * Si falta algo, se omite.
 */
class TraduccionRealJvmTest {

    private lateinit var dir: File
    private lateinit var storage: SecureStorage
    private lateinit var modelos: GestorModelos
    private lateinit var traductor: Traductor

    private val xmr = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"

    private fun carpetaPaquetes(): String? = System.getProperty("privchat.paquetes") ?: System.getenv("PRIVCHAT_PAQUETES")

    private fun biblioteca(): File? {
        (System.getProperty("privchat.traductor") ?: System.getenv("PRIVCHAT_TRADUCTOR"))?.let { return File(it).takeIf(File::isFile) }
        val so = System.getProperty("os.name").lowercase()
        val (carpeta, nombre) = when {
            so.contains("win") -> "windows-x86_64" to "privchat_traductor.dll"
            so.contains("mac") -> "macos-aarch64" to "libprivchat_traductor.dylib"
            else -> "linux-x86_64" to "libprivchat_traductor.so"
        }
        return listOf("nativo", "../nativo").map { File(File(it, carpeta), nombre) }.firstOrNull { it.isFile }
    }

    @Before fun preparar() {
        val lib = biblioteca()
        val paquetes = carpetaPaquetes()?.let { File(it, "m") }
        assumeTrue("falta la biblioteca privchat_traductor", lib != null)
        assumeTrue("faltan los paquetes (-Dprivchat.paquetes)", paquetes?.isDirectory == true)
        TraductorNativo.ruta = lib!!.absolutePath
        assumeTrue("la biblioteca no carga", TraductorNativo.disponible)
        dir = File.createTempFile("privchat-trad-real", "").also { it.delete(); it.mkdirs() }
        storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "a.db").absolutePath, "clave".toCharArray()))
        val red = DescargadorModelos { huella, que -> File(File(paquetes, huella), que).takeIf { it.isFile }?.readBytes() }
        modelos = GestorModelos(Fichero(File(dir, GestorModelos.CARPETA).absolutePath), IndiceTraduccion(storage), { ByteArray(32) { 7 } }, red, { true }, Dispatchers.IO)
        traductor = Traductor(TraductorNativo, modelos, Dispatchers.IO)
    }

    @After fun limpiar() {
        if (::traductor.isInitialized) runBlocking { traductor.soltar() }
        if (::storage.isInitialized) storage.close()
        if (::dir.isInitialized) dir.deleteRecursively()
    }

    private fun bajar(id: String) = runBlocking {
        modelos.descargar(id)
        val fin = withTimeout(300_000) { modelos.estados.first { it[id] is GestorModelos.Estado.Listo || it[id] is GestorModelos.Estado.Fallo } }[id]
        assertIs<GestorModelos.Estado.Listo>(fin, "descarga de $id")
    }

    @Test fun ruso_a_espanol_por_el_ingles_con_direccion_cifra_y_negacion(): Unit = runBlocking {
        val original = "Я не приду завтра в 18:30. Переведи 300 рублей на $xmr, пожалуйста."
        // Sin paquetes: dice cuáles faltan y no traduce.
        val antes = traductor.traducir(original, "ru", "es")
        assertEquals(Traductor.Resultado.FaltanPaquetes(listOf("texto-ru", "texto-es")), antes)
        bajar("texto-ru"); bajar("texto-es")

        val t0 = System.nanoTime()
        val r = traductor.traducir(original, "ru", "es")
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertIs<Traductor.Resultado.Hecha>(r)
        println("ru→es en $ms ms (con carga de dos modelos): ${r.texto}  avisos=${r.avisos}")
        assertTrue(r.texto.contains(xmr), "la dirección de Monero sale idéntica")
        assertEquals(listOf(xmr), Fragmentos.direccionesMonero(original), "«Pagar» toma la del original")
        assertTrue(r.texto.contains("18:30") && r.texto.contains("300"), "las cifras siguen")
        assertTrue(r.avisos.isEmpty(), "sin avisos: ${r.avisos}")
        assertEquals(true, Comprobaciones.tieneNegacion(r.texto, "es"), "la negación sigue")
        assertFalse(r.texto.contains("ZZZ"), "ninguna marca a la vista")
        // De uno en uno: al acabar hay un solo modelo cargado.
        assertEquals(1, TraductorNativo.cargados())

        val t1 = System.nanoTime()
        val r2 = traductor.traducir("Спасибо, увидимся в субботу 🙂", "ru", "en")
        println("ru→en en ${(System.nanoTime() - t1) / 1_000_000} ms: ${(r2 as? Traductor.Resultado.Hecha)?.texto}")
        assertIs<Traductor.Resultado.Hecha>(r2)
        assertTrue(r2.texto.endsWith(" 🙂"), "el emoji del final sigue: «${r2.texto}»")
        val r3 = traductor.traducir("Я купил 🍎 и 🍌 вчера", "ru", "en")
        println("ru→en con emojis en medio: ${(r3 as? Traductor.Resultado.Hecha)?.texto ?: r3}")
        assertIs<Traductor.Resultado.Hecha>(r3)
        assertTrue(r3.texto.contains("🍎") && r3.texto.contains("🍌"))

        traductor.soltar()
        assertEquals(0, TraductorNativo.cargados())
    }

    @Test fun control_sin_proteger_el_modelo_estropea_la_direccion(): Unit = runBlocking {
        // El control del §8.2: la misma frase SIN sacar la dirección. Si esto
        // dejara de fallar, la protección seguiría siendo obligatoria, pero la
        // prueba de arriba ya no demostraría nada por sí sola.
        bajar("texto-ru")
        val original = "Переведи 300 рублей на $xmr, пожалуйста."
        val modelo = modelos.leer("texto-ru", "ruen.modelo")!!
        val lista = modelos.leer("texto-ru", "ruen.lista")!!
        val vocab = modelos.leer("texto-ru", "ruen.vocab")!!
        val id = TraductorNativo.cargar(modelo, lista, vocab, null)
        assertTrue(id != 0L, "carga: ${TraductorNativo.ultimoError}")
        val crudo = TraductorNativo.traducir(id, original)!!
        TraductorNativo.soltar(id)
        println("sin proteger: $crudo")
        assertFalse(crudo.contains(xmr), "sin proteger, el modelo NO conserva la dirección")
    }

    @Test fun chino_a_ingles_con_vocabularios_separados(): Unit = runBlocking {
        val p = carpetaPaquetes()
        assumeTrue(ModelosConocidos.texto("zh") != null && File(p, "m/${ModelosConocidos.texto("zh")!!.huella}").isDirectory)
        bajar("texto-zh")
        val r = traductor.traducir("明天五点在北站见，不要迟到。", "zh", "en")
        println("zh→en: ${(r as? Traductor.Resultado.Hecha)?.texto}")
        assertIs<Traductor.Resultado.Hecha>(r)
        val r2 = traductor.traducir("See you tomorrow at 5 at the north station.", "en", "zh")
        println("en→zh: ${(r2 as? Traductor.Resultado.Hecha)?.texto} avisos=${(r2 as? Traductor.Resultado.Hecha)?.avisos}")
        assertIs<Traductor.Resultado.Hecha>(r2)
        Unit
    }
}
