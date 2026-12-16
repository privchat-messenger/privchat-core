package es.secureaudit.p2pmsg.transport

import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.FixMethodOrder
import org.junit.Test
import org.junit.runners.MethodSorters
import java.io.File

/**
 * [ArtiNative.ruta]: cargar la biblioteca nativa por ruta absoluta, que es lo
 * que necesita una aplicacion de escritorio empaquetada (no tiene un
 * `java.library.path` util) y lo que **no** debe pasar en Android, donde la
 * ruta se queda en null y el comportamiento es el de siempre.
 *
 * El orden importa: `load()` recuerda que ya cargo, asi que la prueba del
 * camino malo tiene que ir antes que la del bueno. De ahi el `FixMethodOrder`
 * y los nombres numerados; sin eso la suite pasaria o no segun el orden que
 * eligiera la JVM, que es justo la clase de prueba que no sirve.
 */
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class ArtiNativeRutaTest {

    @After
    fun limpiar() {
        ArtiNative.ruta = null
    }

    /**
     * Con una ruta que no existe, `load()` dice que no **y no cae** al
     * `loadLibrary` de siempre. Que no caiga es la parte que importa: si
     * alguien fijo la ruta, cargar otra biblioteca distinta --la que toque
     * encontrar por el camino de busqueda del sistema-- seria meter en el
     * proceso que tiene las claves abiertas un binario que nadie eligio.
     */
    @Test
    fun a_rutaInexistenteNoCargaNada() {
        val inventada = File(System.getProperty("java.io.tmpdir"), "no-existe-privchat_arti.bin")
        assertFalse("la prueba no vale si el fichero existe", inventada.exists())
        ArtiNative.ruta = inventada.absolutePath
        assertFalse("con ruta mala tiene que decir que no", ArtiNative.load())
    }

    /**
     * Y con la ruta buena carga de verdad. Se salta donde no este compilada
     * (por ejemplo en una maquina donde nadie ha construido la nativa): la
     * prueba afirma cuando puede afirmar, y no finge cuando no.
     */
    @Test
    fun b_rutaBuenaCarga() {
        val nativa = nativaDeEstaPlataforma() ?: return
        ArtiNative.ruta = nativa.absolutePath
        assertTrue("la nativa de ${nativa.name} tendria que cargar", ArtiNative.load())
    }

    private fun nativaDeEstaPlataforma(): File? {
        val so = System.getProperty("os.name").lowercase()
        val arco = System.getProperty("os.arch").let { if (it == "amd64") "x86_64" else it }
        val (carpeta, nombre) = if (so.startsWith("windows")) {
            "windows-$arco" to "privchat_arti.dll"
        } else {
            "linux-$arco" to "libprivchat_arti.so"
        }
        // Las nativas viven en nativo/ en la raiz del arbol; desde :nucleo, un
        // nivel arriba. No van al repositorio, asi que pueden no estar.
        val f = File(File(System.getProperty("user.dir")).parentFile, "nativo/$carpeta/$nombre")
        return if (f.isFile) f else null
    }
}
