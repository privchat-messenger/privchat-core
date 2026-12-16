package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import java.io.File
import kotlinx.coroutines.Dispatchers
import org.junit.After
import org.junit.Before
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * «Leer en» (docs/diseno-traduccion-chats.md §8): de fábrica es el idioma de
 * la app y **lo sigue** mientras la persona no elija otro; una vez elegido, se
 * queda aunque la app cambie de idioma. Sin motor ni red: solo los ajustes.
 */
class ServicioTraduccionJvmTest {

    private lateinit var dir: File
    private lateinit var storage: SecureStorage
    private var idiomaApp = "en"

    private fun servicio(): ServicioTraduccion {
        val indice = IndiceTraduccion(storage)
        val modelos = GestorModelos(Fichero(File(dir, GestorModelos.CARPETA).absolutePath), indice, { ByteArray(32) { 7 } }, DescargadorModelos { _, _ -> null }, { false }, Dispatchers.IO)
        return ServicioTraduccion(storage, indice, modelos, Traductor(null, modelos, Dispatchers.IO)) { idiomaApp }
    }

    @Before fun preparar() {
        dir = File.createTempFile("privchat-servicio-trad", "").also { it.delete(); it.mkdirs() }
        storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "a.db").absolutePath, "clave".toCharArray()))
    }

    @After fun limpiar() {
        storage.close()
        dir.deleteRecursively()
    }

    @Test fun sinElegirSigueAlIdiomaDeLaApp() {
        val s = servicio()
        assertEquals("en", s.ajustes.value.leerEn)
        // La app pasa a español con el proceso vivo.
        idiomaApp = "es-ES"
        s.seguirIdiomaDeLaApp()
        assertEquals("es", s.ajustes.value.leerEn)
        s.seguirIdiomaDeLaApp("ru")
        assertEquals("ru", s.ajustes.value.leerEn)
        // Un idioma de la app que no se traduce: el pivote.
        s.seguirIdiomaDeLaApp("xx")
        assertEquals(ModelosConocidos.PIVOTE, s.ajustes.value.leerEn)
        // Tocar otro ajuste no fija «Leer en».
        s.cambiar { it.copy(mostrarOriginal = false) }
        assertNull(storage.getSetting("traduccion.leer_en"))
        s.seguirIdiomaDeLaApp("zh")
        assertEquals("zh", s.ajustes.value.leerEn)
        assertEquals(false, s.ajustes.value.mostrarOriginal)
    }

    @Test fun elegidoAManoSeQueda() {
        val s = servicio()
        s.cambiar { it.copy(leerEn = "ru") }
        assertEquals("ru", storage.getSetting("traduccion.leer_en"))
        s.seguirIdiomaDeLaApp("es")
        assertEquals("ru", s.ajustes.value.leerEn)
        // Y al volver a abrir.
        idiomaApp = "es"
        assertEquals("ru", servicio().ajustes.value.leerEn)
    }
}
