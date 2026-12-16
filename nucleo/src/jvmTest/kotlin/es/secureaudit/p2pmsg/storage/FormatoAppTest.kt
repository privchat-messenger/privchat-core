package es.secureaudit.p2pmsg.storage

import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * Criterio 5 de la fase 0 (docs/diseno-bots.md §11): una base escrita por
 * sqlcipher-android en el dispositivo se abre con el almacen JDBC, es decir,
 * los dos SQLCipher son el mismo formato de fichero. Solo corre con
 * `-Pformato=<ruta a la base extraida>`; sin la propiedad se salta, como los
 * volcados de QR y la traza forense.
 */
class FormatoAppTest {

    @Test
    fun unaBaseDeLaAppSeAbreConElAlmacenJdbc() {
        val ruta = System.getProperty("privchat.formato")
        assumeTrue("sin -Pformato no hay base que abrir", !ruta.isNullOrBlank() && File(ruta).isFile)
        val storage = SecureStorage(AlmacenJdbc.abrir(File(ruta!!).absolutePath, "clave-de-prueba".toCharArray()))
        try {
            assertEquals("sqlcipher-android", storage.getSetting("origen"))
            val m = storage.messagesFor("peer-formato").single()
            assertEquals("escrito por la app", m.body)
        } finally {
            storage.close()
        }
    }
}
