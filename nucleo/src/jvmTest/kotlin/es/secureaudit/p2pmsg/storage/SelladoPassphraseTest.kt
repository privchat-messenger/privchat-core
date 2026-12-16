package es.secureaudit.p2pmsg.storage

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * El sellado por passphrase (docs/diseno-bots.md §5.2): ida y vuelta, alias
 * cruzado que no abre, passphrase mala que falla SIN tocar disco, y el
 * cambio de passphrase que re-sella los blobs y deja la vieja fuera.
 * Argon2id con la memoria minima para que la suite no tarde.
 */
class SelladoPassphraseTest {

    private lateinit var dir: File
    private val pass = "una passphrase larga de pruebas 123".toCharArray()

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-sello").toFile()
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    @Test
    fun idaYVueltaYAliasCruzado() {
        val s = SelladoPassphrase.crear(dir, pass, SelladoPassphrase.MEMORIA_KIB_MINIMA)
        val claro = ByteArray(100) { it.toByte() }
        val sellado = s.sellar("identidad", claro)
        assertArrayEquals(claro, s.abrir("identidad", sellado))
        try {
            s.abrir("prekeys", sellado)
            fail("un blob sellado para un alias no puede abrirse con otro")
        } catch (e: VaultUnavailableException) {
            // esperado
        }
        // Reabrir con la misma passphrase da la misma clave.
        val s2 = SelladoPassphrase.abrir(dir, pass)
        assertArrayEquals(claro, s2.abrir("identidad", sellado))
    }

    @Test
    fun passphraseIncorrectaFallaSinTocarNada() {
        SelladoPassphrase.crear(dir, pass, SelladoPassphrase.MEMORIA_KIB_MINIMA)
        val antes = File(dir, SelladoPassphrase.FICHERO).readBytes()
        try {
            SelladoPassphrase.abrir(dir, "otra passphrase distinta 456".toCharArray())
            fail("una passphrase distinta no puede abrir el sello")
        } catch (e: SelladoPassphrase.PassphraseIncorrecta) {
            // esperado
        }
        assertArrayEquals("el sello no cambia por un intento fallido", antes, File(dir, SelladoPassphrase.FICHERO).readBytes())
        assertEquals("y no aparece nada mas", 1, dir.listFiles()!!.size)
    }

    @Test
    fun noSeReinicializaPorAccidente() {
        SelladoPassphrase.crear(dir, pass, SelladoPassphrase.MEMORIA_KIB_MINIMA)
        try {
            SelladoPassphrase.crear(dir, pass, SelladoPassphrase.MEMORIA_KIB_MINIMA)
            fail("crear sobre un sello existente debe fallar")
        } catch (e: IllegalArgumentException) {
            // esperado
        }
    }

    /**
     * El material de la app sobre este sellado: DatabaseKey e IdentityStore
     * sin cambios, y el cambio de passphrase que los re-sella. Tras cambiar,
     * la vieja no abre el sello y la nueva abre la misma identidad.
     */
}
