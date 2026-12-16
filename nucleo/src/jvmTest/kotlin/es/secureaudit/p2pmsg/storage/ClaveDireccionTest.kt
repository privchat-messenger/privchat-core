package es.secureaudit.p2pmsg.storage

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * La clave con la que se cifra la dirección del servicio onion
 * (docs/diseno-buzon-bloqueado.md §2.1).
 *
 * La prueba que importa es la primera, y existe porque el fallo ya se
 * cometió: derivarla con el salt del material la hacía **cambiar al poner un
 * PIN**, y entonces la semilla del onion quedaba ilegible. Es decir: poner un
 * PIN te dejaba sin dirección y a tus contactos sin poder escribirte. Se vio
 * probándolo en el emulador el 08-09-2026, antes de salir de aquí.
 */
class ClaveDireccionTest {

    /** Sellado de mentira: aquí no hay Keystore, y no hace falta. */
    private class SelladoFalso : Sellado {
        private val guardado = HashMap<String, ByteArray>()
        override fun sellar(alias: String, claro: ByteArray): ByteArray =
            ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray =
            ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = guardado.containsKey(alias)
        override fun destruir(alias: String) { guardado.remove(alias) }
    }

    private lateinit var dir: File

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-clave-direccion").toFile()
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    private fun claves() = DatabaseKey(dir, SelladoFalso())

    /** **La que importa**: poner un PIN no puede cambiar esta clave. */
    @Test
    fun laClaveDeDireccionSobreviveAPonerUnPin() {
        val k = claves()
        k.derive()
        val antes = k.claveDireccion()

        val (_, salt) = k.prepareWithPin("246810")
        k.commitPin(salt)

        assertArrayEquals(
            "poner un PIN cambió la clave de la dirección: la semilla del onion quedaría ilegible",
            antes,
            claves().claveDireccion(),
        )
    }

    /** Y cambiarlo, tampoco. */
    @Test
    fun laClaveDeDireccionSobreviveACambiarElPin() {
        val k = claves()
        k.derive()
        val (_, salt) = k.prepareWithPin("246810")
        k.commitPin(salt)
        val antes = claves().claveDireccion()

        val k2 = claves()
        val (_, salt2) = k2.prepareWithPin("135790")
        k2.commitPin(salt2)

        assertArrayEquals(antes, claves().claveDireccion())
    }

    /** Se deriva **sin** el PIN: es la razón de existir de todo esto. */
    @Test
    fun seDerivaSinPin() {
        val k = claves()
        k.derive()
        val (_, salt) = k.prepareWithPin("246810")
        k.commitPin(salt)
        // Sin pasar PIN: derive() lanzaría, esto no.
        val clave = claves().claveDireccion()
        assertTrue(clave.size == 32)
    }

    /** No es la clave de contenido, ni se le parece. */
    @Test
    fun noEsLaClaveDeContenido() {
        val k = claves()
        val keys = k.derive()
        assertFalse(keys.contentKey.contentEquals(k.claveDireccion()))
    }

    /** Dos dispositivos distintos, claves distintas: sale del secreto. */
    @Test
    fun dependeDelSecretoDeDispositivo() {
        val a = claves().also { it.derive() }.claveDireccion()
        val otro = Files.createTempDirectory("privchat-clave-direccion-2").toFile()
        try {
            val b = DatabaseKey(otro, SelladoFalso()).also { it.derive() }.claveDireccion()
            assertFalse(a.contentEquals(b))
        } finally {
            otro.deleteRecursively()
        }
    }
}
