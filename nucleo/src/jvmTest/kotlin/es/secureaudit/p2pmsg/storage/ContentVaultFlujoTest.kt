package es.secureaudit.p2pmsg.storage

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** El formato v2 en flujo del ContentVault (1.18.0): ida y vuelta, tamaños raros, truncado, rewrap. */
class ContentVaultFlujoTest {

    private val clave = ByteArray(32) { (it * 7).toByte() }
    private val otra = ByteArray(32) { (it * 11 + 1).toByte() }

    private fun datos(n: Int) = ByteArray(n) { (it * 31 + n).toByte() }

    private fun temporal() = Files.createTempDirectory("vault-flujo").toFile()

    @Test
    fun idaYVueltaConTamanosRaros() {
        val dir = temporal()
        val trozo = 4096
        for (n in listOf(0, 1, trozo - 1, trozo, trozo + 1, trozo * 3, trozo * 3 + 17)) {
            val f = File(dir, "f$n")
            val claro = datos(n)
            ContentVault.escribir(clave, f, n.toLong(), trozo).use { it.write(claro) }
            assertTrue("v2 en disco", ContentVault.esFlujo(f))
            assertEquals("tamaño en claro", n.toLong(), ContentVault.plaintextSize(f))
            val leido = ContentVault.leer(clave, f).use { it.readBytes() }
            assertArrayEquals("ida y vuelta $n", claro, leido)
            assertArrayEquals("unwrap entero tambien lo lee", claro, ContentVault.unwrap(clave, f.readBytes()))
        }
        dir.deleteRecursively()
    }

    @Test
    fun truncadoManipuladoYClaveMalaNoAbren() {
        val dir = temporal()
        val f = File(dir, "f")
        val claro = datos(10_000)
        ContentVault.escribir(clave, f, claro.size.toLong(), 4096).use { it.write(claro) }
        val bytes = f.readBytes()
        // Truncado: falta el ultimo trozo.
        File(dir, "t").writeBytes(bytes.copyOf(bytes.size - 100))
        assertTrue("truncado no abre", runCatching { ContentVault.leer(clave, File(dir, "t")).use { it.readBytes() } }.isFailure)
        // Un byte cambiado en medio.
        File(dir, "m").writeBytes(bytes.copyOf().also { it[bytes.size / 2] = (it[bytes.size / 2] + 1).toByte() })
        assertTrue("manipulado no abre", runCatching { ContentVault.leer(clave, File(dir, "m")).use { it.readBytes() } }.isFailure)
        // Otra clave.
        assertTrue("otra clave no abre", runCatching { ContentVault.leer(otra, f).use { it.readBytes() } }.isFailure)
        // Escribir menos de lo anunciado lanza al cerrar.
        assertTrue(
            "menos bytes de los anunciados lanza",
            runCatching { ContentVault.escribir(clave, File(dir, "c"), 10, 4096).use { it.write(ByteArray(3)) } }.isFailure,
        )
        dir.deleteRecursively()
    }

    @Test
    fun rewrapEnFlujoYCompatibilidadConV1() {
        val dir = temporal()
        val f = File(dir, "f")
        val claro = datos(20_000)
        ContentVault.escribir(clave, f, claro.size.toLong(), 4096).use { it.write(claro) }
        ContentVault.rewrite(f, clave, otra)
        assertTrue("sigue en flujo", ContentVault.esFlujo(f))
        assertArrayEquals("con la clave nueva", claro, ContentVault.leer(otra, f).use { it.readBytes() })
        // Un v1 de siempre se lee tambien por leer(): entero, pero se lee.
        val v1 = File(dir, "v1")
        v1.writeBytes(ContentVault.wrap(clave, claro))
        assertArrayEquals("v1 por leer()", claro, ContentVault.leer(clave, v1).use { it.readBytes() })
        assertEquals("v1 tamaño", claro.size.toLong(), ContentVault.plaintextSize(v1))
        // Y en claro, tal cual.
        val raw = File(dir, "raw").also { it.writeBytes(claro) }
        assertArrayEquals("raw por leer()", claro, ContentVault.leer(clave, raw).use { it.readBytes() })
        dir.deleteRecursively()
    }
}
