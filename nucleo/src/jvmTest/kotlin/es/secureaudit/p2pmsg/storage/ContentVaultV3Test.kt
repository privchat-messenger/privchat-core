package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files

/**
 * El formato v3 del `ContentVault` (docs/diseno-archivos-gb.md §3.1): un
 * registro sellado por fragmento, en posicion fija. Lo que se fija aqui es
 * lo que hace posible reanudar: **escribir fuera de orden**, que un
 * registro sin escribir no se pueda leer como contenido, y que el prefijo y
 * el sufijo del adjunto se salten al leer.
 */
class ContentVaultV3Test {

    private lateinit var dir: File
    private val clave = ByteArray(32) { 7 }
    private val otra = ByteArray(32) { 9 }

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("vault-v3").toFile()
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    /** Trocea [datos] en fragmentos de [trozo], como hace el adjunto. */
    private fun trocear(datos: ByteArray, trozo: Int): List<ByteArray> =
        (datos.indices step trozo).map { datos.copyOfRange(it, minOf(it + trozo, datos.size)) }

    @Test
    fun `ida y vuelta con uno, dos y muchos fragmentos`() {
        for (n in listOf(1, 2, 5, 17)) {
            val trozo = 1000
            // El ultimo, corto a proposito.
            val datos = CryptoPrimitives.randomBytes((n - 1) * trozo + 137)
            val f = File(dir, "f$n")
            ContentVault.crearV3(clave, f, trozo, n)
            assertTrue("v3 en disco", ContentVault.esPorFragmentos(f))
            for ((i, t) in trocear(datos, trozo).withIndex()) ContentVault.escribirFragmentoV3(clave, f, i, t)
            assertEquals("tamaño", datos.size.toLong(), ContentVault.tamanoV3(f))
            assertArrayEquals("contenido", datos, ContentVault.leerV3(clave, f).use { it.readBytes() })
        }
    }

    @Test
    fun `escribir fuera de orden da el mismo fichero`() {
        val trozo = 500
        val n = 9
        val datos = CryptoPrimitives.randomBytes((n - 1) * trozo + 200)
        val trozos = trocear(datos, trozo)
        val f = File(dir, "desordenado")
        ContentVault.crearV3(clave, f, trozo, n)
        // El ultimo primero, y el resto barajado: es lo que pasa con los
        // reintentos por Tor.
        for (i in listOf(8, 3, 0, 7, 1, 5, 2, 6, 4)) ContentVault.escribirFragmentoV3(clave, f, i, trozos[i])
        assertArrayEquals(datos, ContentVault.leerV3(clave, f).use { it.readBytes() })
    }

    @Test
    fun `un fichero a medias no se abre como si estuviera entero`() {
        val trozo = 500
        val n = 4
        val datos = CryptoPrimitives.randomBytes(3 * trozo + 10)
        val trozos = trocear(datos, trozo)
        val f = File(dir, "medias")
        ContentVault.crearV3(clave, f, trozo, n)
        // Falta el 2; el ultimo si esta, asi que el fichero tiene su tamaño final.
        for (i in listOf(0, 1, 3)) ContentVault.escribirFragmentoV3(clave, f, i, trozos[i])
        assertTrue(
            "leerlo entero tiene que fallar",
            runCatching { ContentVault.leerV3(clave, f).use { it.readBytes() } }.isFailure,
        )
        // Y en cuanto llega el que faltaba, se abre entero.
        ContentVault.escribirFragmentoV3(clave, f, 2, trozos[2])
        assertArrayEquals(datos, ContentVault.leerV3(clave, f).use { it.readBytes() })
    }

    @Test
    fun `el prefijo y el sufijo se saltan`() {
        val trozo = 64
        val cabecera = "NOMBRE".toByteArray()
        val cola = "PIE!".toByteArray()
        val contenido = CryptoPrimitives.randomBytes(300)
        val todo = cabecera + contenido + cola
        val n = (todo.size + trozo - 1) / trozo
        val f = File(dir, "conbordes")
        ContentVault.crearV3(clave, f, trozo, n)
        for ((i, t) in trocear(todo, trozo).withIndex()) ContentVault.escribirFragmentoV3(clave, f, i, t)
        assertEquals(contenido.size.toLong(), ContentVault.tamanoV3(f, cabecera.size, cola.size))
        assertArrayEquals(
            contenido,
            ContentVault.leerV3(clave, f, cabecera.size, cola.size).use { it.readBytes() },
        )
        assertEquals(
            "plaintextSize tambien",
            contenido.size.toLong(),
            ContentVault.plaintextSize(f, cabecera.size, cola.size),
        )
    }

    @Test
    fun `otra clave no abre, y un registro tocado tampoco`() {
        val trozo = 128
        val datos = CryptoPrimitives.randomBytes(3 * trozo)
        val f = File(dir, "tocado")
        ContentVault.crearV3(clave, f, trozo, 3)
        for ((i, t) in trocear(datos, trozo).withIndex()) ContentVault.escribirFragmentoV3(clave, f, i, t)
        assertTrue(runCatching { ContentVault.leerV3(otra, f).use { it.readBytes() } }.isFailure)

        val m = File(dir, "m").also { it.writeBytes(f.readBytes()) }
        RandomAccessFile(m, "rw").use { raf ->
            raf.seek(30)
            raf.write(raf.readByte().toInt().xor(1))
        }
        assertTrue(runCatching { ContentVault.leerV3(clave, m).use { it.readBytes() } }.isFailure)
    }

    @Test
    fun `un fragmento no puede colarse en el sitio de otro`() {
        val trozo = 100
        val datos = CryptoPrimitives.randomBytes(3 * trozo)
        val trozos = trocear(datos, trozo)
        val f = File(dir, "movido")
        ContentVault.crearV3(clave, f, trozo, 3)
        for ((i, t) in trozos.withIndex()) ContentVault.escribirFragmentoV3(clave, f, i, t)
        // Copiar el registro del 0 encima del 1: el indice va en el AAD.
        val g = File(dir, "g").also { it.writeBytes(f.readBytes()) }
        val cab = 4 + 4 + 4 + 12
        RandomAccessFile(g, "rw").use { raf ->
            val r = ByteArray(trozo + 16)
            raf.seek(cab.toLong()); raf.readFully(r)
            raf.seek((cab + trozo + 16).toLong()); raf.write(r)
        }
        assertTrue(runCatching { ContentVault.leerV3(clave, g).use { it.readBytes() } }.isFailure)
    }

    @Test
    fun `cambiar de clave conserva los registros y sus posiciones`() {
        val trozo = 256
        val datos = CryptoPrimitives.randomBytes(4 * trozo + 33)
        val f = File(dir, "rewrap")
        ContentVault.crearV3(clave, f, trozo, 5)
        for ((i, t) in trocear(datos, trozo).withIndex()) ContentVault.escribirFragmentoV3(clave, f, i, t)
        ContentVault.rewrite(f, clave, otra)
        assertTrue("sigue siendo v3", ContentVault.esPorFragmentos(f))
        assertArrayEquals(datos, ContentVault.leerV3(otra, f).use { it.readBytes() })
        assertTrue("la vieja ya no", runCatching { ContentVault.leerV3(clave, f).use { it.readBytes() } }.isFailure)
    }

    @Test
    fun `cambiar de clave con una transferencia a medias la deja continuable`() {
        val trozo = 200
        val n = 6
        val datos = CryptoPrimitives.randomBytes((n - 1) * trozo + 50)
        val trozos = trocear(datos, trozo)
        val f = File(dir, "medias-rewrap")
        ContentVault.crearV3(clave, f, trozo, n)
        for (i in listOf(0, 1, 2, 5)) ContentVault.escribirFragmentoV3(clave, f, i, trozos[i])
        ContentVault.rewrite(f, clave, otra)
        assertTrue(ContentVault.esPorFragmentos(f))
        // Los que faltaban se escriben con la clave nueva y el fichero queda entero.
        for (i in listOf(3, 4)) ContentVault.escribirFragmentoV3(otra, f, i, trozos[i])
        assertArrayEquals(datos, ContentVault.leerV3(otra, f).use { it.readBytes() })
    }

    @Test
    fun `un v3 no se confunde con un v2 ni al reves`() {
        val f3 = File(dir, "tres")
        ContentVault.crearV3(clave, f3, 100, 1)
        ContentVault.escribirFragmentoV3(clave, f3, 0, ByteArray(10) { 1 })
        val f2 = File(dir, "dos")
        ContentVault.escribir(clave, f2, 10, 100).use { it.write(ByteArray(10) { 1 }) }
        assertTrue(ContentVault.esPorFragmentos(f3))
        assertFalse(ContentVault.esPorFragmentos(f2))
        assertTrue(ContentVault.esFlujo(f2))
        assertFalse(ContentVault.esFlujo(f3))
        // Y leer() en flujo rechaza un v3 en vez de devolver basura.
        assertTrue(runCatching { ContentVault.leer(clave, f3).use { it.readBytes() } }.isFailure)
    }
}
