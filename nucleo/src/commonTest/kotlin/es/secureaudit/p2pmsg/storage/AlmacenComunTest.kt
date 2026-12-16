package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.directorioTemporal
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** El [Almacen] de cada plataforma, abierto como lo hace la app: ruta y passphrase. */
expect fun abrirAlmacenDePrueba(ruta: String, passphrase: CharArray): Almacen

/**
 * `SecureStorage` entero sobre el [Almacen] de cada plataforma: JDBC en la
 * JVM y SQLCipher por Rust en iOS. Las mismas convenciones que fija
 * `AlmacenJdbcTest` (NULL como `Cursor`, la firma de la clave mala que la
 * app traduce a «PIN incorrecto», recifrado al cambiar la passphrase), aqui
 * para que las cumpla el iPhone.
 */
class AlmacenComunTest {

    private lateinit var dir: Fichero
    private val clave = "clave-de-prueba".toCharArray()

    @BeforeTest
    fun preparar() {
        dir = directorioTemporal("privchat-almacen")
    }

    @AfterTest
    fun limpiar() {
        dir.borrarRecursivo()
    }

    private fun ruta(nombre: String) = Fichero(dir, nombre).getAbsolutePath()

    private fun abrir(nombre: String = "a.db", pass: CharArray = clave): SecureStorage =
        SecureStorage(abrirAlmacenDePrueba(ruta(nombre), pass))

    @Test
    fun el_esquema_se_crea_y_las_consultas_respetan_las_convenciones_de_cursor() {
        val s = abrir()
        try {
            val identidad = IdentityKeyPair.generate().publicBundle()
            s.upsertContact(peerId = "peer-a", displayName = "Ana", address = null, identidad = identidad, verified = false)
            val c = s.listContacts().single()
            assertEquals("Ana", c.displayName)
            assertNull(c.address, "address NULL se lee como null")
            assertNull(c.ephemeralTtl)
            assertTrue(c.identidad == identidad, "la identidad vuelve entera (blob)")

            s.enqueueMessage(msgId = "m1", peerId = "peer-a", direction = "outgoing", ciphertextBlob = ByteArray(8) { 9 }, bucketSize = "TEXT", body = "hola")
            val m = s.messagesFor("peer-a").single()
            assertEquals("hola", m.body)
            assertEquals("pending", m.state)
            assertNull(m.replyTo)
            assertEquals(0, m.attemptCount)

            s.setSetting("k", "v")
            assertEquals("v", s.getSetting("k"))
            assertNull(s.getSetting("no-existe"))
        } finally {
            s.close()
        }
    }

    @Test
    fun una_clave_mala_falla_con_la_firma_que_la_app_traduce() {
        abrir().close()
        try {
            abrirAlmacenDePrueba(ruta("a.db"), "otra".toCharArray()).cerrar()
            fail("una passphrase distinta no puede abrir la base")
        } catch (e: Throwable) {
            if (e is AssertionError) throw e
            assertTrue(e.message?.contains("file is not a database", ignoreCase = true) == true, "la firma del fallo 5: ${e.message}")
        }
    }

    @Test
    fun cambiar_la_passphrase_recifra_todo() {
        val s = abrir()
        s.setSetting("antes", "si")
        s.changePassphrase("nueva".toCharArray())
        s.close()
        try {
            abrirAlmacenDePrueba(ruta("a.db"), clave).cerrar()
            fail("la passphrase vieja no puede seguir abriendo")
        } catch (e: Throwable) {
            if (e is AssertionError) throw e
            assertTrue(e.message?.contains("file is not a database", ignoreCase = true) == true, "${e.message}")
        }
        val s2 = abrir(pass = "nueva".toCharArray())
        try {
            assertEquals("si", s2.getSetting("antes"))
        } finally {
            s2.close()
        }
    }

    @Test
    fun el_cursor_responde_como_el_de_android_ante_nulos_y_tipos() {
        val a = abrirAlmacenDePrueba(ruta("nulos.db"), clave)
        try {
            a.ejecutar("CREATE TABLE t (i INTEGER, r REAL, s TEXT, b BLOB)")
            a.ejecutar("INSERT INTO t VALUES (?, ?, ?, ?)", arrayOf(7, 1.5, "x", byteArrayOf(1, 2)))
            a.ejecutar("INSERT INTO t VALUES (NULL, NULL, NULL, NULL)")
            a.consultar("SELECT i, r, s, b FROM t ORDER BY i DESC").use { f ->
                assertTrue(f.siguiente())
                assertEquals(7, f.entero(0))
                assertEquals(7L, f.largo(0))
                assertEquals("7", f.texto(0), "un entero leido como texto")
                assertEquals(1.5, f.real(1))
                assertEquals("x", f.texto(2))
                assertTrue(f.bytes(3)!!.contentEquals(byteArrayOf(1, 2)))
                assertEquals(3, f.columna("b"))
                assertEquals(-1, f.columna("no"))
                assertTrue(f.siguiente())
                assertTrue(f.esNulo(0))
                assertEquals(0, f.entero(0))
                assertEquals(0.0, f.real(1))
                assertNull(f.texto(2))
                assertNull(f.bytes(3))
                assertTrue(!f.siguiente())
            }
            a.consultar("SELECT count(*) FROM t WHERE i = ?", arrayOf("7")).use { f ->
                assertTrue(f.primera(), "primera() coloca en la primera fila")
                assertEquals(1, f.entero(0))
            }
            a.consultar("SELECT i FROM t WHERE i = 99").use { f -> assertTrue(!f.primera()) }
        } finally {
            a.cerrar()
        }
    }
}
