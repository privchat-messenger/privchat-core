package es.secureaudit.p2pmsg.storage

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.sql.SQLException

/**
 * `SecureStorage` sobre JDBC, en la JVM: la primera vez que el almacen de
 * la app tiene tests fuera del dispositivo (docs/diseno-bots.md §4.2, «el
 * regalo»). Lo que se comprueba aqui no es SQL bonito sino las
 * convenciones de las que dependen 118 funciones: que un NULL se lea como
 * null en texto y como 0 en numeros (igual que `Cursor`), que la migracion
 * por `ADDED_COLUMNS` abra una base vieja, que una clave mala falle con la
 * firma exacta que la app traduce a «PIN incorrecto» y no con otra, y que
 * cambiar la passphrase deje la base legible con la nueva y no con la vieja.
 */
class AlmacenJdbcTest {

    private lateinit var dir: File
    private val clave = "clave-de-prueba".toCharArray()

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-almacen").toFile()
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    private fun ruta(nombre: String) = File(dir, nombre).absolutePath

    private fun abrir(nombre: String = "a.db", pass: CharArray = clave): SecureStorage =
        SecureStorage(AlmacenJdbc.abrir(ruta(nombre), pass))

    @Test
    fun elEsquemaSeCreaYLasConsultasRespetanLasConvencionesDeCursor() {
        val s = abrir()
        try {
            val identidad = es.secureaudit.p2pmsg.crypto.IdentityKeyPair.generate().publicBundle()
            s.upsertContact(
                peerId = "peer-a", displayName = "Ana", address = null,
                identidad = identidad,
                verified = false,
            )
            val c = s.listContacts().single()
            assertEquals("Ana", c.displayName)
            // address NULL -> null (como Cursor.getString), no cadena vacia.
            assertNull(c.address)
            // ephemeral_ttl NULL -> null, porque el almacen lo comprueba con esNulo.
            assertNull(c.ephemeralTtl)
            assertTrue(c.identidad == identidad)

            s.enqueueMessage(
                msgId = "m1", peerId = "peer-a", direction = "outgoing",
                ciphertextBlob = ByteArray(8) { 9 }, bucketSize = "TEXT", body = "hola",
            )
            val m = s.messagesFor("peer-a").single()
            assertEquals("hola", m.body)
            assertEquals("pending", m.state)
            assertNull(m.replyTo)
            assertEquals(0, m.attemptCount)

            // settings: ida y vuelta de texto, y ausencia = null.
            s.setSetting("k", "v")
            assertEquals("v", s.getSetting("k"))
            assertNull(s.getSetting("no-existe"))
        } finally {
            s.close()
        }
    }

    @Test
    fun unaClaveMalaFallaConLaFirmaQueLaAppTraduce() {
        abrir().close()
        try {
            AlmacenJdbc.abrir(ruta("a.db"), "otra".toCharArray())
            fail("una passphrase distinta no puede abrir la base")
        } catch (e: SQLException) {
            assertTrue(
                "la firma es la del fallo 5: ${e.message}",
                e.message?.contains("file is not a database", ignoreCase = true) == true,
            )
        }
    }

    @Test
    fun cambiarLaPassphraseRecifraTodo() {
        val s = abrir()
        s.setSetting("antes", "si")
        s.changePassphrase("nueva".toCharArray())
        s.close()

        // La vieja ya no abre; la nueva si, con los datos dentro.
        try {
            AlmacenJdbc.abrir(ruta("a.db"), clave)
            fail("la passphrase vieja no puede seguir abriendo")
        } catch (e: SQLException) {
            assertTrue(e.message?.contains("file is not a database", ignoreCase = true) == true)
        }
        val s2 = abrir(pass = "nueva".toCharArray())
        try {
            assertEquals("si", s2.getSetting("antes"))
        } finally {
            s2.close()
        }
    }

    /**
     * El puerto JVM de `GruposMigracionTest`: una base creada por una version
     * sin grupos ni canales, abierta por el codigo actual. `CREATE TABLE IF
     * NOT EXISTS` no anade columnas (fallo 4), asi que lo que se prueba es
     * que ADDED_COLUMNS y el indice sobre `group_parent` (que solo puede
     * crearse DESPUES de migrar) sigan en el orden correcto.
     */
    @Test
    fun unaBaseViejaSeAbreYMigraSola() {
        val vieja = AlmacenJdbc.abrir(ruta("vieja.db"), clave)
        vieja.ejecutar(
            """CREATE TABLE messages (
               id TEXT PRIMARY KEY, peer_id TEXT NOT NULL, direction TEXT NOT NULL,
               ciphertext_blob BLOB NOT NULL, body TEXT, msg_type TEXT NOT NULL DEFAULT 'text',
               bucket_size TEXT NOT NULL, fragment_index INTEGER, total_fragments INTEGER,
               state TEXT NOT NULL DEFAULT 'pending', reply_to TEXT,
               attempt_count INTEGER NOT NULL DEFAULT 0, next_retry_at REAL,
               created_at REAL NOT NULL, acked_at REAL, ephemeral_ttl INTEGER,
               read INTEGER NOT NULL DEFAULT 1)""",
        )
        vieja.ejecutar(
            "INSERT INTO messages (id, peer_id, direction, ciphertext_blob, bucket_size, body, created_at) " +
                "VALUES ('viejo-1', 'peer1', 'incoming', x'00', 'TEXT', 'hola de antes', 1.0)",
        )
        vieja.cerrar()

        val storage = abrir("vieja.db")
        try {
            val mensajes = storage.messagesFor("peer1")
            assertEquals(1, mensajes.size)
            assertEquals("hola de antes", mensajes[0].body)
            assertTrue(mensajes[0].remitente == null)

            storage.enqueueMessage(
                msgId = "padre-1", peerId = "grupo-x", direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = "texto",
                msgType = "group_text",
            )
            storage.enqueueMessage(
                msgId = "copia-1", peerId = "peer1", direction = "outgoing",
                ciphertextBlob = ByteArray(4) { 9 }, bucketSize = "TEXT",
                msgType = "group_copy", groupParent = "padre-1",
            )
            assertEquals("padre-1", storage.groupParentOf("copia-1"))
            assertEquals(0 to 1, storage.groupCopyProgress("padre-1"))
            storage.markAcked("copia-1")
            assertTrue(storage.allGroupCopiesAcked("padre-1"))
        } finally {
            storage.close()
        }
    }

    @Test
    fun elCursorRespondeComoElDeAndroidAnteNulos() {
        val a = AlmacenJdbc.abrir(ruta("nulos.db"), clave)
        try {
            a.ejecutar("CREATE TABLE t (i INTEGER, r REAL, s TEXT, b BLOB)")
            a.ejecutar("INSERT INTO t VALUES (NULL, NULL, NULL, NULL)")
            a.ejecutar("INSERT INTO t VALUES (?, ?, ?, ?)", arrayOf(7, 1.5, "x", ByteArray(2) { 3 }))
            a.consultar("SELECT i, r, s, b FROM t ORDER BY i IS NULL DESC").use { f ->
                assertTrue(f.siguiente())
                assertTrue(f.esNulo(0)); assertEquals(0, f.entero(0)); assertEquals(0L, f.largo(0))
                assertTrue(f.esNulo(1)); assertEquals(0.0, f.real(1), 0.0)
                assertTrue(f.esNulo(2)); assertNull(f.texto(2))
                assertTrue(f.esNulo(3)); assertNull(f.bytes(3))
                assertTrue(f.siguiente())
                assertEquals(7, f.entero(0)); assertEquals(1.5, f.real(1), 0.0)
                assertEquals("x", f.texto(2)); assertTrue(f.bytes(3)!!.contentEquals(ByteArray(2) { 3 }))
                assertEquals(2, f.columna("s")); assertEquals(-1, f.columna("no"))
                assertTrue(!f.siguiente())
            }
            // primera() sobre un resultado vacio: false, sin excepcion.
            a.consultar("SELECT 1 FROM t WHERE i = 99").use { assertTrue(!it.primera()) }
            a.consultar("SELECT 1 FROM t WHERE i = 7").use { assertTrue(it.primera()) }
        } finally {
            a.cerrar()
        }
    }
}
