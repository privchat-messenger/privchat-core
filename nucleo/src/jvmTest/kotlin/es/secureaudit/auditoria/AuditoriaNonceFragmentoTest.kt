package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.storage.ContentVault
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files

/**
 * AUDITORIA 2026-09, **duda 7**: la única ruta imaginada hacia una
 * reutilización de nonce.
 *
 * El nonce de un fragmento es `base + índice`. Escribir dos veces el mismo
 * índice con contenidos distintos repetiría (clave, nonce) en
 * ChaCha20-Poly1305, que es catastrófico. Lo que hoy lo impide es el mapa de
 * fragmentos de la base, que vive en **otra capa** que el fichero; estas
 * pruebas fijan las dos defensas que cierran el hueco:
 *
 * 1. Si se pierde la fila, el fichero se **recrea con base nueva**.
 * 2. Si el registro ya lleva algo escrito, **no se reescribe**
 *    ([ContentVault.fragmentoEscritoV3]).
 */
class AuditoriaNonceFragmentoTest {

    private lateinit var dir: File
    private val clave = CryptoPrimitives.randomBytes(32)

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-nonce-fragmento").toFile()
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    /** Los 12 bytes de base de nonce que lleva la cabecera v3. */
    private fun baseDeNonce(f: File): ByteArray = RandomAccessFile(f, "r").use { raf ->
        val cab = ByteArray(4 + 4 + 4 + 12)
        raf.seek(0)
        raf.readFully(cab)
        cab.copyOfRange(12, 24)
    }

    /**
     * Perder las filas y conservar el fichero: al volver a empezar, el motor
     * llama a `crearV3`, que trunca y sortea una base nueva. Es lo que impide
     * que los índices que ya se escribieron se repitan con otro contenido
     * bajo el mismo nonce.
     */
    @Test
    fun sinFilasElFicheroSeRecreaConBaseNueva() {
        val f = File(dir, "adjunto.bin")
        ContentVault.crearV3(clave, f, trozo = 64, nFrag = 4)
        val base1 = baseDeNonce(f)
        ContentVault.escribirFragmentoV3(clave, f, 0, ByteArray(64) { 1 })

        // El motor, sin fila que describa esta transferencia, la crea de cero.
        ContentVault.crearV3(clave, f, trozo = 64, nFrag = 4)
        val base2 = baseDeNonce(f)

        assertFalse("la base de nonce tiene que cambiar", base1.contentEquals(base2))
        assertEquals("y el fichero empieza vacío", (4 + 4 + 4 + 12).toLong(), f.length())
    }

    /**
     * **La que importa**: el registro está escrito pero el mapa no lo sabe
     * —el proceso murió entre una cosa y la otra—. El motor pregunta al
     * fichero antes de escribir, y el fichero contesta que sí.
     */
    @Test
    fun unRegistroYaEscritoSeReconoceYNoSeReescribe() {
        val f = File(dir, "adjunto.bin")
        ContentVault.crearV3(clave, f, trozo = 64, nFrag = 4)
        assertFalse("recién creado no hay nada escrito", ContentVault.fragmentoEscritoV3(f, 1))

        val original = ByteArray(64) { 7 }
        ContentVault.escribirFragmentoV3(clave, f, 1, original)
        assertTrue("el registro 1 ya lleva algo", ContentVault.fragmentoEscritoV3(f, 1))
        assertFalse("y los demás siguen vacíos", ContentVault.fragmentoEscritoV3(f, 0))
        assertFalse(ContentVault.fragmentoEscritoV3(f, 2))

        // Lo que el motor NO hace ya: reescribir con otro contenido.
        assertArrayEquals(original, ContentVault.leerFragmentoV3(clave, f, 1))
    }

    /** Un hueco por delante no se confunde con un registro escrito. */
    @Test
    fun unHuecoDelanteDeUnRegistroEscritoSigueSiendoHueco() {
        val f = File(dir, "adjunto.bin")
        ContentVault.crearV3(clave, f, trozo = 64, nFrag = 4)
        // Se escribe el 2 y el 3: el fichero pasa por encima del 0 y del 1,
        // que quedan como ceros dentro del propio fichero.
        ContentVault.escribirFragmentoV3(clave, f, 2, ByteArray(64) { 9 })
        ContentVault.escribirFragmentoV3(clave, f, 3, ByteArray(10) { 9 })

        assertFalse("el 0 es un hueco de ceros", ContentVault.fragmentoEscritoV3(f, 0))
        assertFalse("el 1 también", ContentVault.fragmentoEscritoV3(f, 1))
        assertTrue(ContentVault.fragmentoEscritoV3(f, 2))
        assertTrue("el último se reconoce por la longitud", ContentVault.fragmentoEscritoV3(f, 3))
    }

    /** Y si se reescribe de verdad, se ve por qué era peligroso: mismo nonce. */
    @Test
    fun elNonceDeUnIndiceEsElMismoEntreEscrituras() {
        val f = File(dir, "adjunto.bin")
        ContentVault.crearV3(clave, f, trozo = 64, nFrag = 2)
        val base = baseDeNonce(f)

        ContentVault.escribirFragmentoV3(clave, f, 0, ByteArray(64) { 1 })
        val primero = RandomAccessFile(f, "r").use { raf ->
            raf.seek((4 + 4 + 4 + 12).toLong())
            ByteArray(16).also { raf.readFully(it) }
        }
        ContentVault.escribirFragmentoV3(clave, f, 0, ByteArray(64) { 2 })
        val segundo = RandomAccessFile(f, "r").use { raf ->
            raf.seek((4 + 4 + 4 + 12).toLong())
            ByteArray(16).also { raf.readFully(it) }
        }

        assertArrayEquals("la base no cambia entre escrituras", base, baseDeNonce(f))
        assertNotEquals(
            "dos claros distintos bajo el mismo (clave, nonce): esto es lo que no puede pasar",
            primero.toList(),
            segundo.toList(),
        )
    }
}
