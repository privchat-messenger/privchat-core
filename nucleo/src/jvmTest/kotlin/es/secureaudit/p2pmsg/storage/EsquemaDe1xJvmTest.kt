package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Una base creada por la **1.25.0 de verdad** (su esquema y sus ALTER,
 * copiados a `src/test/resources`), abierta por el almacen de la 2.0. Es el
 * tramo de migracion que ninguna otra prueba recorre —todas las demas crean
 * la base de cero— y donde se detuvo la primera 2.0 probada por Tor real:
 * `rebuildTable` no encontraba `group_members` porque los comentarios que
 * preceden a su CREATE caian en el mismo trozo al partir por «;».
 *
 * Lo que se fija: las dos tablas que cambian de forma se reconstruyen
 * conservando sus filas, las columnas de 1.x que sobraban desaparecen, la
 * base migrada sigue sirviendo a lo de 1.x (contactos con sesion, a quien
 * despedir) y admite todo lo que la 2.0 escribe (contacto, grupo,
 * suscripcion, canal propio con sello).
 */
class EsquemaDe1xJvmTest {

    private lateinit var dir: File
    private lateinit var db: AlmacenJdbc

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-esquema-1x").toFile()
        db = AlmacenJdbc.abrir(File(dir, "v1.db").absolutePath, "clave-de-prueba".toCharArray())
        for (recurso in listOf("/esquema-1.25.0.sql", "/esquema-1.25.0-columnas.sql")) {
            val sql = javaClass.getResource(recurso)!!.readText()
            for (trozo in sql.split(";")) {
                val limpio = trozo.lines().filterNot { it.trim().startsWith("--") }.joinToString("\n").trim()
                if (limpio.isEmpty()) continue
                // La 1.x añadia sus columnas solo si faltaban; varias ya van en
                // su CREATE, y ese ALTER falla por duplicado igual que alli se saltaba.
                if (limpio.startsWith("ALTER TABLE")) runCatching { db.ejecutar(limpio) } else db.ejecutar(limpio)
            }
        }
        val ahora = 1_757_000_000.0
        val onion = "a".repeat(56) + ".onion"
        db.ejecutar(
            "INSERT INTO contacts (peer_id, display_name, onion_address, identity_ed25519, identity_x25519, ratchet_state) VALUES (?, ?, ?, ?, ?, ?)",
            arrayOf("11".repeat(16), "Bruno", onion, ByteArray(32) { 1 }, ByteArray(32) { 2 }, "{}"),
        )
        db.ejecutar(
            "INSERT INTO groups (group_id, nombre, admin_peer_id, admin_ed25519, soy_admin, created_at) VALUES (?, ?, ?, ?, 1, ?)",
            arrayOf("g1", "Los tres", "11".repeat(16), ByteArray(32) { 1 }, ahora),
        )
        for (peer in listOf("11".repeat(16), "22".repeat(16))) {
            db.ejecutar(
                "INSERT INTO group_members (group_id, peer_id, ed25519, x25519, onion, estado, presentado, added_at) VALUES (?, ?, ?, ?, ?, 'activo', 1, ?)",
                arrayOf("g1", peer, ByteArray(32) { 3 }, ByteArray(32) { 4 }, onion, ahora),
            )
        }
        db.ejecutar(
            "INSERT INTO suscripciones (canal_id, nombre, onion, ed25519, clave_lectura, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            arrayOf("ab".repeat(16), "Ajeno", onion, ByteArray(32) { 5 }, ByteArray(32) { 6 }, ahora),
        )
        db.ejecutar("INSERT INTO canales_propios (canal_id, nombre, created_at) VALUES (?, ?, ?)", arrayOf("cd".repeat(16), "Boletin", ahora))
        db.ejecutar(
            "INSERT INTO publicaciones (canal_id, seq, fecha, hash, hash_anterior, cuerpo, firma) VALUES (?, 0, ?, ?, ?, ?, ?)",
            arrayOf("cd".repeat(16), ahora, ByteArray(32) { 7 }, ByteArray(32), byteArrayOf(1, 2, 3), ByteArray(64) { 8 }),
        )
    }

    @After
    fun limpiar() {
        runCatching { db.cerrar() }
        dir.deleteRecursively()
    }

    private fun columnas(tabla: String): Map<String, Boolean> {
        val out = mutableMapOf<String, Boolean>()
        db.consultar("PRAGMA table_info($tabla)").use { c ->
            val nombre = c.columna("name")
            val notNull = c.columna("notnull")
            while (c.siguiente()) out[c.texto(nombre)!!] = c.entero(notNull) != 0
        }
        return out
    }

    @Test
    fun unaBaseDe1xSeReconstruyeConservandoLasFilasYAdmiteLoDe2() {
        // Abrir con el almacen de la 2.0 ES la migracion.
        val s = SecureStorage(db)

        // group_members: sin ed25519/x25519, con las dos filas y su onion.
        val gm = columnas("group_members")
        assertFalse("ed25519 fuera", gm.containsKey("ed25519"))
        assertFalse("x25519 fuera", gm.containsKey("x25519"))
        assertTrue("rol (ADDED_COLUMNS) presente tras reconstruir", gm.containsKey("rol"))
        val miembros = s.groupMembers("g1")
        assertEquals(2, miembros.size)
        assertTrue(miembros.all { it.onion != null && it.onion!!.endsWith(".onion") })
        assertEquals(setOf("11".repeat(16), "22".repeat(16)), miembros.map { it.peerId }.toSet())

        // suscripciones: ed25519 ya no es NOT NULL, la fila sigue, sin identidad todavia.
        val su = columnas("suscripciones")
        assertEquals(false, su["ed25519"])
        assertTrue(su.containsKey("canal_hash") && su.containsKey("mldsa") && su.containsKey("version_anterior"))
        val suscripcion = s.suscripcion("ab".repeat(16))
        assertNotNull(suscripcion)
        assertEquals("Ajeno", suscripcion!!.nombre)
        assertNull("sin mldsa no hay identidad de canal", suscripcion.identidad)

        // Lo de 1.x sigue legible y la despedida sabe a quien ir.
        assertEquals("Bruno", s.listContacts().single().displayName)
        assertEquals(1, s.contactosParaDespedida().size)
        assertEquals("Los tres", s.listGroups().single().nombre)
        assertEquals(1, s.publicacionesDesde("cd".repeat(16), 0, 10).size)
        assertEquals(0, s.publicacionesDesde("cd".repeat(16), 0, 10).single().firmaPq.size)

        // Archivar y, encima, todo lo que escribe la 2.0.
        s.archivarTodoDe1x()
        assertTrue(s.listContacts().isEmpty())
        assertEquals(1, s.listContactsCaducados().size)
        assertTrue(s.listGroups().single().caducado)
        assertTrue(s.suscripcion("ab".repeat(16))!!.versionAnterior)

        val yo = IdentityKeyPair.generate()
        val otro = IdentityKeyPair.generate().publicBundle()
        s.upsertContact(peerId = otro.peerId, displayName = "Clara", address = "b".repeat(56) + ".onion", identidad = otro, verified = false)
        assertEquals("Clara", s.listContacts().single().displayName)
        s.createGroup("g2", "Nuevo", yo.peerId, yo.publicBundle(), soyAdmin = true, estado = "activo", listaVersion = 1, listaFirmada = null)
        assertEquals("Nuevo", s.listGroups().first { it.groupId == "g2" }.nombre)
        assertTrue(s.listGroups().first { it.groupId == "g2" }.adminIdentidad == yo.publicBundle())
        s.crearSuscripcion("ef".repeat(16), "Nueva", "c".repeat(56) + ".onion", ByteArray(32) { 9 }, ByteArray(32) { 10 })
        assertEquals("Nueva", s.suscripcion("ef".repeat(16))!!.nombre)
        s.crearCanalPropio("01".repeat(16), "Nuevo canal", "d")
        s.appendPublicacion("01".repeat(16), 0, 1.0, ByteArray(32) { 11 }, ByteArray(32), byteArrayOf(1), ByteArray(64), 0, ByteArray(3309) { 12 })
        assertEquals(3309, s.publicacionesDesde("01".repeat(16), 0, 10).single().firmaPq.size)
    }
}
