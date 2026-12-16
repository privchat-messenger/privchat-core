package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * El barrido de invitaciones de presentacion que un grupo caducado fabricaba
 * (2.0.1, `implementacion.md` §4.61). Antes del arreglo, un grupo que la
 * migracion dejo `caducado` pero con `estado='activo'` hacia que el tick
 * creara una invitacion "Miembro xxxx" por cada par sin sesion, una y otra
 * vez — en un movil real aparecieron ~200 sin usar.
 *
 * Aqui se fija lo que hace la limpieza: borra las **sin usar** de grupos
 * **caducados**, y **no** toca las de un grupo vivo (una presentacion
 * legitima en vuelo) ni las ya consumidas ni las manuales.
 */
class FugaInvitacionesGrupoJvmTest {

    private lateinit var dir: File
    private lateinit var db: AlmacenJdbc
    private lateinit var storage: SecureStorage

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-fuga").toFile()
        db = AlmacenJdbc.abrir(File(dir, "f.db").absolutePath, "clave-de-prueba".toCharArray())
        storage = SecureStorage(db)
    }

    @After
    fun limpiar() {
        runCatching { db.cerrar() }
        dir.deleteRecursively()
    }

    @Test
    fun soloBorraLasSinUsarDeGruposCaducados() {
        val admin = IdentityKeyPair.generate().publicBundle()
        storage.createGroup("g_caducado", "Viejo", admin.peerId, admin, soyAdmin = false, estado = "activo", listaVersion = 1, listaFirmada = null)
        storage.createGroup("g_vivo", "Nuevo", admin.peerId, admin, soyAdmin = false, estado = "activo", listaVersion = 1, listaFirmada = null)
        // El estado que deja la migracion: caducado, pero estado sigue 'activo'.
        db.ejecutar("UPDATE groups SET caducado = 1 WHERE group_id = ?", arrayOf("g_caducado"))

        // Dos fugadas (sin usar, grupo caducado), una ya consumida del mismo
        // grupo, una de un grupo vivo, y una manual sin grupo.
        storage.createInvitation("i1", "Miembro 8122df15", "g_caducado")
        storage.createInvitation("i2", "Miembro 84c9319c", "g_caducado")
        storage.createInvitation("i3", "Miembro usada", "g_caducado")
        db.ejecutar("UPDATE invitations SET use_count = 1 WHERE invite_id = ?", arrayOf("i3"))
        storage.createInvitation("i4", "Miembro viva", "g_vivo")
        storage.createInvitation("i5", "Ana", null)

        assertEquals(5, storage.listInvitations().size)
        val borradas = storage.borrarInvitacionesDeGruposCaducados()
        assertEquals("solo i1 e i2", 2, borradas)

        val quedan = storage.listInvitations().map { it.inviteId }.toSet()
        assertEquals(setOf("i3", "i4", "i5"), quedan)
        assertTrue("la del grupo vivo sigue", "i4" in quedan)
        assertTrue("la consumida sigue (es historia)", "i3" in quedan)
        assertTrue("la manual sigue", "i5" in quedan)

        // Idempotente: una segunda pasada no borra nada.
        assertEquals(0, storage.borrarInvitacionesDeGruposCaducados())
    }
}
