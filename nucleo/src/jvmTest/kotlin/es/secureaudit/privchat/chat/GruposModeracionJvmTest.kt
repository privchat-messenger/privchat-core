package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Menciones, moderadores y permisos (docs/diseno-grupos-moderacion.md)
 * entre motores de verdad, con el arnes del lote B: admin, Ana y Bruno;
 * Ana y Bruno no tienen sesion entre si (sin onion no hay presentacion),
 * asi que lo que se prueba pasa siempre por el admin.
 *
 * 1. La mencion llega con «me menciona» a quien apunta, y a nadie mas; el
 *    nombre se resuelve en local; la chapa «@» cuenta y se apaga al leer.
 * 2. El admin nombra un moderador; PERMISOS llega firmado a todos; el
 *    moderador pide solo lectura y expulsion y el admin las ejecuta; quien
 *    no es moderador no puede pedir; un moderador no puede ir contra el admin.
 * 3. «Escribir: solo admin y moderadores» cierra el compositor del miembro
 *    y el motor lo rechaza; el moderador sigue escribiendo; lo que se cruza
 *    con el cambio se ignora al llegar.
 * 4. El admin elimina para todos el mensaje de otro: lapida en el autor.
 */
class GruposModeracionJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String, nombre: String = ""): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = nombre,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-moderacion").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    private fun grupoDeTres(): Triple<ChatEngine, ChatEngine, ChatEngine> {
        val admin = motor("admin")
        val ana = motor("ana", "Ana")
        val bruno = motor("bruno", "Bruno")
        for (m in listOf(ana, bruno)) {
            m.addContactFromInvitation(admin.createInvitation("m"), "Admin")
            m.sendText(admin.peerId, "hola")
        }
        espera("el admin conoce a los dos") { admin.state.value.contacts.size == 2 }
        val ids = admin.state.value.contacts.map { it.peerId }
        admin.createGroup("Grupo", ids)
        espera("los dos tienen el grupo") {
            ana.state.value.grupos.isNotEmpty() && bruno.state.value.grupos.isNotEmpty()
        }
        val gid = admin.state.value.grupos.first().groupId
        ana.acceptGroupInvitation(gid)
        bruno.acceptGroupInvitation(gid)
        espera("los dos activos en la lista del admin") { admin.state.value.grupo(gid)?.miembrosActivos == 3 }
        espera("y los dos en lista") { ana.state.value.grupo(gid)?.enLista == true && bruno.state.value.grupo(gid)?.enLista == true }
        return Triple(admin, ana, bruno)
    }

    @Test
    fun mencionLlegaAQuienApuntaYSeResuelveEnLocal() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        // El admin llama a Ana por el nombre que EL le tiene; el tramo viaja
        // con el peer_id, y cada uno pinta el suyo.
        val nombreAna = admin.state.value.contact(ana.peerId)!!.name
        val texto = "hola @$nombreAna, ¿vienes?"
        admin.sendGroupText(gid, texto, null, listOf(TextPayload.Mencion(ana.peerId, 5, 1 + nombreAna.length)))

        espera("Ana lo recibe") { mensajes(ana, gid).any { it.body == texto } }
        val enAna = mensajes(ana, gid).first { it.body == texto }
        assertTrue("a Ana la mencionan", enAna.meMenciona)
        assertEquals(1, enAna.menciones.size)
        assertEquals(ana.peerId, enAna.menciones[0].peerId)
        assertTrue("es ella misma", enAna.menciones[0].soyYo)
        assertEquals("con su nombre de perfil", "Ana", enAna.menciones[0].nombre)
        assertEquals(5, enAna.menciones[0].inicio)
        assertEquals(6 + nombreAna.length, enAna.menciones[0].fin)
        assertEquals("la chapa @ cuenta", 1, ana.state.value.grupo(gid)!!.mencionesSinLeer)
        ana.markRead(gid)
        espera("y se apaga al leer") { ana.state.value.grupo(gid)!!.mencionesSinLeer == 0 }

        espera("Bruno tambien lo recibe") { mensajes(bruno, gid).any { it.body == texto } }
        val enBruno = mensajes(bruno, gid).first { it.body == texto }
        assertFalse("a Bruno no lo mencionan", enBruno.meMenciona)
        assertEquals(1, enBruno.menciones.size)
        assertFalse(enBruno.menciones[0].soyYo)
        // Bruno no tiene a Ana en la agenda: el nombre generico, en local.
        assertEquals("Miembro ${ana.peerId.take(8)}", enBruno.menciones[0].nombre)
        assertEquals(0, bruno.state.value.grupo(gid)!!.mencionesSinLeer)

        // Una mencion a alguien que no esta en el grupo, o que no cabe, se ignora.
        admin.sendGroupText(
            gid, "raro", null,
            listOf(TextPayload.Mencion("cc".repeat(16), 0, 4), TextPayload.Mencion(ana.peerId, 2, 9)),
        )
        espera("llega") { mensajes(ana, gid).any { it.body == "raro" } }
        assertTrue(mensajes(ana, gid).first { it.body == "raro" }.menciones.isEmpty())
    }

    @Test
    fun moderadorPideYElAdminEjecuta() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId

        // Quien no es moderador no puede pedir nada.
        var lanzo = false
        try { bruno.pedirExpulsion(gid, ana.peerId) } catch (e: SinPermiso) { lanzo = true }
        assertTrue("pedir sin ser moderador lanza SinPermiso", lanzo)

        admin.setModerador(gid, ana.peerId, true)
        espera("Ana se sabe moderadora") { ana.state.value.grupo(gid)?.soyModerador == true }
        espera("y Bruno lo sabe de Ana") {
            bruno.state.value.grupo(gid)?.miembros?.any { it.peerId == ana.peerId && it.moderador } == true
        }
        assertTrue(ana.state.value.grupo(gid)!!.soyPrivilegiado)
        assertFalse(bruno.state.value.grupo(gid)!!.soyPrivilegiado)

        // Contra el admin, no.
        lanzo = false
        try { ana.pedirSoloLectura(gid, admin.peerId, true) } catch (e: SinPermiso) { lanzo = true }
        assertTrue("contra el admin lanza SinPermiso", lanzo)

        // Solo lectura sobre Bruno: la peticion queda apuntada hasta que
        // llegan los roles nuevos, firmados por el admin.
        ana.pedirSoloLectura(gid, bruno.peerId, true)
        assertEquals(
            Grupo.PETICION_SOLO_LECTURA,
            ana.state.value.grupo(gid)!!.miembros.first { it.peerId == bruno.peerId }.peticionPendiente,
        )
        espera("Bruno queda en solo lectura") { bruno.state.value.grupo(gid)?.soloLectura == true }
        espera("Ana ve los roles nuevos y la peticion se borra") {
            val m = ana.state.value.grupo(gid)!!.miembros.first { it.peerId == bruno.peerId }
            m.soloLectura && m.peticionPendiente == null
        }

        // Y la expulsion: la lista nueva del admin llega a todos, tambien al expulsado.
        ana.pedirExpulsion(gid, bruno.peerId)
        espera("Bruno sale") { bruno.state.value.grupo(gid)?.estado == "salido" }
        espera("el admin lo cuenta") { admin.state.value.grupo(gid)?.miembrosActivos == 2 }
        espera("Ana tambien") { ana.state.value.grupo(gid)?.miembrosActivos == 2 }
        assertNull(ana.state.value.grupo(gid)!!.miembros.firstOrNull { it.peerId == bruno.peerId && it.peticionPendiente != null })

        // Quitar el cargo tambien viaja.
        admin.setModerador(gid, ana.peerId, false)
        espera("Ana deja de ser moderadora") { ana.state.value.grupo(gid)?.soyModerador == false }
    }

    @Test
    fun escribirSoloPrivilegiadosCierraAlMiembroYNoAlModerador() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        bruno.sendGroupText(gid, "antes")
        espera("antes del cambio Bruno escribe") { mensajes(admin, gid).any { it.body == "antes" } }

        admin.setModerador(gid, ana.peerId, true)
        espera("Ana moderadora") { ana.state.value.grupo(gid)?.soyModerador == true }
        admin.setPermisosGrupo(gid, Grupo.PERMISO_ESCRIBIR or Grupo.PERMISO_ENCUESTAS)
        // Lo que Bruno mande antes de enterarse (o justo al enterarse) no
        // entra: o su motor lo rechaza, o el admin lo ignora al llegar.
        runCatching { bruno.sendGroupText(gid, "cruzado") }
        espera("Bruno recibe los permisos") { bruno.state.value.grupo(gid)?.permisos == (Grupo.PERMISO_ESCRIBIR or Grupo.PERMISO_ENCUESTAS) }
        val g = bruno.state.value.grupo(gid)!!
        assertFalse(g.puedoEscribirTexto)
        assertFalse(g.puedoEncuestar)
        assertTrue("reaccionar sigue abierto", g.puedoReaccionar)
        assertTrue(g.puedoEditar)
        assertTrue(g.escribirCerrado)
        var lanzo = false
        try { bruno.sendGroupText(gid, "¿puedo?") } catch (e: SinPermiso) { lanzo = true }
        assertTrue("escribir cerrado lanza SinPermiso", lanzo)
        lanzo = false
        try { bruno.crearEncuesta(gid, "¿si?", listOf("a", "b"), false) } catch (e: SinPermiso) { lanzo = true }
        assertTrue("encuestar cerrado lanza SinPermiso", lanzo)

        // El moderador y el admin escriben, y Bruno lo lee.
        ana.sendGroupText(gid, "habla la moderadora")
        espera("el admin lo ve") { mensajes(admin, gid).any { it.body == "habla la moderadora" } }
        assertTrue(ana.state.value.grupo(gid)!!.puedoEscribirTexto)
        admin.sendGroupText(gid, "y el admin")
        espera("Bruno lo lee") { mensajes(bruno, gid).any { it.body == "y el admin" } }
        Thread.sleep(1500)
        assertFalse("lo cruzado no entro en el admin", mensajes(admin, gid).any { it.body == "cruzado" })

        // Abrir de nuevo: Bruno vuelve a escribir.
        admin.setPermisosGrupo(gid, 0)
        espera("Bruno vuelve a poder") { bruno.state.value.grupo(gid)?.puedoEscribirTexto == true }
        bruno.sendGroupText(gid, "ya puedo")
        espera("y el admin lo ve") { mensajes(admin, gid).any { it.body == "ya puedo" } }
    }

    @Test
    fun elAdminEliminaParaTodosLoDeOtroYElMiembroNoPuede() {
        val (admin, _, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        bruno.sendGroupText(gid, "borrame")
        espera("el admin lo tiene") { mensajes(admin, gid).any { it.body == "borrame" } }
        val enAdmin = mensajes(admin, gid).first { it.body == "borrame" }
        admin.sendGroupText(gid, "esto se queda")
        espera("Bruno lo tiene") { mensajes(bruno, gid).any { it.body == "esto se queda" } }

        // Bruno no puede eliminar lo del admin.
        val delAdmin = mensajes(bruno, gid).first { it.body == "esto se queda" }
        var lanzo = false
        try { bruno.eliminarParaTodos(gid, delAdmin.id) } catch (e: SinPermiso) { lanzo = true }
        assertTrue("eliminar lo de otro sin ser privilegiado lanza SinPermiso", lanzo)

        // El admin si: lapida en el suyo y en el del autor, que era una burbuja propia.
        admin.eliminarParaTodos(gid, enAdmin.id)
        assertTrue(mensajes(admin, gid).first { it.id == enAdmin.id }.borradoRemoto)
        espera("Bruno ve su propio mensaje como lapida") {
            mensajes(bruno, gid).first { it.id == enAdmin.id }.borradoRemoto
        }
        assertTrue("y sabe que no fue el", mensajes(bruno, gid).first { it.id == enAdmin.id }.borradoPorOtro)
        assertFalse("el admin, en cambio, lo pidio el", mensajes(admin, gid).first { it.id == enAdmin.id }.borradoPorOtro)
    }
}
