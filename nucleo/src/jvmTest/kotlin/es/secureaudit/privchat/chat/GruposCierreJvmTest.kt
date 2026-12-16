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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Los cuatro huecos que cierra la 1.21.0 (docs/diseno-grupos-cierre.md):
 *
 * 1. `@todos` marca a todos menos al que lo escribe, y viaja como un
 *    peer_id que no es de nadie.
 * 2. El que llega tarde **pide** al admin la lista, los roles y los
 *    permisos, y los recibe.
 * 3. Cerrar una encuesta: los votos posteriores se ignoran y no se reabre.
 * 4. Un moderador propone a alguien **que el admin no conoce**, y el
 *    candidato acaba dentro, con sesión con el admin y leyendo el grupo.
 */
class GruposCierreJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = mutableMapOf<String, SecureStorage>()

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
        ).also {
            // Sin esto las presentaciones no salen del arnés: la dirección de
            // bucle no es «presentable» en producción.
            it.direccionesLocalesPermitidas = true
            it.start()
            motores.add(it)
            almacenes[it.peerId] = storage
        }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-cierre").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 30, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    /** Deja a los dos con sesión en los dos sentidos. */
    private fun presentar(a: ChatEngine, b: ChatEngine, nombreA: String) {
        b.addContactFromInvitation(a.createInvitation(nombreA), nombreA)
        b.sendText(a.peerId, "hola $nombreA")
        espera("saludo a $nombreA") { mensajes(a, b.peerId).any { it.body == "hola $nombreA" } }
        a.sendText(b.peerId, "hola de vuelta")
        espera("respuesta de $nombreA") { mensajes(b, a.peerId).any { it.body == "hola de vuelta" } }
    }

    private fun grupoDeTres(): Triple<ChatEngine, ChatEngine, ChatEngine> {
        val admin = motor("admin", "Admin")
        val ana = motor("ana", "Ana")
        val bruno = motor("bruno", "Bruno")
        presentar(admin, ana, "Admin")
        presentar(admin, bruno, "Admin")
        espera("el admin conoce a los dos") { admin.state.value.contacts.size == 2 }
        admin.createGroup("Grupo", admin.state.value.contacts.map { it.peerId })
        espera("los dos tienen el grupo") {
            ana.state.value.grupos.isNotEmpty() && bruno.state.value.grupos.isNotEmpty()
        }
        val gid = admin.state.value.grupos.first().groupId
        ana.acceptGroupInvitation(gid)
        bruno.acceptGroupInvitation(gid)
        espera("los tres activos") { admin.state.value.grupo(gid)?.miembrosActivos == 3 }
        espera("y los dos en lista") {
            ana.state.value.grupo(gid)?.enLista == true && bruno.state.value.grupo(gid)?.enLista == true
        }
        return Triple(admin, ana, bruno)
    }

    @Test
    fun arrobaTodosMarcaATodosMenosAlQueLoEscribe() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        val texto = "@todos mañana a las ocho"
        admin.sendGroupText(gid, texto, null, listOf(TextPayload.Mencion(Grupo.MENCION_TODOS, 0, 7)))

        for (quien in listOf(ana, bruno)) {
            espera("le llega a ${quien.peerId.take(4)}") { mensajes(quien, gid).any { it.body == texto } }
            val m = mensajes(quien, gid).first { it.body == texto }
            assertTrue("a todos les toca", m.meMenciona)
            assertEquals(1, m.menciones.size)
            assertTrue("y se sabe que es @todos", m.menciones[0].esTodos)
            assertEquals("la chapa cuenta", 1, quien.state.value.grupo(gid)!!.mencionesSinLeer)
        }
        // Al que lo escribe no le suena su propio aviso.
        val propio = mensajes(admin, gid).first { it.body == texto }
        assertFalse("el autor no se menciona a si mismo", propio.meMenciona)
        assertEquals(0, admin.state.value.grupo(gid)!!.mencionesSinLeer)

        // Y una mencion a un peer_id que no es de nadie ni es @todos se cae.
        val invento = "aa".repeat(16)
        admin.sendGroupText(gid, "nadie", null, listOf(TextPayload.Mencion(invento, 0, 5)))
        espera("llega") { mensajes(ana, gid).any { it.body == "nadie" } }
        assertTrue(mensajes(ana, gid).first { it.body == "nadie" }.menciones.isEmpty())
    }

    @Test
    fun elQueLlegaTardePideYRecibeRolesYPermisos() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        admin.setPermisosGrupo(gid, Grupo.PERMISO_ENCUESTAS)
        admin.setSoloLectura(gid, bruno.peerId, true)
        espera("Ana recibe los dos") {
            val g = ana.state.value.grupo(gid)
            g?.permisos == Grupo.PERMISO_ENCUESTAS && g.miembros.any { it.peerId == bruno.peerId && it.soloLectura }
        }

        // Y Bruno también los tiene (2.15: los envíos van en carriles paralelos
        // y el orden entre miembros ya no es el de la lista; sin esperar, el
        // ROLES hacia Bruno podía llegar DESPUÉS de borrárselo).
        val suyo = almacenes[bruno.peerId]!!
        espera("Bruno recibe los dos") { suyo.group(gid)!!.let { it.rolesVersion > 0 && it.permisosVersion > 0 } }
        // Se simula «actualicé después»: Bruno pierde lo que había recibido.
        suyo.saveGroupRoles(gid, 0, ByteArray(0))
        suyo.saveGroupPermisos(gid, 0, 0, ByteArray(0))
        assertEquals(0, suyo.group(gid)!!.rolesVersion)

        // El tick general pide el estado, y el admin responde con lo firmado.
        bruno.processRetryTick()
        espera("Bruno recupera roles y permisos") {
            val g = suyo.group(gid)
            g != null && g.rolesVersion > 0 && g.permisosVersion > 0
        }
        espera("y con el contenido bueno") {
            bruno.state.value.grupo(gid)?.permisos == Grupo.PERMISO_ENCUESTAS
        }
        assertTrue("y su solo lectura", bruno.state.value.grupo(gid)!!.soloLectura)
        assertTrue("queda anotado que ya se pidio", suyo.group(gid)!!.solicitado != null)
    }

    @Test
    fun cerrarUnaEncuestaIgnoraLosVotosPosteriores() {
        val (admin, ana, _) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        val id = admin.crearEncuesta(gid, "¿Cuándo?", listOf("lunes", "martes"), multiple = false)
        espera("Ana la ve") { mensajes(ana, gid).any { it.encuesta?.id == id } }
        ana.votar(gid, id, listOf(0))
        espera("el voto cuenta") { mensajes(admin, gid).first { it.id == id }.encuesta!!.opciones[0].votos == 1 }

        // Ana no la creó y no es admin: no puede cerrarla.
        var lanzo = false
        try { ana.cerrarEncuesta(gid, id) } catch (e: SinPermiso) { lanzo = true }
        assertTrue("cerrar lo de otro sin ser admin lanza SinPermiso", lanzo)
        assertFalse("y sigue abierta", mensajes(ana, gid).first { it.id == id }.encuesta!!.cerrada)

        admin.cerrarEncuesta(gid, id)
        assertTrue("cerrada en el autor", mensajes(admin, gid).first { it.id == id }.encuesta!!.cerrada)
        espera("y en Ana") { mensajes(ana, gid).first { it.id == id }.encuesta!!.cerrada }
        assertFalse("ya no se puede cerrar otra vez", mensajes(admin, gid).first { it.id == id }.encuesta!!.puedoCerrar)

        // Votar después ya no cuenta: ni en Ana, que lo intenta, ni en el admin.
        lanzo = false
        try { ana.votar(gid, id, listOf(1)) } catch (e: EncuestaCerrada) { lanzo = true }
        assertTrue("votar en una cerrada lanza EncuestaCerrada", lanzo)
        Thread.sleep(1500)
        val enAdmin = mensajes(admin, gid).first { it.id == id }.encuesta!!
        assertEquals("la segunda opción sigue a cero", 0, enAdmin.opciones[1].votos)
        assertEquals("y la primera con el voto de antes", 1, enAdmin.opciones[0].votos)
    }

    @Test
    fun unModeradorProponeAAlguienQueElAdminNoConoce() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        admin.setModerador(gid, ana.peerId, true)
        espera("Ana es moderadora") { ana.state.value.grupo(gid)?.soyModerador == true }

        // Carla solo conoce a Ana. El admin no la ha visto en su vida.
        val carla = motor("carla", "Carla")
        presentar(ana, carla, "Ana")
        assertTrue("el admin no conoce a Carla", admin.state.value.contacts.none { it.peerId == carla.peerId })

        // Bruno, que no es moderador, no puede proponer.
        var lanzo = false
        try { bruno.proponerMiembro(gid, carla.peerId) } catch (e: SinPermiso) { lanzo = true }
        assertTrue("proponer sin ser moderador lanza SinPermiso", lanzo)

        ana.proponerMiembro(gid, carla.peerId)
        espera("Carla recibe la invitación por Ana", 45) { carla.state.value.grupo(gid)?.pendienteAceptar == true }
        val enCarla = carla.state.value.grupo(gid)!!
        assertEquals("con el admin de verdad", admin.peerId, enCarla.adminPeerId)
        assertEquals("y el nombre del grupo", "Grupo", enCarla.nombreOficial)

        carla.acceptGroupInvitation(gid)
        espera("el admin acaba conociéndola", 45) { admin.state.value.contacts.any { it.peerId == carla.peerId } }
        espera("y entra en la lista firmada", 45) { admin.state.value.grupo(gid)?.miembrosActivos == 4 }
        espera("Carla se ve dentro", 45) { carla.state.value.grupo(gid)?.enLista == true }

        // Y lee el grupo: lo que escribe el admin le llega.
        admin.sendGroupText(gid, "bienvenida Carla")
        espera("Carla lo lee", 45) { mensajes(carla, gid).any { it.body == "bienvenida Carla" } }
        // Y lo que escribe ella llega al admin.
        carla.sendGroupText(gid, "gracias")
        espera("y el admin la lee", 45) { mensajes(admin, gid).any { it.body == "gracias" } }

        // La ficha ya no la marca como propuesta.
        assertFalse(
            "sin chapa de propuesta",
            admin.state.value.grupo(gid)!!.miembros.any { it.peerId == carla.peerId && it.propuesto },
        )
    }
}
