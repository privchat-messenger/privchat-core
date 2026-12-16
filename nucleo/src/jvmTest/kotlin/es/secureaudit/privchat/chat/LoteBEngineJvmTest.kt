package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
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
 * El lote B (docs/diseno-lote-b.md) entre motores de verdad:
 *
 * 1. Editar: el otro ve el texto nuevo y la marca, sin burbuja nueva; solo
 *    el autor puede editar lo suyo.
 * 2. Eliminar para todos: lapida en los dos lados; la burbuja no desaparece.
 * 3. Encuesta en grupo: llega como una fila mas, los votos se cuentan y el
 *    ultimo de cada uno sustituye al anterior.
 * 4. Solo lectura: los roles firmados llegan, el miembro no puede escribir y
 *    lo que mande (si pudiera) se ignora.
 */
class LoteBEngineJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-lote-b").toFile()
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

    private fun emparejados(): Pair<ChatEngine, ChatEngine> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    private fun grupoDeTres(): Triple<ChatEngine, ChatEngine, ChatEngine> {
        val admin = motor("admin")
        val ana = motor("ana")
        val bruno = motor("bruno")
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
    fun editarSustituyeSinBurbujaNuevaYSoloElAutor() {
        val (ana, bruno) = emparejados()
        val original = mensajes(ana, bruno.peerId).first { it.body == "hola a ti" }
        val enBruno = mensajes(bruno, ana.peerId).size
        ana.editarMensaje(bruno.peerId, original.id, "hola a ti, corregido")
        espera("Bruno ve el texto nuevo") {
            mensajes(bruno, ana.peerId).any { it.id == original.id && it.body == "hola a ti, corregido" && it.editado }
        }
        assertEquals("sin burbuja nueva en Bruno", enBruno, mensajes(bruno, ana.peerId).size)
        val enAna = mensajes(ana, bruno.peerId).first { it.id == original.id }
        assertTrue("y Ana lo ve editado en local", enAna.editado && enAna.body == "hola a ti, corregido")
        // Bruno no puede editar lo de Ana: el motor lo ignora sin lanzar.
        bruno.editarMensaje(ana.peerId, original.id, "texto falso")
        Thread.sleep(800)
        assertEquals("hola a ti, corregido", mensajes(ana, bruno.peerId).first { it.id == original.id }.body)
    }

    @Test
    fun eliminarParaTodosDejaLapidaEnLosDosLados() {
        val (ana, bruno) = emparejados()
        ana.sendText(bruno.peerId, "secreto")
        espera("llega") { mensajes(bruno, ana.peerId).any { it.body == "secreto" } }
        val id = mensajes(ana, bruno.peerId).first { it.body == "secreto" }.id
        val enBruno = mensajes(bruno, ana.peerId).size
        ana.eliminarParaTodos(bruno.peerId, id)
        espera("lapida en Bruno") { mensajes(bruno, ana.peerId).any { it.id == id && it.borradoRemoto && it.body.isEmpty() } }
        assertEquals("la burbuja no desaparece", enBruno, mensajes(bruno, ana.peerId).size)
        val enAna = mensajes(ana, bruno.peerId).first { it.id == id }
        assertTrue("lapida en Ana tambien", enAna.borradoRemoto && enAna.body.isEmpty())
    }

    @Test
    fun encuestaConVotosQueSeSustituyen() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        val id = admin.crearEncuesta(gid, "¿Cuándo quedamos?", listOf("Lunes", "Martes", "Jueves"), multiple = false)
        espera("la encuesta llega a los dos") {
            listOf(ana, bruno).all { m -> mensajes(m, gid).any { it.id == id && it.encuesta != null } }
        }
        val enAna = mensajes(ana, gid).first { it.id == id }.encuesta!!
        assertEquals("¿Cuándo quedamos?", enAna.pregunta)
        assertEquals(listOf("Lunes", "Martes", "Jueves"), enAna.opciones.map { it.texto })
        ana.votar(gid, id, listOf(1))
        bruno.votar(gid, id, listOf(1))
        espera("el admin cuenta dos votos al martes") {
            mensajes(admin, gid).first { it.id == id }.encuesta?.opciones?.get(1)?.votos == 2
        }
        // Ana cambia de opinion: su voto sustituye, no se suma.
        ana.votar(gid, id, listOf(2))
        espera("martes 1, jueves 1") {
            val e = mensajes(admin, gid).first { it.id == id }.encuesta!!
            e.opciones[1].votos == 1 && e.opciones[2].votos == 1 && e.votantes == 2
        }
        assertTrue("Ana ve el suyo marcado", mensajes(ana, gid).first { it.id == id }.encuesta!!.opciones[2].mia)
    }

    @Test
    fun soloLecturaLlegaFirmadoYCierraElCompositor() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        admin.setSoloLectura(gid, bruno.peerId, true)
        espera("Bruno se ve en solo lectura") { bruno.state.value.grupo(gid)?.soloLectura == true }
        espera("y Ana lo sabe de Bruno") {
            ana.state.value.grupo(gid)?.miembros?.any { it.peerId == bruno.peerId && it.soloLectura } == true
        }
        var lanzo = false
        try { bruno.sendGroupText(gid, "¿puedo?") } catch (e: SoloLectura) { lanzo = true }
        assertTrue("escribir en solo lectura lanza SoloLectura", lanzo)
        assertFalse("y el admin no ve nada de Bruno", mensajes(admin, gid).any { it.body == "¿puedo?" })
        // El admin si escribe, y Bruno lo lee: solo lectura es solo eso. (Ana y
        // Bruno no tienen sesion entre si en este arnes sin onion: las copias
        // entre ellos quedan diferidas, asi que se prueba con el admin.)
        admin.sendGroupText(gid, "hola grupo")
        espera("Bruno lee") { mensajes(bruno, gid).any { it.body == "hola grupo" } }
        // El admin le devuelve la palabra.
        admin.setSoloLectura(gid, bruno.peerId, false)
        espera("Bruno vuelve a poder escribir") { bruno.state.value.grupo(gid)?.soloLectura == false }
        bruno.sendGroupText(gid, "ya puedo")
        espera("y el admin lo ve") { mensajes(admin, gid).any { it.body == "ya puedo" } }
    }
}
