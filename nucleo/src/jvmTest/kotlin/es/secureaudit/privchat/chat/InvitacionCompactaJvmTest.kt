package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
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
 * El QR compacto de la 2.0 (docs/diseno-firmas-postcuanticas.md §4.2–4.3)
 * con dos motores reales sobre el bus en memoria: Bruno escanea el QR de Ana
 * (115 bytes), queda «obteniendo sus claves», pide el resto al onion de Ana
 * —aqui, al bus—, lo comprueba contra el hash del QR y a partir de ahi es un
 * contacto de siempre. Y lo que NO debe pasar: una invitacion revocada o ya
 * usada contesta «no disponible» del mismo tamaño, y una respuesta con otra
 * identidad se rechaza aunque diga el mismo invite_id.
 */
class InvitacionCompactaJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.direccionesLocalesPermitidas = true
        engine.start()
        motores.add(engine)
        return engine
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-compacta").toFile()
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

    private fun contacto(m: ChatEngine, peer: String) = m.state.value.contacts.first { it.peerId == peer }
    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    @Test
    fun escanearElQrCompactoPideLasClavesYDejaElContactoListo() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        val texto = ana.createInvitation("Bruno")
        val inviteId = Invitation.decode(texto).inviteId
        val qr = ana.invitationQrPayload(inviteId)
        // 53 bytes fijos mas la direccion: con un onion (62 caracteres) son los 115 del diseno.
        assertEquals(53 + "loopback://${ana.peerId}".length, qr.toByteArray(Charsets.ISO_8859_1).size)
        assertEquals(115, Invitation.encodeCompactaBytes(inviteId, ana.identity.publicBundle(), "a".repeat(56) + ".onion").size)

        // Bruno escanea: el contacto existe ya, pendiente de sus claves, y la
        // huella ya es la de Ana.
        val peerAna = bruno.addContactFromInvitation(qr, "Ana")
        assertEquals(ana.peerId, peerAna)
        val recien = contacto(bruno, ana.peerId)
        assertEquals(ana.identity.publicBundle().fingerprint(), recien.fingerprint)

        // La peticion va sola (diferido); en cuanto llega, tiene sesion.
        espera("Bruno obtiene las claves de Ana") {
            val c = contacto(bruno, ana.peerId)
            !c.pendienteClaves && c.tieneSesion
        }
        bruno.sendText(ana.peerId, "hola desde el QR compacto")
        espera("el texto llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola desde el QR compacto" } }
        ana.sendText(bruno.peerId, "y aqui estoy")
        espera("y la respuesta a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "y aqui estoy" } }
        // Ana ve la invitacion consumida por Bruno.
        espera("Ana ve la invitacion usada por Bruno") {
            ana.state.value.invitations.first { it.inviteId == inviteId }.usedByPeerId == bruno.peerId
        }
    }

    @Test
    fun unaInvitacionRevocadaContestaNoDisponibleYElContactoLoDice() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        val inviteId = Invitation.decode(ana.createInvitation("Bruno")).inviteId
        val qr = ana.invitationQrPayload(inviteId)
        ana.revokeInvitation(inviteId)

        bruno.addContactFromInvitation(qr, "Ana")
        espera("la peticion vuelve rechazada") { contacto(bruno, ana.peerId).pendienteRechazada }
        assertTrue(contacto(bruno, ana.peerId).pendienteClaves)
        assertFalse(contacto(bruno, ana.peerId).tieneSesion)
        // Y las dos respuestas —con y sin invitacion— miden lo mismo en el cable.
        val con = ana.atenderPeticionInvitacion(Invitation.encodePeticion(Invitation.decode(ana.createInvitation("Otro")).inviteId))!!
        val sin = ana.atenderPeticionInvitacion(Invitation.encodePeticion(inviteId))!!
        assertEquals(Invitation.RESPUESTA_BYTES, con.size)
        assertEquals(Invitation.RESPUESTA_BYTES, sin.size)
        assertTrue(Invitation.decodeRespuesta(con) != null)
        assertTrue(Invitation.decodeRespuesta(sin) == null)
    }

    @Test
    fun unaInvitacionYaUsadaPorOtroNoSeSirveMas() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        val carlos = motor("carlos")
        val texto = ana.createInvitation("Bruno")
        val inviteId = Invitation.decode(texto).inviteId
        // Bruno la usa por el camino completo y escribe: consumida.
        bruno.addContactFromInvitation(texto, "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("Ana recibe a Bruno") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        // Carlos fotografio el QR: el onion de Ana ya no le sirve nada.
        carlos.addContactFromInvitation(ana.invitationQrPayload(inviteId), "Ana")
        espera("a Carlos le contestan que no") { contacto(carlos, ana.peerId).pendienteRechazada }
    }

    @Test
    fun unaRespuestaConOtraIdentidadSeRechazaAunqueDigaElMismoInviteId() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        val impostora = motor("eva")
        val inviteId = Invitation.decode(ana.createInvitation("Bruno")).inviteId
        // El QR de Ana, pero el bus contesta con la invitacion de Eva bajo el
        // mismo invite_id (Eva la crea con su propia identidad).
        val qr = ana.invitationQrPayload(inviteId)
        val deEva = Invitation.encodeBytes(
            inviteId, "loopback://${ana.peerId}", "",
            PrekeyBundle.generate(impostora.identity).bundle,
        )
        LoopbackNetwork.registerInvitationHandler("loopback://${ana.peerId}") { Invitation.encodeRespuesta(deEva) }
        bruno.addContactFromInvitation(qr, "Ana")
        espera("la respuesta con otra identidad se rechaza") { contacto(bruno, ana.peerId).pendienteRechazada }
        assertFalse(contacto(bruno, ana.peerId).tieneSesion)
    }
}
