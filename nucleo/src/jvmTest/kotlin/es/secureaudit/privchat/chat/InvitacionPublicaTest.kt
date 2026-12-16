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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Invitaciones publicas (docs/diseno-bots.md §8): la politica es del
 * RECEPTOR del handshake. Un bot que la activa acepta a tres clientes
 * distintos con la misma invitacion, sin prekeys de un uso; el mismo bot
 * con una invitacion personal rechaza al segundo. Los clientes son motores
 * de la app SIN cambios: el formato ya admitia cero prekeys de un uso.
 */
class InvitacionPublicaTest {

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
        raiz = Files.createTempDirectory("privchat-publica").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    @Test
    fun unaInvitacionPublicaAdmiteAVariosYUnaPersonalSoloAUno() {
        val bot = motor("bot")
        val publicas = mutableSetOf<String>()
        bot.invitacionMultiuso = { it in publicas }

        // La invitacion publica: creada como siempre, marcada como multiuso,
        // y repartida sin prekeys de un uso.
        val textoBase = bot.createInvitation("web")
        val inviteId = Invitation.decode(textoBase).inviteId
        publicas.add(inviteId)
        val publica = bot.invitationText(inviteId)
        assertEquals("la publica no lleva OTP", 0, Invitation.decode(publica).bundle.oneTimePrekeysPublic.size)
        // Desde la 2.2 el texto de una invitacion, publica o personal, no lleva
        // ninguna OTP: se copia sin saber cuantas manos lo veran, y la OTP de
        // verdad viaja solo en la respuesta PCIF (docs/diseno-cierre-criptografia.md §5).
        assertEquals("la personal tampoco", 0, Invitation.decode(textoBase).bundle.oneTimePrekeysPublic.size)

        val nuevos = mutableListOf<String>()
        bot.onContactoNuevo = { peer, inv -> synchronized(nuevos) { nuevos.add("$peer|$inv") } }

        val clientes = listOf(motor("c1"), motor("c2"), motor("c3"))
        for ((i, c) in clientes.withIndex()) {
            c.addContactFromInvitation(publica, "Bot")
            c.sendText(bot.peerId, "hola desde $i")
        }
        espera("los tres mensajes llegan al bot") {
            clientes.all { c -> bot.state.value.messages(c.peerId).any { it.body.startsWith("hola desde") } }
        }
        espera("los tres entran como contactos por la misma invitacion") {
            synchronized(nuevos) { nuevos.size == 3 && nuevos.all { it.endsWith("|$inviteId") } }
        }
        // Y el bot contesta a cada uno: la sesion es bidireccional sin OTP.
        for (c in clientes) bot.sendText(c.peerId, "eco")
        espera("los ecos llegan") {
            clientes.all { c -> c.state.value.messages(bot.peerId).any { it.body == "eco" } }
        }

        // La personal: el primero entra, el segundo se rechaza en silencio.
        val personal = bot.createInvitation("amigo")
        val a = motor("a")
        val b = motor("b")
        a.addContactFromInvitation(personal, "Bot")
        a.sendText(bot.peerId, "soy a")
        espera("a entra") { bot.state.value.messages(a.peerId).any { it.body == "soy a" } }
        b.addContactFromInvitation(personal, "Bot")
        b.sendText(bot.peerId, "soy b")
        Thread.sleep(1_500)
        assertTrue("b no entra con la invitacion ya usada", bot.state.value.contact(b.peerId) == null)
        assertEquals("cuatro contactos: tres publicos y a", 4, bot.state.value.contacts.size)
    }
}
