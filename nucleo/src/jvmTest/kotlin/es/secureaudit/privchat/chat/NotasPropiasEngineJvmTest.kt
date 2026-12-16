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
 * Mis notas (docs/diseno-chat-propio.md): el chat con uno mismo en un solo
 * motor. Texto, adjunto, cita, edicion, reaccion y vaciado; nada entra en la
 * cola de salida; el fichero del adjunto existe y se va al vaciar.
 */
class NotasPropiasEngineJvmTest {

    private lateinit var raiz: File
    private lateinit var storage: SecureStorage
    private lateinit var motor: ChatEngine

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-notas").toFile()
        val identity = IdentityKeyPair.generate()
        storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "yo.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        motor = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
    }

    @After
    fun limpiar() {
        runCatching { motor.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun notas() = motor.state.value.messages(motor.peerId)

    @Test
    fun elChatConUnoMismoEsSoloLocal() {
        val yo = motor.peerId
        assertTrue("el estado trae Mis notas", motor.state.value.notas?.esPropio == true)
        assertTrue("y contact() cae en ellas", motor.state.value.contact(yo)?.esPropio == true)
        assertTrue("sin nada, vacio", notas().isEmpty())

        motor.sendText(yo, "comprar pan")
        val primera = notas().single()
        assertEquals("comprar pan", primera.body)
        assertTrue("confirmada desde el principio", primera.state == MessageState.ACKED && primera.outgoing)
        assertTrue("nada en la cola de salida", storage.pendingOutgoingIds(yo, incluirEnviados = true).isEmpty())

        motor.sendText(yo, "y leche", replyTo = primera.id)
        assertEquals("la cita se resuelve", "comprar pan", notas().last().cita?.texto)

        val foto = ByteArray(1_000) { it.toByte() }
        motor.sendAttachment(yo, "lista.jpg", foto, "la lista")
        val adjunto = notas().last()
        assertTrue("adjunto con pie", adjunto.attachment?.name == "lista.jpg" && adjunto.attachment?.pie == "la lista")
        assertTrue("su fichero existe", File(File(raiz, "att"), adjunto.id).exists())
        assertTrue("y se lee entero", motor.readAttachment(adjunto.id).contentEquals(foto))
        assertTrue("la lista lo resume por el pie", motor.state.value.notas?.lastMessage == "📷 la lista")

        motor.editarMensaje(yo, primera.id, "comprar pan integral")
        val editada = notas().first { it.id == primera.id }
        assertTrue("editar cambia la fila", editada.editado && editada.body == "comprar pan integral")

        motor.reaccionar(yo, primera.id, "\u2705")
        assertTrue("la reaccion es una marca local", notas().first { it.id == primera.id }.reacciones.any { it.mia && it.emoji == "\u2705" })
        motor.reaccionar(yo, primera.id, "\u2705")
        assertTrue("tocarla otra vez la quita", notas().first { it.id == primera.id }.reacciones.isEmpty())
        assertTrue("y sigue sin haber nada en la cola", storage.pendingOutgoingIds(yo, incluirEnviados = true).isEmpty())

        motor.clearConversation(yo)
        assertTrue("vaciar deja el chat vacio", notas().isEmpty())
        assertFalse("y borra el fichero", File(File(raiz, "att"), adjunto.id).exists())
        assertTrue("Mis notas sigue ahi", motor.state.value.notas?.esPropio == true)
    }
}
