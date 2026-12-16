package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * La foto de un solo uso (docs/diseno-foto-un-solo-uso.md) entre motores de
 * verdad, y la ventana de calma de los estados (1.16.0):
 *
 * 1. La capacidad se aprende con el primer texto; antes no se puede mandar.
 * 2. La foto llega marcada y con fichero; el emisor no guarda copia.
 * 3. «Vista» borra el fichero y lo deja dicho; la lista lo resume sin nombre.
 * 4. Un mensaje recien enviado no enciende la alarma de «sin confirmar».
 */
class UnaVezEngineJvmTest {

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
        raiz = Files.createTempDirectory("privchat-una-vez").toFile()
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
    private fun contacto(m: ChatEngine, peer: String) = m.state.value.contacts.first { it.peerId == peer }

    @Test
    fun fotoSinCopiaYVistaQueBorra() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        // 2.0: todo cliente abre una foto de un solo uso; no hay capacidad
        // que aprender (docs/diseno-firmas-postcuanticas.md §4.9).
        assertTrue("todo 2.0 la abre", contacto(bruno, ana.peerId).soportaUnaVez)

        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.sendText(bruno.peerId, "hola a ti")
        espera("y la respuesta a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }

        val foto = ByteArray(5_000) { (it * 3).toByte() }
        bruno.sendAttachment(ana.peerId, "una.jpg", foto, "", unaVez = true)
        espera("la foto llega a Ana marcada") {
            mensajes(ana, bruno.peerId).any { it.attachment?.unaVez == true && it.attachment?.vista == false }
        }
        val enAna = mensajes(ana, bruno.peerId).first { it.attachment?.unaVez == true }
        assertTrue("Ana tiene el fichero", File(File(raiz, "att_ana"), enAna.id).exists())
        assertTrue("y lo lee entero", ana.readAttachment(enAna.id).contentEquals(foto))
        assertTrue("la lista no dice el nombre", enAna.preview() == "📷 Foto de un solo uso")
        val enBruno = mensajes(bruno, ana.peerId).first { it.attachment?.unaVez == true }
        assertFalse("Bruno no guarda copia", File(File(raiz, "att_bruno"), enBruno.id).exists())
        assertTrue("pero su burbuja sabe lo que es", enBruno.attachment?.unaVez == true)

        ana.marcarUnaVezVista(enAna.id)
        assertFalse("vista = fichero fuera", File(File(raiz, "att_ana"), enAna.id).exists())
        val despues = mensajes(ana, bruno.peerId).first { it.id == enAna.id }
        assertTrue("y la fila lo dice", despues.attachment?.vista == true && despues.attachment?.unaVez == true)
        // Marcarla otra vez no hace nada raro.
        ana.marcarUnaVezVista(enAna.id)
    }

    @Test
    fun unMensajeRecienEnviadoNoEnciendeLaAlarma() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        // Ana se va: lo que Bruno mande queda en cola con intentos fallidos.
        ana.close()
        bruno.sendText(ana.peerId, "¿estas?")
        Thread.sleep(500)
        val m = mensajes(bruno, ana.peerId).first { it.body == "¿estas?" }
        assertTrue("sigue sin confirmar", m.state != MessageState.ACKED)
        assertFalse("pero dentro de la ventana no hay alarma", contacto(bruno, ana.peerId).pending)
        assertFalse("ni el mensaje la pide", m.entregaEnDuda(System.currentTimeMillis() / 1000.0))
        assertTrue("pasada la ventana, si", m.entregaEnDuda(System.currentTimeMillis() / 1000.0 + 11 * 60))
    }
}
