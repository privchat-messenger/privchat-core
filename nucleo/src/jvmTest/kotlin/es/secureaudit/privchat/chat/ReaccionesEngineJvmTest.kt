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
 * Reacciones de punta a punta entre dos motores de verdad
 * (docs/diseno-reacciones.md).
 *
 * Lo que se comprueba aqui no es que el emoji viaje —eso ya lo fija
 * `ReaccionPayloadTest` sobre el formato— sino las tres cosas que solo se ven
 * con el motor entero montado:
 *
 * 1. Una reaccion **no es una burbuja**: no aparece en la conversacion.
 * 2. Se **dobla** sobre el mensaje al que apunta, en los dos extremos.
 * 3. Sustituir y quitar funcionan, y **una por persona**.
 */
class ReaccionesEngineJvmTest {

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
        raiz = Files.createTempDirectory("privchat-reacciones").toFile()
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

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)

    @Test
    fun unaReaccionSeDoblaSobreSuMensajeYNoEsUnaBurbuja() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el mensaje llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }

        val enAna = mensajes(ana, bruno.peerId).first { it.body == "hola" }
        val cuantasAntes = mensajes(ana, bruno.peerId).size

        // Ana reacciona al mensaje de Bruno.
        ana.reaccionar(bruno.peerId, enAna.id, "👍")

        // 1) En Ana no hay burbuja nueva, hay una ficha en la de siempre.
        espera("la reaccion se dobla en Ana") {
            mensajes(ana, bruno.peerId).firstOrNull { it.id == enAna.id }?.reacciones?.isNotEmpty() == true
        }
        assertEquals(
            "una reaccion NO puede crear una burbuja",
            cuantasAntes,
            mensajes(ana, bruno.peerId).size,
        )
        val fichaAna = mensajes(ana, bruno.peerId).first { it.id == enAna.id }.reacciones.single()
        assertEquals("👍", fichaAna.emoji)
        assertEquals(1, fichaAna.cuantas)
        assertTrue("la puso Ana, asi que es suya", fichaAna.mia)

        // 2) Y en Bruno igual: sobre su propio mensaje y sin burbuja nueva.
        espera("la reaccion llega a Bruno") {
            mensajes(bruno, ana.peerId).firstOrNull { it.body == "hola" }?.reacciones?.isNotEmpty() == true
        }
        val enBruno = mensajes(bruno, ana.peerId).first { it.body == "hola" }
        assertEquals(1, enBruno.reacciones.size)
        assertEquals("👍", enBruno.reacciones.single().emoji)
        assertFalse("para Bruno la reaccion es de otro", enBruno.reacciones.single().mia)
        assertTrue(
            "en Bruno tampoco puede aparecer una burbuja con el emoji",
            mensajes(bruno, ana.peerId).none { it.body == "👍" },
        )
    }

    @Test
    fun sustituirYQuitarFuncionanYSoloHayUnaPorPersona() {
        val ana = motor("ana2")
        val bruno = motor("bruno2")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("llega") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        val id = mensajes(ana, bruno.peerId).first { it.body == "hola" }.id

        fun fichasEnBruno() =
            mensajes(bruno, ana.peerId).firstOrNull { it.body == "hola" }?.reacciones.orEmpty()

        ana.reaccionar(bruno.peerId, id, "👍")
        espera("Bruno ve el pulgar") { fichasEnBruno().singleOrNull()?.emoji == "👍" }

        // Otro emoji SUSTITUYE: sigue habiendo una sola.
        ana.reaccionar(bruno.peerId, id, "😂")
        espera("Bruno ve la risa") { fichasEnBruno().singleOrNull()?.emoji == "😂" }
        assertEquals("una por persona, no dos", 1, fichasEnBruno().size)

        // El mismo emoji otra vez la QUITA.
        ana.reaccionar(bruno.peerId, id, "😂")
        espera("a Bruno no le queda ninguna") { fichasEnBruno().isEmpty() }
        assertTrue(
            "quitar tampoco deja una burbuja vacia por ahi",
            mensajes(bruno, ana.peerId).none { it.body.isBlank() },
        )
    }
}
