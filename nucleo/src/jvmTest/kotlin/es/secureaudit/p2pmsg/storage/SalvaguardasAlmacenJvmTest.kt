package es.secureaudit.p2pmsg.storage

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
 * Las salvaguardas de la 2.22.2 que viven en la base (docs/analisis-atribucion-sobres.md):
 * H5 (entregas, no intentos), H4 (un ACK solo confirma lo que fue hacia quien
 * confirma), H3 (borrar una invitación deja lápida), R4 (bloquear sobrevive a
 * borrar) y H2 (cada sobre fallido cuenta una vez; los nonces de toque, en la base).
 */
class SalvaguardasAlmacenJvmTest {

    private lateinit var raiz: File
    private lateinit var storage: SecureStorage

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-salvaguardas").toFile()
        storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "s.db").absolutePath, "clave".toCharArray()))
        // S1 (2.24.0) mira las señales de vida del contacto: la fila tiene que existir.
        storage.upsertContact("p", "P", null, es.secureaudit.p2pmsg.crypto.IdentityKeyPair.generate().publicBundle(), false)
    }

    @After
    fun limpiar() {
        runCatching { storage.close() }
        raiz.deleteRecursively()
    }

    private fun saliente(id: String, peer: String) = storage.enqueueMessage(
        msgId = id, peerId = peer, direction = "outgoing", ciphertextBlob = ByteArray(8), bucketSize = "TEXT", body = "x",
    )

    private fun entrante(id: String, peer: String) = storage.enqueueMessage(
        msgId = id, peerId = peer, direction = "incoming", ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = "y",
    )

    /** H5: tres «Onion Service not found» y un mensaje suyo después no son «no me lee». */
    @Test
    fun losFallosDeTransporteNoSonNoMeLee() {
        saliente("a".repeat(32), "p")
        repeat(4) { storage.rescheduleAsPending("a".repeat(32), 0.0) }
        Thread.sleep(20)
        entrante("b".repeat(32), "p")
        assertFalse("intentos fallidos contaron como no me lee", storage.meEscribeSinLeerme("p", 3))
    }

    /**
     * H5, con la S1 de la 2.24.0 (docs/diseno-recuperacion-invisible.md §10.4):
     * entregado al menos dos veces sin ACK y una señal de vida suya POSTERIOR a
     * la última entrega, sí. Un mensaje suyo que llegó y abrió es una señal.
     */
    @Test
    fun tresEntregasYUnMensajeSuyoDespuesSiSonNoMeLee() {
        saliente("c".repeat(32), "p")
        repeat(3) { storage.markAttempt("c".repeat(32), 0.0) }
        Thread.sleep(20)
        entrante("d".repeat(32), "p")
        // Pasado el margen de S1 (60 s desde la entrega): antes el ACK aún puede venir de camino.
        storage.anotarSenalDeVida("p", System.currentTimeMillis() / 1000.0 + storage.s1MargenS + 1)
        assertTrue(storage.meEscribeSinLeerme("p", 3))
    }

    /** Y una sola entrega con dos señales suyas no: en una ráfaga, los ACK de los primeros no dicen nada del tercero. */
    @Test
    fun unaSolaEntregaConDosSenalesNoEsNoMeLee() {
        saliente("e".repeat(32), "p")
        storage.markAttempt("e".repeat(32), 0.0)
        Thread.sleep(20)
        storage.anotarSenalDeVida("p", System.currentTimeMillis() / 1000.0)
        storage.anotarSenalDeVida("p", System.currentTimeMillis() / 1000.0 + 1)
        assertFalse(storage.meEscribeSinLeerme("p", 3))
    }

    /** H5: si lo suyo llegó ANTES de la primera entrega de lo mío, no me pudo leer todavía. */
    @Test
    fun loSuyoAntesDeLaPrimeraEntregaNoCuenta() {
        saliente("e".repeat(32), "p")
        entrante("f".repeat(32), "p")
        Thread.sleep(20)
        repeat(3) { storage.markAttempt("e".repeat(32), 0.0) }
        assertFalse(storage.meEscribeSinLeerme("p", 3))
    }

    /** H4: el ACK de Bruno no confirma un mensaje mío a Olga. */
    @Test
    fun unAckSoloConfirmaLoQueFueHaciaQuienConfirma() {
        saliente("1".repeat(32), "olga")
        assertFalse(storage.esSalienteHacia("1".repeat(32), "bruno"))
        assertTrue(storage.esSalienteHacia("1".repeat(32), "olga"))
    }

    /** H3: borrar una invitación deja lápida revocada, fuera de la lista. */
    @Test
    fun borrarUnaInvitacionDejaLapida() {
        storage.createInvitation("i".repeat(32), "para alguien")
        storage.deleteInvitation("i".repeat(32))
        assertTrue(storage.listInvitations().none { it.inviteId == "i".repeat(32) })
        val lapida = storage.invitation("i".repeat(32))
        assertNotNull(lapida)
        assertTrue(lapida!!.revoked)
        assertTrue(lapida.borrada)
    }

    /** R4: bloquear y borrar no le deja volver; desbloquear (antes de borrar) sí. */
    @Test
    fun bloquearSobreviveABorrarElContacto() {
        storage.setBloqueado("p", true)
        storage.deleteContact("p")
        assertTrue(storage.isBloqueado("p"))
        storage.setBloqueado("p", false)
        assertFalse(storage.isBloqueado("p"))
    }

    /** H2: cada sobre que falla cuenta una vez, y un nonce de toque solo vale una vez. */
    @Test
    fun cadaSobreFallidoCuentaUnaVezYCadaToqueTambien() {
        assertTrue(storage.primerFalloDeSobre("h1", "p"))
        assertFalse(storage.primerFalloDeSobre("h1", "p"))
        assertTrue(storage.toqueNuevo("n1", "p"))
        assertFalse(storage.toqueNuevo("n1", "p"))
    }

    /** H1: el registro de apretones. */
    @Test
    fun elRegistroDeApretonesRecuerdaYSePodaConSuGeneracion() {
        assertNull(storage.apretonVisto("x"))
        storage.anotarApreton("x", "p", "tentativa", "spk1")
        assertEquals("tentativa", storage.apretonVisto("x"))
        storage.anotarApreton("x", "p", "adoptado", null)
        assertEquals("adoptado", storage.apretonVisto("x"))
        storage.podarApretones(setOf("spk2"))
        assertNull("la generacion de su prekey ya no existe: se va con ella", storage.apretonVisto("x"))
    }
}
