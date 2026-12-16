package es.secureaudit.p2pmsg.storage

import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * La S1 espuria de la segunda pasada por Tor real (29-10-2026, 07:41:50,
 * `scratchpad/tor-real-informe.md`): Ana mandó M1 y M2 por un flujo que Bruno
 * ya no leía (una entrega cada uno). Bruno volvió; con su primera señal Ana
 * los reenvió una vez (dos entregas). Llegó el ACK de M2 —la señal se apunta
 * tras despacharlo— antes que el de M1, y `meEscribeSinLeerme` vio M1 con dos
 * entregas y una señal posterior a su última entrega: abrió un intento y
 * rehízo una sesión sana.
 *
 * La regla buena: un ACK suyo de algo mío, llegado después de la última
 * entrega, prueba que me lee con esta sesión; y la señal tiene que llegar al
 * menos 60 s después de la entrega, para dar tiempo al ACK de ese mismo
 * mensaje (en Tor real tardó 4,7 s).
 */
class SenalS1AckJvmTest {

    private lateinit var raiz: File
    private lateinit var storage: SecureStorage

    private val m1 = "1".repeat(32)
    private val m2 = "2".repeat(32)

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-s1-ack").toFile()
        storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "s.db").absolutePath, "clave".toCharArray()))
        storage.upsertContact("p", "P", null, es.secureaudit.p2pmsg.crypto.IdentityKeyPair.generate().publicBundle(), false)
    }

    @After
    fun limpiar() {
        runCatching { storage.close() }
        raiz.deleteRecursively()
    }

    private fun saliente(id: String) = storage.enqueueMessage(
        msgId = id, peerId = "p", direction = "outgoing", ciphertextBlob = ByteArray(8), bucketSize = "TEXT", body = "x",
    )

    private fun ahora() = System.currentTimeMillis() / 1000.0

    /** M1 y M2 entregados dos veces cada uno, en el orden del registro real. */
    private fun dosPendientesQueVuelven() {
        saliente(m1)
        saliente(m2)
        // La primera entrega, por el flujo que ya nadie leía.
        storage.markAttempt(m1, 0.0)
        storage.markAttempt(m2, 0.0)
        // La señal de vuelta de Bruno los hace salir otra vez.
        storage.markAttempt(m1, 0.0)
        storage.markAttempt(m2, 0.0)
    }

    @Test
    fun elAckDeOtroMensajeEnLaMismaVueltaNoEsNoMeLee() {
        dosPendientesQueVuelven()
        Thread.sleep(20)
        // El ACK de M2 llega antes que el de M1, y con él la señal.
        storage.markAcked(m2)
        storage.anotarSenalDeVida("p", ahora())
        assertFalse(
            "el ACK de M2 llegó tras la última entrega de M1: me lee con esta sesión",
            storage.meEscribeSinLeerme("p", 3),
        )
    }

    @Test
    fun conUnAckPosteriorTampocoAunqueLaSenalLlegueMinutosDespues() {
        dosPendientesQueVuelven()
        Thread.sleep(20)
        storage.markAcked(m2)
        storage.anotarSenalDeVida("p", ahora() + 120)
        assertFalse("un ACK suyo posterior a la entrega descarta S1", storage.meEscribeSinLeerme("p", 3))
    }

    @Test
    fun unaSenalAntesDelMinutoNoEsNoMeLee() {
        dosPendientesQueVuelven()
        Thread.sleep(20)
        // Sin ningún ACK, pero la señal llega a los 5 s: el ACK de M1 puede ir de camino.
        storage.anotarSenalDeVida("p", ahora() + 5)
        assertFalse("a los 5 s de la entrega el ACK aún puede llegar", storage.meEscribeSinLeerme("p", 3))
    }

    @Test
    fun sinAckYConLaSenalPasadoElMinutoSiEsNoMeLee() {
        dosPendientesQueVuelven()
        Thread.sleep(20)
        storage.anotarSenalDeVida("p", ahora() + 120)
        assertTrue("dos entregas, ningún ACK y señal suya pasado el minuto: no me lee", storage.meEscribeSinLeerme("p", 3))
    }
}
