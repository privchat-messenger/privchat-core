package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.X3DH
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.protocol.decryptPacket
import es.secureaudit.p2pmsg.protocol.encryptPacket
import es.secureaudit.p2pmsg.storage.RatchetStateCodec
import org.junit.Test

/**
 * AUDITORIA 2026-09 — el estado de claves omitidas del Double Ratchet.
 *
 * `MAX_SKIP` acota lo que se salta **en una llamada**; nada acota el total
 * acumulado, y ese total se serializa entero en `ratchet_state` con cada
 * mensaje.
 */
class AuditoriaRatchetTest {

    private fun par(): Pair<RatchetState, RatchetState> {
        val a = IdentityKeyPair.generate()
        val b = IdentityKeyPair.generate()
        val bundleB = PrekeyBundle.generate(b)
        val (secretos, _) = X3DH.initiate(a, bundleB.bundle)
        val ra = RatchetState.initSender(secretos, bundleB.bundle.signedPrekeyPublic)
        // El receptor deriva los mismos secretos con su privada.
        val (_, msg) = X3DH.initiate(a, bundleB.bundle) // no usado; se rehace abajo
        val secretosB = X3DH.respond(
            bundleB.signedPrekeyPrivateJca,
            bundleB.oneTimePrekeysPrivate,
            b,
            msg,
            bundleB.kemPrivate,
        )
        val rb = RatchetState.initReceiver(secretosB, bundleB.bundle.signedPrekeyPublic, bundleB.signedPrekeyPrivateJca)
        // El emisor tiene que ser el que produjo `msg`: se rehace `ra` con
        // los secretos de ese mismo handshake.
        val (secretos2, msg2) = X3DH.initiate(a, bundleB.bundle)
        val secretosB2 = X3DH.respond(
            bundleB.signedPrekeyPrivateJca,
            bundleB.oneTimePrekeysPrivate,
            b,
            msg2,
            bundleB.kemPrivate,
        )
        val ra2 = RatchetState.initSender(secretos2, bundleB.bundle.signedPrekeyPublic)
        val rb2 = RatchetState.initReceiver(secretosB2, bundleB.bundle.signedPrekeyPublic, bundleB.signedPrekeyPrivateJca)
        // silencia avisos de no usados
        require(ra.rootKey.isNotEmpty() && rb.rootKey.isNotEmpty() && secretos.rootKey.isNotEmpty())
        return ra2 to rb2
    }

    /**
     * B1 — el emisor manda N mensajes y solo llega el ultimo: el receptor
     * guarda N-1 claves. Repetido, el estado crece sin techo.
     */
    /** Desde la 2.3 (A-1): tope FIFO de 2000 y caducidad por epocas; el estado deja de crecer. */
    @Test
    fun clavesOmitidasQuedanAcotadas() {
        val (a, b) = par()
        val aadAB = conversationAad("aa".repeat(16), "bb".repeat(16))
        var ultimoTamano = 0
        for (ronda in 1..8) {
            var ultimo: ByteArray? = null
            repeat(999) { i ->
                val bytes = encryptPacket(a, Packet.newDummy("TEXT"), aadAB)
                if (i == 998) ultimo = bytes
            }
            decryptPacket(b, ultimo!!, aadAB)
            val json = RatchetStateCodec.encode(b)
            ultimoTamano = json.length
            println("B1 ronda=$ronda claves_omitidas=${b.skippedKeys.size} ratchet_state=${json.length / 1024} KiB")
        }
        println("B1 total: ${b.skippedKeys.size} claves, estado de ${ultimoTamano / 1024} KiB que se reescribe en CADA mensaje")
        org.junit.Assert.assertTrue("tope total", b.skippedKeys.size <= RatchetState.TOPE_CLAVES_OMITIDAS)
        org.junit.Assert.assertTrue("y el estado, acotado", ultimoTamano < 400 * 1024)

        // Caducidad por epocas: tras EPOCAS_VIVAS + 1 pasos DH sin que lleguen,
        // las claves de la primera racha se han ido.
        val aadBA = conversationAad("bb".repeat(16), "aa".repeat(16))
        repeat(RatchetState.EPOCAS_VIVAS + 1) {
            decryptPacket(a, encryptPacket(b, Packet.newDummy("TEXT"), aadBA), aadBA)
            decryptPacket(b, encryptPacket(a, Packet.newDummy("TEXT"), aadAB), aadAB)
        }
        println("B1 tras ${RatchetState.EPOCAS_VIVAS + 1} epocas: ${b.skippedKeys.size} claves")
        org.junit.Assert.assertEquals("todas caducadas", 0, b.skippedKeys.size)
    }

    /** B2 — cuanto cuesta serializar y volver a leer ese estado. */
    @Test
    fun costeDeSerializarElEstadoGordo() {
        val (a, b) = par()
        val aad = conversationAad("aa".repeat(16), "bb".repeat(16))
        var ultimo: ByteArray? = null
        repeat(999) { i ->
            val bytes = encryptPacket(a, Packet.newDummy("TEXT"), aad)
            if (i == 998) ultimo = bytes
        }
        decryptPacket(b, ultimo!!, aad)
        val json = RatchetStateCodec.encode(b)
        repeat(5) { RatchetStateCodec.decode(RatchetStateCodec.encode(b)) }
        val t0 = System.nanoTime()
        repeat(20) { RatchetStateCodec.decode(RatchetStateCodec.encode(b)) }
        val ms = (System.nanoTime() - t0) / 1_000_000.0 / 20
        println("B2 con ${b.skippedKeys.size} claves: encode+decode = %.2f ms por mensaje (JVM de escritorio)".format(ms))
    }

    /**
     * B3 — el rebote de MAX_SKIP: un salto mayor de 1000 lanza y (gracias a la
     * instantanea) deja el estado intacto, pero el mensaje se pierde para
     * siempre y no hay forma de recuperarlo sin rehacer la sesion.
     */
    /** Desde la 2.3 (C-1a): un salto mayor de MAX_SKIP avanza sin guardar y la cadena sigue viva. */
    @Test
    fun saltoMayorDeMilYaNoRompeLaCadena() {
        val (a, b) = par()
        val aad = conversationAad("aa".repeat(16), "bb".repeat(16))
        var ultimo: ByteArray? = null
        repeat(1002) { i ->
            val bytes = encryptPacket(a, Packet.newDummy("TEXT"), aad)
            if (i == 1001) ultimo = bytes
        }
        val r = try { decryptPacket(b, ultimo!!, aad); "descifra" } catch (e: Exception) { "${e.javaClass.simpleName}: ${e.message}" }
        println("B3 salto de 1002 -> $r; claves guardadas=${b.skippedKeys.size}, n_recv=${b.nRecv}")
        org.junit.Assert.assertEquals("el mensaje del final del hueco descifra", "descifra", r)
        org.junit.Assert.assertTrue("se guardan como mucho MAX_SKIP del hueco", b.skippedKeys.size <= 1000)
        // Y lo siguiente de esa cadena tambien: la cadena sigue viva.
        val siguiente = encryptPacket(a, Packet.newDummy("TEXT"), aad)
        val r2 = try { decryptPacket(b, siguiente, aad); "descifra" } catch (e: Exception) { e.javaClass.simpleName }
        println("B3 el siguiente mensaje -> $r2")
        org.junit.Assert.assertEquals("descifra", r2)
    }
}
