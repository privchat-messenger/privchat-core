package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.X3DH
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.HandshakeBlock
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.protocol.MsgType
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.protocol.encryptPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * AUDITORIA 2026-09 — reproduccion de los tamaños que declara
 * docs/auditoria-cadena-comunicacion.md, y busqueda de bytes constantes
 * entre sobres.
 */
class AuditoriaCableTest {

    /**
     * Los tamanos que declara `docs/auditoria-cadena-comunicacion.md`.
     *
     * Estaban **solo** en ese documento y aqui se imprimian por pantalla, asi
     * que un cambio de formato los rompia en silencio y el documento se
     * quedaba mintiendo (§8.34 de `implementacion.md`, propuesta 6 de la
     * auditoria externa). Ahora se afirman: si alguien cambia el cable, esta
     * prueba falla y hay que venir aqui, decidirlo y actualizar el documento.
     *
     * No son numeros magicos que haya que perseguir: son la promesa de que
     * **un mensaje, un relleno y un ACK son indistinguibles por tamano**.
     */
    private companion object {
        /** Bucket pequeno: 1 caracter, 900 caracteres, relleno y ACK, todos igual. */
        const val BUCKET_TEXTO = 1201
        const val PRIMER_V3_CON_OTP = 4450
        const val PRIMER_V3_SIN_OTP = 4418
        const val PRIMER_V4_CON_OTP = 5538
        const val PRIMER_V4_SIN_OTP = 5506
        const val PETICION_PCIF = 64
        const val RESPUESTA_PCIR = 8192

        /** Bytes que pueden repetirse en la misma posicion entre 200 sobres. */
        const val MAX_BYTES_CONSTANTES = 3
    }

    private val dir = "x".repeat(56) + ".onion"

    private fun sesion(): Triple<IdentityKeyPair, RatchetState, PrekeyBundle.Companion.GeneratedBundle> {
        val a = IdentityKeyPair.generate()
        val b = IdentityKeyPair.generate()
        val gen = PrekeyBundle.generate(b)
        val (secretos, _) = X3DH.initiate(a, gen.bundle)
        return Triple(a, RatchetState.initSender(secretos, gen.bundle.signedPrekeyPublic), gen)
    }

    @Test
    fun tamanosDelCable() {
        val (a, ratchet, gen) = sesion()
        val aad = conversationAad(a.peerId, gen.bundle.identity.peerId)

        fun sobreDeTexto(texto: String): Int {
            val payload = TextPayload.encode(texto)
            val sess = encryptPacket(ratchet, Packet.newMessage(payload), aad)
            return Envelope.seal(gen.bundle.identity.x25519Public, a.peerId, null, sess).size
        }
        // El bucket pequeno: un caracter, 900 caracteres, un relleno y un ACK
        // miden **lo mismo**. Esa es la propiedad, no el numero.
        assertEquals("sobre de 1 caracter", BUCKET_TEXTO, sobreDeTexto("a"))
        assertEquals("sobre de 900 caracteres", BUCKET_TEXTO, sobreDeTexto("x".repeat(900)))
        val relleno = encryptPacket(ratchet, Packet.newDummy("TEXT"), aad)
        assertEquals(
            "un relleno tiene que medir lo mismo que un mensaje",
            BUCKET_TEXTO,
            Envelope.seal(gen.bundle.identity.x25519Public, a.peerId, null, relleno).size,
        )
        val ack = encryptPacket(ratchet, Packet.newAck(ByteArray(16)), aad)
        assertEquals(
            "un ACK tiene que medir lo mismo que un mensaje",
            BUCKET_TEXTO,
            Envelope.seal(gen.bundle.identity.x25519Public, a.peerId, null, ack).size,
        )

        // Primer sobre con handshake, con y sin OTP, v3 y v4.
        val (secretos, inicial) = X3DH.initiate(a, gen.bundle)
        val r2 = RatchetState.initSender(secretos, gen.bundle.signedPrekeyPublic)
        fun handshake(conOtp: Boolean) = HandshakeBlock(
            a.publicBundle().ed25519Public, a.publicBundle().mlDsaPublic, a.publicBundle().x25519Public,
            inicial.senderEphemeralPublic,
            if (conOtp) inicial.usedOneTimePrekey else null,
            dir, "0123456789abcdef0123456789abcdef", inicial.kemCiphertext,
        )
        val sess2 = encryptPacket(r2, Packet.newMessage(TextPayload.encode("hola")), aad)
        assertEquals(
            "primer sobre v3 con OTP",
            PRIMER_V3_CON_OTP,
            Envelope.seal(gen.bundle.identity.x25519Public, a.peerId, handshake(true), sess2).size,
        )
        assertEquals(
            "primer sobre v3 sin OTP",
            PRIMER_V3_SIN_OTP,
            Envelope.seal(gen.bundle.identity.x25519Public, a.peerId, handshake(false), sess2).size,
        )
        assertEquals(
            "primer sobre v4 (hibrido) con OTP",
            PRIMER_V4_CON_OTP,
            Envelope.sealHibrido(gen.bundle.identity.x25519Public, gen.bundle.kemPublic, a.peerId, handshake(true), sess2).size,
        )
        assertEquals(
            "primer sobre v4 (hibrido) sin OTP",
            PRIMER_V4_SIN_OTP,
            Envelope.sealHibrido(gen.bundle.identity.x25519Public, gen.bundle.kemPublic, a.peerId, handshake(false), sess2).size,
        )

        assertEquals("peticion PCIF", PETICION_PCIF, Invitation.encodePeticion("00".repeat(16)).size)
        // Con invitacion y sin ella miden IGUAL: quien pregunta no puede saber
        // por el tamano si la invitacion existia (diseno de firmas PQ §4.3).
        val conInvitacion = Invitation.encodeRespuesta(
            Invitation.encodeBytes("00".repeat(16), dir, "n", gen.bundle),
        ).size
        val sinInvitacion = Invitation.encodeRespuesta(null).size
        assertEquals("respuesta PCIR con invitacion", RESPUESTA_PCIR, conInvitacion)
        assertEquals(
            "una respuesta sin invitacion tiene que medir lo mismo que una con ella",
            conInvitacion,
            sinInvitacion,
        )
    }

    /** G3 — bytes que se repiten en la misma posicion entre dos sobres seguidos. */
    @Test
    fun bytesConstantesEntreSobres() {
        val (a, ratchet, gen) = sesion()
        val aad = conversationAad(a.peerId, gen.bundle.identity.peerId)
        val sobres = (1..200).map {
            val sess = encryptPacket(ratchet, Packet.newMessage(TextPayload.encode("hola $it")), aad)
            Envelope.seal(gen.bundle.identity.x25519Public, a.peerId, null, sess)
        }
        val n = sobres[0].size
        var iguales = 0
        val posiciones = mutableListOf<Int>()
        for (i in 0 until n) {
            val v = sobres[0][i]
            if (sobres.all { it[i] == v }) { iguales++; posiciones.add(i) }
        }
        println("G3 bytes iguales en las 200 muestras: $iguales de $n; posiciones=${posiciones.take(12)}")
        // Lo que dice el documento de la cadena: **como mucho 3 bytes
        // constantes** entre 200 sobres seguidos. Mas que eso seria un patron
        // por el que enlazar dos sobres del mismo emisor.
        assertTrue(
            "bytes constantes entre 200 sobres: $iguales (tope $MAX_BYTES_CONSTANTES), posiciones=$posiciones",
            iguales <= MAX_BYTES_CONSTANTES,
        )

        // Y el mismo experimento entre un mensaje y un relleno del mismo bucket.
        val textoB = encryptPacket(ratchet, Packet.newMessage(TextPayload.encode("hola")), aad)
        val rellenoB = encryptPacket(ratchet, Packet.newDummy("TEXT"), aad)
        assertEquals("texto y relleno tienen que medir igual", textoB.size, rellenoB.size)
        val ackB = encryptPacket(ratchet, Packet.newAck(ByteArray(16)), aad)
        assertEquals("texto y ACK tienen que medir igual", textoB.size, ackB.size)
        val perfil = encryptPacket(ratchet, Packet.newMessage(ByteArray(200), MsgType.PERFIL), aad)
        assertEquals("texto y PERFIL tienen que medir igual", textoB.size, perfil.size)
    }
}
