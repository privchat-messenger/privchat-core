package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.MlKem
import es.secureaudit.p2pmsg.protocol.Buckets
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.HEADER_SIZE
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.PacketError
import org.junit.Test
import java.nio.ByteBuffer

/**
 * AUDITORIA 2026-09 — sondas sobre los parsers que corren DESPUES del AEAD y
 * sobre el sobre exterior. No cambian nada del arbol: solo miden y dicen que
 * excepcion sale.
 */
class AuditoriaParsersTest {

    /** Un plaintext de bucket con la cabecera de framing que se le diga. */
    private fun plano(bucket: String, tipo: Byte, payloadLen: Int, payload: ByteArray = ByteArray(0)): ByteArray {
        val destino = Buckets.SIZES.getValue(bucket)
        val buf = ByteBuffer.allocate(destino)
        buf.put(2)            // version de protocolo
        buf.put(tipo)         // msg_type
        buf.put(ByteArray(16))// msg_id
        buf.putShort(0)
        buf.putShort(0)
        buf.putInt(payloadLen)
        buf.put(payload)
        return buf.array()
    }

    /**
     * A1 — `Packet.fromPlaintext` se cree el `payload_len` que lee.
     *
     * El campo es un entero CON SIGNO de 4 bytes y se usa directamente como
     * talla de un ByteArray. Quien lo controla es el emisor (dentro del AEAD),
     * o sea cualquiera que tenga una invitacion nuestra viva.
     */
    /** Desde la 2.3 (A-3): todo `payload_len` hostil y todo tipo desconocido dan `PacketError`, con el msg_id dentro. */
    @Test
    fun payloadLenHostilDaPacketError() {
        for (len in intArrayOf(-1, Int.MIN_VALUE, 0x7FFFFFFF, 0x40000000, 2000)) {
            val bytes = plano("TEXT", 0x01, len)
            val e = try {
                Packet.fromPlaintext(bytes, "TEXT")
                null
            } catch (t: Throwable) {
                t
            }
            println("A1 payload_len=$len -> ${e?.javaClass?.simpleName}: ${e?.message}")
            org.junit.Assert.assertTrue("payload_len=$len da PacketError", e is es.secureaudit.p2pmsg.protocol.PacketError)
            org.junit.Assert.assertNotNull("y trae el msg_id para poder confirmarlo", (e as es.secureaudit.p2pmsg.protocol.PacketError).msgId)
        }
        // Y el tipo desconocido, el camino de «degradacion» que documenta MsgType
        val e = try {
            Packet.fromPlaintext(plano("TEXT", 0x7F, 0), "TEXT"); null
        } catch (t: Throwable) { t }
        println("A1 msg_type desconocido -> ${e?.javaClass?.simpleName}")
        org.junit.Assert.assertTrue(e is es.secureaudit.p2pmsg.protocol.PacketError)
        org.junit.Assert.assertNotNull((e as es.secureaudit.p2pmsg.protocol.PacketError).msgId)
    }

    /** Cuanta memoria pide de verdad, sin llegar a reventar el runner. */
    @Test
    fun payloadLenHostilPideMemoria() {
        val libre = Runtime.getRuntime().maxMemory()
        println("A1b heap maximo del runner: ${libre / 1024 / 1024} MiB")
        val bytes = plano("ATTACHMENT_FRAGMENT", 0x04, 0x7FFFFFFF)
        val antes = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()
        val r = try {
            Packet.fromPlaintext(bytes, "ATTACHMENT_FRAGMENT"); "SIN EXCEPCION"
        } catch (t: Throwable) {
            "${t.javaClass.name} (es Error=${t is Error}, lo atrapa catch(Exception)=${t is Exception})"
        }
        println("A1b payload_len=2^31-1 en bucket de 1 MiB -> $r")
        org.junit.Assert.assertTrue("ya no pide memoria: PacketError antes de reservar", r.startsWith("es.secureaudit.p2pmsg.protocol.PacketError"))
        val despues = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()
        org.junit.Assert.assertTrue("sin reservar cientos de MiB", despues - antes < 64L * 1024 * 1024)
    }

    /**
     * A2 — `Envelope.abrir` hace X25519 contra los 32 bytes del campo sin
     * mirarlos. Un punto de orden pequeño (todo ceros) hace que el acuerdo
     * falle. ¿Con que excepcion, y la atrapa `abrir`?
     */
    @Test
    fun campoDeOrdenPequenoEnElSobre() {
        val yo = IdentityKeyPair.generate()
        val kem = MlKem.generateKeyPair()
        for ((nombre, campo) in listOf(
            "todo ceros" to ByteArray(32),
            "uno" to ByteArray(32).also { it[0] = 1 },
            "aleatorio" to CryptoPrimitives.randomBytes(32),
        )) {
            val cuerpo = CryptoPrimitives.randomBytes(1121)
            val sobre = ByteBuffer.allocate(1 + 32 + 2 + 33 + cuerpo.size).apply {
                put(Envelope.VERSION)
                put(campo)
                putShort(33)
                put(ByteArray(33))
                put(cuerpo)
            }.array()
            val r = try {
                Envelope.abrir(sobre, emptyList(), yo.x25519.jcaPrivate, listOf(kem.privateKey)); "SIN EXCEPCION"
            } catch (t: Throwable) {
                "${t.javaClass.name}: ${t.message?.take(70)}"
            }
            println("A2 campo=$nombre -> $r")
            // Desde la 2.3 (B-1): lo unico que sale de abrir es EnvelopeError.
            org.junit.Assert.assertTrue("campo=$nombre -> EnvelopeError", r.startsWith("es.secureaudit.p2pmsg.protocol.EnvelopeError"))
        }
    }

    /** Lo mismo con el sobre hibrido (version 4), que ademas desencapsula. */
    @Test
    fun campoDeOrdenPequenoEnElSobreHibrido() {
        val yo = IdentityKeyPair.generate()
        val kem = MlKem.generateKeyPair()
        val cuerpo = CryptoPrimitives.randomBytes(1121)
        val sobre = ByteBuffer.allocate(1 + 32 + MlKem.CIPHERTEXT_BYTES + 2 + 33 + cuerpo.size).apply {
            put(Envelope.VERSION_HIBRIDO)
            put(ByteArray(32))
            put(ByteArray(MlKem.CIPHERTEXT_BYTES))
            putShort(33)
            put(ByteArray(33))
            put(cuerpo)
        }.array()
        val r = try {
            Envelope.abrir(sobre, emptyList(), yo.x25519.jcaPrivate, listOf(kem.privateKey)); "SIN EXCEPCION"
        } catch (t: Throwable) { "${t.javaClass.name}: ${t.message?.take(70)}" }
        println("A2b sobre v4 con campo de ceros -> $r")
        org.junit.Assert.assertTrue(r.startsWith("es.secureaudit.p2pmsg.protocol.EnvelopeError"))
    }

    /** A3 — cuanto cuesta el bucle de candidatos de `Envelope.abrir`. */
    @Test
    fun costeDelBucleDeCandidatos() {
        val yo = IdentityKeyPair.generate()
        val kem = MlKem.generateKeyPair()
        val cuerpo = CryptoPrimitives.randomBytes(1121)
        // Un sobre que NO abre: recorre todos los candidatos y acaba en la identidad.
        val sobre = Envelope.seal(CryptoPrimitives.generateX25519().publicKey, "00".repeat(16), null, cuerpo)
        for (n in intArrayOf(0, 1, 12, 100)) {
            val candidatos = (1..n).map { i -> "%032x".format(i) to listOf(ByteArray(32) { i.toByte() }, ByteArray(32) { (i + 1).toByte() }) }
            repeat(200) { runCatching { Envelope.abrir(sobre, candidatos, yo.x25519.jcaPrivate, listOf(kem.privateKey)) } }
            val t0 = System.nanoTime()
            val vueltas = 2000
            repeat(vueltas) { runCatching { Envelope.abrir(sobre, candidatos, yo.x25519.jcaPrivate, listOf(kem.privateKey)) } }
            val us = (System.nanoTime() - t0) / 1000.0 / vueltas
            println("A3 contactos=$n (2 claves c/u) -> %.1f us por sobre fallido".format(us))
        }
    }

    /** A4 — el tamaño del hueco de relleno, para saber cuando NO cabe el remolque. */
    @Test
    fun huecoDeRellenoPorBucket() {
        for (b in Buckets.ORDER) {
            println("A4 bucket=$b capacidad=${Buckets.SIZES.getValue(b) - HEADER_SIZE}")
        }
        // Un texto que deja menos de 26 bytes libres: sin remolque, y por
        // tanto sin bit ABRO_SOBRES en ese paquete.
        val cabe = Buckets.TEXT - HEADER_SIZE
        println("A4 payload que deja 25 B libres en TEXT: ${cabe - 25} bytes de carga")
    }
}
