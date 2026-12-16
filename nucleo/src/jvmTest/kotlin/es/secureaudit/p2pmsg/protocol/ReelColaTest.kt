package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * La cola v3 del adjunto y el bit FLAG_REELS (2.9.0, docs/diseno-reels.md
 * §4.1 y §5.1): el bloque de 34 bytes va y vuelve, una cola v3 sin la
 * bandera es contenido, la ventana de lectura basta, y un adjunto normal
 * sale byte a byte como antes.
 */
class ReelColaTest {

    private fun bloque(indice: Int = 2) = ReelBloque(
        reelId = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) },
        indice = indice,
        publicadoEn = 1_780_000_000_000L,
        caducaEn = 1_780_000_000_000L + 24L * 3600 * 1000,
    )

    @Test
    fun elBloqueMide34BytesYVaYVuelve() {
        val b = bloque(7)
        val bytes = b.encode()
        assertEquals(ReelBloque.BYTES, bytes.size)
        assertEquals(b, ReelBloque.decode(bytes))
        assertNull("un bloque de otro tamaño no es un bloque", ReelBloque.decode(bytes.copyOf(33)))
        assertNull(ReelBloque.decode(bytes + 0))
    }

    @Test
    fun laColaV3VaYVuelveConPieYContenido() {
        val contenido = CryptoPrimitives.randomBytes(120_000)
        val b = bloque()
        val payload = AttachmentPayload.encode("reel-1.mp4", contenido, "en la playa", reel = b)
        val d = AttachmentPayload.decode(payload)
        assertEquals("reel-1.mp4", d.name)
        assertArrayEquals(contenido, d.content)
        assertEquals("en la playa", d.pie)
        assertEquals(b, d.reel)
        assertFalse(d.unaVez)
        // Sin pie tambien.
        val d2 = AttachmentPayload.decode(AttachmentPayload.encode("r.mp4", contenido, reel = b))
        assertEquals("", d2.pie)
        assertEquals(b, d2.reel)
    }

    @Test
    fun laVentanaDeLecturaBastaParaLaColaV3() {
        val contenido = CryptoPrimitives.randomBytes(900_000)
        val b = bloque(3)
        val pie = "x".repeat(AttachmentPayload.PIE_MAX_BYTES)
        val payload = AttachmentPayload.encode("r.mp4", contenido, pie, reel = b)
        val ventana = payload.copyOfRange(payload.size - AttachmentPayload.VENTANA_COLA, payload.size)
        val cola = AttachmentPayload.leerCola(ventana)
        assertEquals(b, cola.reel)
        assertEquals(pie, cola.pie)
        assertEquals(AttachmentPayload.cola(pie, reel = b).size, cola.bytes)
    }

    @Test
    fun unaV3SinLaBanderaOConBloqueRotoEsContenido() {
        val contenido = ByteArray(500) { it.toByte() }
        val buena = AttachmentPayload.encode("r.mp4", contenido, reel = bloque())
        // La bandera esta 7 bytes antes del final: flags(1) | "PCPIE"(5) | 0x03(1).
        val sinBandera = buena.copyOf().also { it[it.size - 7] = 0 }
        val d = AttachmentPayload.decode(sinBandera)
        assertNull("sin bandera no es una historia", d.reel)
        assertEquals("y todo lo que sigue al nombre es contenido", contenido.size + AttachmentPayload.cola(reel = bloque()).size, d.content.size)
    }

    @Test
    fun unAdjuntoNormalSaleComoAntes() {
        val contenido = CryptoPrimitives.randomBytes(3000)
        val sinPie = AttachmentPayload.encode("a.jpg", contenido)
        assertEquals("sin pie, sin cola", 2 + 5 + contenido.size, sinPie.size)
        val conPie = AttachmentPayload.encode("a.jpg", contenido, "pie")
        assertEquals(0x01.toByte(), conPie.last())
        val unaVez = AttachmentPayload.encode("a.jpg", contenido, "", unaVez = true)
        assertEquals(0x02.toByte(), unaVez.last())
        assertNull(AttachmentPayload.decode(conPie).reel)
        assertNull(AttachmentPayload.decode(unaVez).reel)
    }

    @Test
    fun elBitDeHistoriasSeAnunciaYSeLee() {
        val con = TextPayload.decode(TextPayload.encode("hola"))
        assertTrue("todo cliente desde la 2.9.0 lo anuncia", con.anunciaReels)
        assertEquals("hola", con.texto)
        val sin = TextPayload.decode(TextPayload.encode("hola", anunciaReels = false))
        assertFalse("un cliente anterior no lo pone", sin.anunciaReels)
        assertEquals("hola", sin.texto)
        // Una reaccion tambien lo lleva.
        val reaccion = TextPayload.decode(TextPayload.encode("👍", "a".repeat(32), esReaccion = true))
        assertTrue(reaccion.anunciaReels && reaccion.esReaccion)
    }
}
