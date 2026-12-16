package es.secureaudit.p2pmsg.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Las reacciones viajan como un bit mas en [TextPayload]. Lo que estas pruebas
 * fijan no es el formato por el formato: es la **interoperabilidad**. Un
 * cliente 1.9.0 o 1.10.0 tiene que poder leer una reaccion sin romperse, y lo
 * que vea tiene que significar lo mismo (diseno-reacciones.md §3.1).
 */
class ReaccionPayloadTest {

    private val id = "0123456789abcdef0123456789abcdef"

    @Test
    fun `una reaccion va y vuelve entera`() {
        val bytes = TextPayload.encode("A", id, esReaccion = true)
        val c = TextPayload.decode(bytes)
        assertEquals("A", c.texto)
        assertEquals(id, c.respuestaA)
        assertTrue(c.esReaccion)
    }

    @Test
    fun `quitar una reaccion es texto vacio, no otra cosa`() {
        val c = TextPayload.decode(TextPayload.encode("", id, esReaccion = true))
        assertEquals("", c.texto)
        assertEquals(id, c.respuestaA)
        assertTrue(c.esReaccion)
    }

    @Test
    fun `una reaccion sin destino no es una reaccion`() {
        // Sin id al que apuntar el flag no se pone: una reaccion a nada no
        // significa nada y se trata como el texto que es.
        val c = TextPayload.decode(TextPayload.encode("A", null, esReaccion = true))
        assertFalse(c.esReaccion)
        assertEquals("A", c.texto)
    }

    @Test
    fun `un mensaje normal sigue sin ser reaccion`() {
        assertFalse(TextPayload.decode(TextPayload.encode("hola")).esReaccion)
        assertFalse(TextPayload.decode(TextPayload.encode("hola", id)).esReaccion)
    }

    @Test
    fun `una reaccion es una respuesta citada con el emoji y un bit mas`() {
        // Se imita un decode que lea version, flags de dos bytes y mire SOLO
        // el bit de respuesta: se lleva el resto como texto. Los bits que no
        // conoce los ignora, que es lo que deja sitio a los doce libres (§4.9).
        val emoji = "👍"
        val bytes = TextPayload.encode(emoji, id, esReaccion = true)
        val buf = java.nio.ByteBuffer.wrap(bytes)
        assertEquals(3.toByte(), buf.get())
        val flags = buf.short.toInt() and 0xFFFF
        assertTrue("el bit de respuesta tiene que estar puesto", flags and 0x01 != 0)
        assertTrue("y el de reaccion", flags and 0x02 != 0)
        val leido = ByteArray(16).also { buf.get(it) }.joinToString("") { "%02x".format(it) }
        val resto = ByteArray(buf.remaining()).also { buf.get(it) }
        assertEquals(id, leido)
        assertEquals(emoji, String(resto, Charsets.UTF_8))
    }

    @Test
    fun `la despedida de la migracion es exactamente el formato de la 1x`() {
        // Lo unico de la 1.x que la 2.0 sigue escribiendo (docs/diseno-firmas-
        // postcuanticas.md §6.1): version 1, un byte de flags a cero y el texto.
        val bytes = TextPayload.encodeDespedida1x("adiós")
        assertEquals(1.toByte(), bytes[0])
        assertEquals(0.toByte(), bytes[1])
        assertEquals("adiós", String(bytes, 2, bytes.size - 2, Charsets.UTF_8))
        // Y un decode de 2.0 NO lo interpreta como v3: para el es texto crudo,
        // que es lo maximo que puede pasar con un payload de otra version.
        val c = TextPayload.decode(bytes)
        assertFalse(c.esReaccion)
        assertTrue(c.respuestaA == null)
    }
}
