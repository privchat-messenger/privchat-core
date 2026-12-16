package es.secureaudit.p2pmsg.comun

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import javax.imageio.ImageIO

/** O99 (14-11): el limpiador de GIF y WebP animados deja solo lo que se pinta. */
class ImagenAnimadaTest {

    private fun gif(conBasura: Boolean): ByteArray {
        val o = ByteArrayOutputStream()
        o.write("GIF89a".toByteArray())
        o.write(byteArrayOf(2, 0, 2, 0, 0x80.toByte(), 0, 0)) // 2×2, paleta global de 2 colores
        o.write(byteArrayOf(0, 0, 0, -1, -1, -1)) // negro y blanco
        // Bucle infinito (se queda).
        o.write(byteArrayOf(0x21, 0xFF.toByte(), 11)); o.write("NETSCAPE2.0".toByteArray()); o.write(byteArrayOf(3, 1, 0, 0, 0))
        if (conBasura) {
            o.write(byteArrayOf(0x21, 0xFE.toByte(), 9)); o.write("GPS 40.41".toByteArray()); o.write(0) // comentario
            o.write(byteArrayOf(0x21, 0xFF.toByte(), 11)); o.write("XMP DataXMP".toByteArray()); o.write(byteArrayOf(4)); o.write("yo!!".toByteArray()); o.write(0)
        }
        repeat(2) { k ->
            o.write(byteArrayOf(0x21, 0xF9.toByte(), 4, 0, 10, 0, 0, 0)) // 100 ms
            o.write(byteArrayOf(0x2C, 0, 0, 0, 0, 2, 0, 2, 0, 0)) // imagen 2×2 sin paleta local
            // LZW mínimo 2; datos de un 2×2 de un color (código de limpieza, 4 píxeles, fin).
            o.write(byteArrayOf(2, 2, if (k == 0) 0x44 else 0x4C, 0x01, 0))
        }
        o.write(0x3B)
        return o.toByteArray()
    }

    @Test
    fun `un GIF animado pierde comentarios y XMP y sigue animado`() {
        val sucio = gif(conBasura = true)
        assertTrue(ImagenAnimada.esGif(sucio))
        assertTrue(ImagenAnimada.esAnimada(sucio))
        val (formato, limpio) = ImagenAnimada.limpiar(sucio)!!
        assertEquals(ImagenAnimada.Formato.GIF, formato)
        val texto = String(limpio, Charsets.ISO_8859_1)
        assertFalse(texto.contains("GPS"))
        assertFalse(texto.contains("XMP"))
        assertTrue(texto.contains("NETSCAPE2.0"))
        // Sin basura, el limpio es idéntico byte a byte al original sin ella.
        assertArrayEquals(gif(conBasura = false), limpio)
        // Y Java lo sigue leyendo: dos fotogramas.
        val lector = ImageIO.getImageReadersByFormatName("gif").next()
        lector.input = ImageIO.createImageInputStream(ByteArrayInputStream(limpio))
        assertEquals(2, lector.getNumImages(true))
    }

    @Test
    fun `un GIF roto no sale`() {
        val g = gif(conBasura = true)
        assertNull(ImagenAnimada.limpiar(g.copyOf(g.size - 8)))
        assertNull(ImagenAnimada.limpiar("GIF89a".toByteArray()))
        assertNull(ImagenAnimada.limpiar(ByteArray(10)))
    }

    @Test
    fun `un GIF de un fotograma no es animado pero se limpia`() {
        val o = ByteArrayOutputStream()
        ImageIO.write(java.awt.image.BufferedImage(4, 4, java.awt.image.BufferedImage.TYPE_BYTE_INDEXED), "gif", o)
        val g = o.toByteArray()
        assertFalse(ImagenAnimada.esAnimada(g))
        assertNotNull(ImagenAnimada.limpiar(g))
    }

    private fun trozo(nombre: String, datos: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(nombre.toByteArray())
        val n = datos.size
        o.write(byteArrayOf(n.toByte(), (n shr 8).toByte(), (n shr 16).toByte(), (n shr 24).toByte()))
        o.write(datos)
        if (n % 2 == 1) o.write(0)
        return o.toByteArray()
    }

    private fun webp(vararg trozos: ByteArray): ByteArray {
        val cuerpo = trozos.fold(ByteArray(0)) { a, b -> a + b }
        val n = cuerpo.size + 4
        return "RIFF".toByteArray() + byteArrayOf(n.toByte(), (n shr 8).toByte(), (n shr 16).toByte(), (n shr 24).toByte()) + "WEBP".toByteArray() + cuerpo
    }

    @Test
    fun `un WebP animado pierde EXIF XMP e ICC y sus banderas`() {
        // VP8X con banderas ICC|ALPHA|EXIF|XMP|ANIM = 0x20|0x10|0x08|0x04|0x02.
        val vp8x = trozo("VP8X", byteArrayOf(0x3E, 0, 0, 0, 1, 0, 0, 1, 0, 0))
        val sucio = webp(vp8x, trozo("ICCP", ByteArray(5) { 7 }), trozo("ANIM", ByteArray(6)), trozo("ANMF", ByteArray(20) { 1 }),
            trozo("EXIF", "GPS 40.41".toByteArray()), trozo("XMP ", "yo".toByteArray()), trozo("RARO", ByteArray(3)))
        assertTrue(ImagenAnimada.esWebp(sucio))
        assertTrue(ImagenAnimada.esAnimada(sucio))
        val (formato, limpio) = ImagenAnimada.limpiar(sucio)!!
        assertEquals(ImagenAnimada.Formato.WEBP, formato)
        val texto = String(limpio, Charsets.ISO_8859_1)
        for (fuera in listOf("GPS", "EXIF", "XMP", "ICCP", "RARO")) assertFalse(fuera, texto.contains(fuera))
        // Banderas: quedan ALPHA y ANIM (0x12).
        assertEquals(0x12, limpio[20].toInt() and 0xFF)
        // El tamaño RIFF cuadra con el fichero.
        val n = (limpio[4].toInt() and 0xFF) or ((limpio[5].toInt() and 0xFF) shl 8)
        assertEquals(limpio.size - 8, n)
        assertArrayEquals(webp(trozo("VP8X", byteArrayOf(0x12, 0, 0, 0, 1, 0, 0, 1, 0, 0)), trozo("ANIM", ByteArray(6)), trozo("ANMF", ByteArray(20) { 1 })), limpio)
    }

    @Test
    fun `lo que no es GIF ni WebP no se limpia ni es animado`() {
        val png = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 13, 10, 26, 10)
        assertNull(ImagenAnimada.limpiar(png))
        assertFalse(ImagenAnimada.esAnimada(png))
        assertNull(ImagenAnimada.limpiar(ByteArray(ImagenAnimada.MAX_BYTES + 1)))
    }

    @Test
    fun `pegatina por el nombre`() {
        assertTrue(ImagenAnimada.esPegatina("pegatina-123.png"))
        assertFalse(ImagenAnimada.esPegatina("foto-pegatina-123.png"))
    }
}
