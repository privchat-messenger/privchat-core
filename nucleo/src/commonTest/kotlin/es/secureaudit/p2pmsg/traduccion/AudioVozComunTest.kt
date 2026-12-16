package es.secureaudit.p2pmsg.traduccion

import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Lo común de llevar una nota a Whisper (docs/diseno-traduccion-chats.md §9.1). */
class AudioVozComunTest {

    /** Una página Ogg con estos paquetes enteros (sin CRC: aquí no se comprueba). */
    private fun pagina(vararg paquetes: ByteArray): ByteArray {
        val tabla = ArrayList<Byte>()
        for (p in paquetes) {
            var queda = p.size
            while (queda >= 255) { tabla.add(255.toByte()); queda -= 255 }
            tabla.add(queda.toByte())
        }
        val cabecera = ByteArray(27)
        "OggS".encodeToByteArray().copyInto(cabecera)
        cabecera[26] = tabla.size.toByte()
        return cabecera + tabla.toByteArray() + paquetes.fold(ByteArray(0)) { a, b -> a + b }
    }

    private fun opusHead(canales: Int, preSkip: Int): ByteArray {
        val b = ByteArray(19)
        "OpusHead".encodeToByteArray().copyInto(b)
        b[8] = 1
        b[9] = canales.toByte()
        b[10] = (preSkip and 0xff).toByte()
        b[11] = (preSkip shr 8).toByte()
        return b
    }

    @Test fun paquetesDeVariasPaginas() {
        val largo = ByteArray(600) { it.toByte() }   // ocupa tres segmentos: 255 + 255 + 90
        val exacto = ByteArray(255) { 9 }            // 255 + un segmento de 0
        val ogg = pagina(opusHead(1, 312)) + pagina("OpusTags".encodeToByteArray()) + pagina(largo, exacto) + pagina(byteArrayOf(1, 2, 3))
        val p = assertNotNull(AudioVoz.paquetesOgg(ogg))
        assertEquals(5, p.size)
        assertContentEquals(largo, p[2])
        assertContentEquals(exacto, p[3])
        assertContentEquals(byteArrayOf(1, 2, 3), p[4])
        assertEquals(1 to 312, AudioVoz.cabeceraOpus(p[0]))
    }

    @Test fun loQueNoEsOggNoSeLee() {
        assertNull(AudioVoz.paquetesOgg(ByteArray(0)))
        assertNull(AudioVoz.paquetesOgg(ByteArray(100) { 1 }))
        // Cortado a media página.
        val ogg = pagina(opusHead(1, 0)) + pagina(ByteArray(40))
        assertNull(AudioVoz.paquetesOgg(ogg.copyOf(ogg.size - 10)))
        // Un solo paquete no es una nota.
        assertNull(AudioVoz.paquetesOgg(pagina(opusHead(1, 0))))
        assertNull(AudioVoz.cabeceraOpus("OpusTags".encodeToByteArray() + ByteArray(20)))
        assertNull(AudioVoz.cabeceraOpus(opusHead(3, 0)))
    }

    @Test fun de48kA16k() {
        // Un segundo de continua a media escala, en estéreo: sale un tercio de las muestras y la misma altura.
        val n = 48_000
        val b = ByteArray(n * 2 * 2)
        for (i in 0 until n * 2) { b[2 * i] = 0; b[2 * i + 1] = 0x40 }
        val f = AudioVoz.de48kLe(b, 2)
        assertEquals(16_000, f.size)
        assertTrue(abs(f[8_000] - 0.5f) < 0.01f, "continua: ${f[8_000]}")
        // 12 kHz queda por encima del corte: sale casi nada.
        val tono = ByteArray(n * 2)
        for (i in 0 until n) {
            val v = (kotlin.math.sin(2 * kotlin.math.PI * 12_000 * i / 48_000.0) * 16_000).toInt()
            tono[2 * i] = (v and 0xff).toByte(); tono[2 * i + 1] = (v shr 8).toByte()
        }
        val g = AudioVoz.de48kLe(tono, 1)
        assertTrue(g.drop(100).take(15_000).maxOf { abs(it) } < 0.01f)
    }

    @Test fun cortosYPcm16() {
        assertContentEquals(floatArrayOf(0.5f, -1f), AudioVoz.deCortos(shortArrayOf(0, 16384, -32768, 5), 1, 3))
        assertContentEquals(floatArrayOf(0.5f, -1f), AudioVoz.dePcm16Le(byteArrayOf(0, 0x40, 0, 0x80.toByte())))
    }
}
