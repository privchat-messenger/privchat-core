package es.secureaudit.p2pmsg.audio

import es.secureaudit.p2pmsg.protocol.VozMalla
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import kotlin.math.sin

/**
 * El módulo nativo Codec2 (`privchat_codec2`) a través de la frontera JNI de
 * Kotlin ([Codec2Nativo]). Si la biblioteca no está compilada en esta máquina
 * la prueba se omite (no es un fallo): se construye con
 * `cargo build --release` en `codec2-jni/`.
 */
class Codec2NativoJvmTest {

    private fun cargarBiblioteca(): Boolean {
        if (Codec2Nativo.disponible) return true
        // La .dll/.so recién compilada del módulo, junto al árbol.
        val so = System.getProperty("os.name").lowercase()
        val nombre = when {
            so.startsWith("windows") -> "privchat_codec2.dll"
            so.contains("mac") -> "libprivchat_codec2.dylib"
            else -> "libprivchat_codec2.so"
        }
        for (base in listOf("codec2-jni/target/release", "../codec2-jni/target/release")) {
            val f = File(base, nombre)
            if (f.isFile) {
                Codec2Nativo.ruta = f.absolutePath
                if (Codec2Nativo.cargar()) return true
            }
        }
        return false
    }

    /** 16 kHz mono LE, [segundos] de un tono suave. */
    private fun pcmTono(segundos: Double): ByteArray {
        val n = (16_000 * segundos).toInt()
        val b = ByteArray(n * 2)
        for (i in 0 until n) {
            val v = (sin(i * 0.06) * 8_000).toInt().toShort()
            b[2 * i] = (v.toInt() and 0xFF).toByte()
            b[2 * i + 1] = (v.toInt() shr 8).toByte()
        }
        return b
    }

    @Test
    fun ida_y_vuelta_por_la_biblioteca_nativa() {
        assumeTrue("codec2 nativo no compilado en esta máquina", cargarBiblioteca())
        val pcm = pcmTono(2.0) // 2 s
        val tramas = Codec2Nativo.codificar(pcm, VozMalla.MODO_1300)!!
        // 2 s a 8 kHz = 16000 muestras / 320 por trama (40 ms) = 50 tramas * 7 B.
        assertEquals("2 s @ 1300 = 50 tramas de 7 B", 50 * 7, tramas.size)
        assertEquals(2_000, Codec2Nativo.duracionMs(tramas.size, VozMalla.MODO_1300).toLong().toInt())
        val pcm2 = Codec2Nativo.descodificar(tramas, VozMalla.MODO_1300)!!
        // Vuelve a 16 kHz: mismo orden de muestras (± una trama).
        assertTrue("el PCM descodificado tiene tamaño coherente: ${pcm2.size}", pcm2.size in (pcm.size - 320 * 2 * 2)..(pcm.size + 320 * 2 * 2))
    }

    @Test
    fun una_nota_de_voz_completa_cabe_compacta() {
        assumeTrue("codec2 nativo no compilado", cargarBiblioteca())
        // 10 s de voz: codificar, armar el PCV2 y comprobar que es pequeño.
        val tramas = Codec2Nativo.codificar(pcmTono(10.0), VozMalla.MODO_1300)!!
        assertEquals("10 s = 250 tramas de 7 B = 1750 B", 1750, tramas.size)
        val cuerpo = VozMalla.encode(VozMalla.MODO_1300, 10_000, tramas)
        assertTrue("el cuerpo PCV2 de 10 s es < 2 KB: ${cuerpo.size}", cuerpo.size < 2_000)
        val nota = VozMalla.decode(cuerpo)!!
        assertEquals(10_000, nota.duracionMs)
        val reproducido = Codec2Nativo.descodificar(nota.tramas, nota.modo)!!
        assertTrue("se reproduce ~10 s de PCM", reproducido.size > 16_000 * 2 * 9)
    }
}
