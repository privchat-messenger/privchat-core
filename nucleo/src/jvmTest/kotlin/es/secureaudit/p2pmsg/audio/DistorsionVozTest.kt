package es.secureaudit.p2pmsg.audio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.log10
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * El filtro de voz distorsionada (docs/diseno-panico-y-voz.md §4, pruebas de
 * §11) sobre un PCM sintetico: dos decenas de armonicos de 140 Hz con una
 * resonancia a 2 400 Hz, que es una «voz» con f0 medible y un formante.
 */
class DistorsionVozTest {

    private val tasa = DistorsionVoz.TASA

    /** Una «voz» sintetica de [segundos]: armonicos de [f0] con una resonancia a 2 400 Hz. */
    private fun vozSintetica(segundos: Double, f0: Double = 140.0): ByteArray {
        val n = (segundos * tasa).toInt()
        val pcm = ByteArray(n * 2)
        val armonicos = 20
        val amplitudes = DoubleArray(armonicos + 1) { h ->
            if (h == 0) 0.0 else (1.0 / h) * (1.0 + 3.0 * exp(-((f0 * h - 2400.0) / 300.0).let { it * it }))
        }
        val norma = amplitudes.sum()
        for (i in 0 until n) {
            val t = i.toDouble() / tasa
            var v = 0.0
            for (h in 1..armonicos) v += amplitudes[h] * sin(2 * PI * f0 * h * t)
            val s = (v / norma * 0.45 * 32767).toInt().coerceIn(-32768, 32767)
            pcm[2 * i] = (s and 0xFF).toByte()
            pcm[2 * i + 1] = ((s shr 8) and 0xFF).toByte()
        }
        return pcm
    }

    private fun muestras(pcm: ByteArray): DoubleArray =
        DoubleArray(pcm.size / 2) { i -> ((pcm[2 * i].toInt() and 0xFF) or (pcm[2 * i + 1].toInt() shl 8)).toShort() / 32768.0 }

    private fun rms(x: DoubleArray): Double = sqrt(x.sumOf { it * it } / x.size)

    /** f0 por autocorrelacion normalizada en el tramo central, entre 60 y 400 Hz. */
    private fun f0(x: DoubleArray): Double {
        val ventana = 4096
        val desde = (x.size - ventana) / 2
        val lagMin = tasa / 400
        val lagMax = tasa / 60
        var mejor = 0.0
        var mejorLag = lagMin
        var energia = 0.0
        for (i in 0 until ventana) energia += x[desde + i] * x[desde + i]
        for (lag in lagMin..lagMax) {
            var acc = 0.0
            for (i in 0 until ventana - lag) acc += x[desde + i] * x[desde + i + lag]
            val r = acc / energia
            if (r > mejor) {
                mejor = r
                mejorLag = lag
            }
        }
        return tasa.toDouble() / mejorLag
    }

    @Test
    fun elTonoBajaLoPedidoYLaDuracionYLaEnergiaSeConservan() {
        val entrada = vozSintetica(3.0)
        val filtro = DistorsionVoz.con(semitonos = -7.0, factorFormantes = 0.88)
        val salida = filtro.procesar(entrada)

        assertEquals("misma duracion", entrada.size, salida.size)
        val xIn = muestras(entrada)
        val xOut = muestras(salida)
        val esperada = 140.0 * filtro.factorTono
        val medida = f0(xOut)
        assertTrue("f0 $medida Hz, esperada $esperada", abs(medida - esperada) / esperada < 0.04)
        val dB = 20 * log10(rms(xOut) / rms(xIn))
        assertTrue("energia $dB dB", abs(dB) < 1.0)
        assertTrue("sin recortes", xOut.none { abs(it) >= 32767.0 / 32768.0 })
    }

    @Test
    fun elTonoSubeLoPedido() {
        val entrada = vozSintetica(3.0)
        val filtro = DistorsionVoz.con(semitonos = 6.0, factorFormantes = 1.12)
        val salida = filtro.procesar(entrada)
        val esperada = 140.0 * filtro.factorTono
        val medida = f0(muestras(salida))
        assertTrue("f0 $medida Hz, esperada $esperada", abs(medida - esperada) / esperada < 0.04)
        assertEquals(entrada.size, salida.size)
    }

    @Test
    fun elFlujoPorTrozosDaLosMismosBytesQueLaPasadaEntera() {
        val entrada = vozSintetica(2.0)
        val entera = DistorsionVoz.con(-5.5, 0.9).procesar(entrada)
        val filtro = DistorsionVoz.con(-5.5, 0.9)
        val trozos = java.io.ByteArrayOutputStream()
        var i = 0
        // 320 muestras = 640 bytes: la trama de 20 ms del micro.
        while (i < entrada.size) {
            val n = minOf(640, entrada.size - i)
            trozos.write(filtro.empujar(entrada, i, n))
            i += n
        }
        trozos.write(filtro.terminar())
        val porTrozos = trozos.toByteArray()
        assertEquals(entera.size, porTrozos.size)
        val a = muestras(entera)
        val b = muestras(porTrozos)
        for (k in a.indices) {
            assertTrue("muestra $k difiere en mas de 1 LSB", abs(a[k] - b[k]) <= 1.0 / 32768.0 + 1e-12)
        }
    }

    @Test
    fun elRetardoEsFijoYLaSalidaNoSeAdelanta() {
        val entrada = vozSintetica(1.0)
        val filtro = DistorsionVoz.con(-6.0, 0.9)
        // Con 20 ms no sale nada todavia (el retardo son 48 ms)...
        assertEquals(0, filtro.empujar(entrada, 0, 640).size)
        // ...y tras terminar, la cuenta cuadra exactamente.
        val resto = filtro.empujar(entrada, 640, entrada.size - 640)
        val fin = filtro.terminar()
        assertEquals(entrada.size, resto.size + fin.size)
    }

    @Test
    fun dosNotasSeguidasLlevanFactoresDistintosYDentroDeLosRangos() {
        val a = DistorsionVoz.alAzar()
        val b = DistorsionVoz.alAzar()
        assertTrue(a.semitonos != b.semitonos || a.factorFormantes != b.factorFormantes)
        repeat(50) {
            val f = DistorsionVoz.alAzar()
            val abajo = f.semitonos < 0
            if (abajo) {
                assertTrue(f.semitonos in DistorsionVoz.ABAJO_SEMITONOS_MIN..DistorsionVoz.ABAJO_SEMITONOS_MAX)
                assertTrue(f.factorFormantes in DistorsionVoz.ABAJO_FORMANTES_MIN..DistorsionVoz.ABAJO_FORMANTES_MAX)
            } else {
                assertTrue(f.semitonos in DistorsionVoz.ARRIBA_SEMITONOS_MIN..DistorsionVoz.ARRIBA_SEMITONOS_MAX)
                assertTrue(f.factorFormantes in DistorsionVoz.ARRIBA_FORMANTES_MIN..DistorsionVoz.ARRIBA_FORMANTES_MAX)
            }
        }
    }

    @Test
    fun diezSegundosCuestanMenosDe400MsEnLaJvm() {
        val entrada = vozSintetica(10.0)
        // Una pasada de calentamiento para el JIT, como hara la app con la primera nota.
        DistorsionVoz.con(-6.0, 0.9).procesar(entrada)
        val comienzo = System.nanoTime()
        DistorsionVoz.con(-6.0, 0.9).procesar(entrada)
        val ms = (System.nanoTime() - comienzo) / 1_000_000
        println("DistorsionVoz: 160 000 muestras en $ms ms")
        assertTrue("$ms ms", ms < 400)
    }

    @Test
    fun laFftIdaYVueltaEsLaIdentidad() {
        val n = DistorsionVoz.N
        val re = DoubleArray(n) { sin(it * 0.37) + 0.1 * it / n }
        val im = DoubleArray(n)
        val copia = re.copyOf()
        DistorsionVoz.fft(re, im, inversa = false)
        DistorsionVoz.fft(re, im, inversa = true)
        for (i in 0 until n) assertEquals(copia[i], re[i], 1e-9)
    }

    /**
     * Sobre la voz real de la medicion del 14-10 (docs/mediciones/voz-tor-2026-10),
     * si el arbol esta a mano: la f0 mediana baja en la proporcion pedida.
     */
    @Test
    fun sobreLaVozRealDeLaMedicionLaF0BajaLoPedido() {
        val clip = listOf("../docs/mediciones/voz-tor-2026-10/clip-opus-12kbps.wav", "docs/mediciones/voz-tor-2026-10/clip-opus-12kbps.wav")
            .map { File(it) }.firstOrNull { it.exists() }
        assumeTrue("clip de la medicion no disponible", clip != null)
        val wav = clip!!.readBytes()
        val pcm = wav.copyOfRange(44, wav.size - (wav.size - 44) % 2)
        val filtro = DistorsionVoz.con(-7.0, 0.88)
        val comienzo = System.nanoTime()
        val salida = filtro.procesar(pcm)
        println("DistorsionVoz: voz real de ${pcm.size / 2 / tasa} s en ${(System.nanoTime() - comienzo) / 1_000_000} ms")
        assertEquals(pcm.size, salida.size)
        // Mediana de f0 por tramos de 4 096 muestras con voz (energia por encima del ruido).
        fun medianaF0(x: DoubleArray): Double {
            val valores = ArrayList<Double>()
            var i = 0
            while (i + 4096 <= x.size) {
                val tramo = x.copyOfRange(i, i + 4096)
                if (rms(tramo) > 0.02) valores.add(f0(tramo))
                i += 4096
            }
            return valores.sorted()[valores.size / 2]
        }
        val antes = medianaF0(muestras(pcm))
        val despues = medianaF0(muestras(salida))
        val cociente = despues / antes
        println("DistorsionVoz: f0 mediana $antes -> $despues Hz (x$cociente, pedido x${filtro.factorTono})")
        assertTrue("cociente $cociente", abs(cociente - filtro.factorTono) / filtro.factorTono < 0.08)
    }
}
