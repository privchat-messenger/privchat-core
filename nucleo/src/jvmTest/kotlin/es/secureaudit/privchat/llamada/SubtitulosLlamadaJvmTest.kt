package es.secureaudit.privchat.llamada

import es.secureaudit.privchat.chat.MotorSubtitulos
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Los subtítulos de una llamada (docs/diseno-traduccion-chats.md §10 y §14.7): lo que suena, cortado en pausas, sale como línea; si no llega, se apaga. */
class SubtitulosLlamadaJvmTest {
    /** Reutiliza su búfer, como el del escritorio. Trama [0] = silencio digital, [1] = voz, [2] = pausa (voz muy baja). */
    private class Deco : DescodificadorVoz {
        private val pcm = ShortArray(320)
        var cerrado = false
        override fun descodificar(trama: ByteArray?): ShortArray {
            pcm.fill(when (trama?.get(0)?.toInt()) { 1 -> 8000; 2 -> 200; else -> 0 })
            return pcm
        }
        override fun cerrar() { cerrado = true }
    }

    private class Motor(val traduce: Boolean = false, val cuesta: (Int) -> Long = { 0 }) : MotorSubtitulos {
        val idiomas = ArrayList<String?>()
        val largos = ArrayList<Int>()
        var reloj: (() -> Unit)? = null
        var avanzar: (Long) -> Unit = {}
        override fun listo() = true
        override fun transcribir(pcm: FloatArray, idioma: String?): MotorSubtitulos.Texto? {
            idiomas.add(idioma)
            largos.add(pcm.size / 320)
            avanzar(cuesta(idiomas.size))
            return MotorSubtitulos.Texto("trozo ${idiomas.size}", "ru")
        }
        override fun traducir(texto: String, origen: String): String? = if (traduce) "traducido: $texto" else null
    }

    private fun esperar(que: () -> Boolean) {
        val fin = System.currentTimeMillis() + 5_000
        while (!que() && System.currentTimeMillis() < fin) Thread.sleep(10)
        assertTrue(que())
    }

    /** Mete [n] tramas como las mete el altavoz: una cada 20 ms del reloj de la prueba. */
    private fun sonar(s: SubtitulosLlamada, ahora: LongArray, n: Int, que: (Int) -> Int) {
        for (i in 0 until n) {
            ahora[0] += 20
            val q = que(i)
            s.sonada(if (q < 0) null else byteArrayOf(q.toByte()))
        }
    }

    @Test
    fun loQueSuenaSaleComoLineaCortadoEnLaPausaYCaduca() {
        val ahora = longArrayOf(1_000_000)
        val motor = Motor()
        var cambios = 0
        val deco = Deco()
        val s = SubtitulosLlamada(motor, deco, { ahora[0] }, { cambios++ })
        assertNull(s.linea(ahora[0]))
        // 5 s de voz con una pausa entre las tramas 200 y 214.
        sonar(s, ahora, 250) { if (it in 200..214) 2 else 1 }
        esperar { s.linea(ahora[0]) != null }
        val l = s.linea(ahora[0])!!
        assertEquals("trozo 1", l.texto)
        assertNull(l.original)
        assertTrue("cortó en la pausa: ${motor.largos[0]} tramas", motor.largos[0] in 201..214)
        // Cortó al oír la pausa (trama 210), sin esperar a las 250: el retraso va del principio del trozo a cuando salió.
        assertTrue("retraso ${l.retrasoMs} ms", l.retrasoMs in 4_200L..5_000L)
        assertEquals(1, cambios)
        assertNotNull(s.linea(ahora[0] + SubtitulosLlamada.DURA_MS - 1))
        assertNull("caduca sola", s.linea(ahora[0] + SubtitulosLlamada.DURA_MS))
        // El idioma se detecta una vez.
        sonar(s, ahora, 250) { 1 }
        esperar { motor.idiomas.size == 2 }
        assertNull(motor.idiomas[0])
        assertEquals("ru", motor.idiomas[1])
        s.cerrar()
        assertTrue(deco.cerrado)
    }

    @Test
    fun elSilencioYLasPerdidasNoLleganAlMotor() {
        val ahora = longArrayOf(0)
        val motor = Motor()
        val s = SubtitulosLlamada(motor, Deco(), { ahora[0] }, {})
        sonar(s, ahora, 500) { if (it % 2 == 0) 0 else -1 }
        esperar { s.trozos >= 1 }
        Thread.sleep(100)
        assertEquals(0, motor.idiomas.size)
        assertEquals(s.trozos, s.vacios)
        assertNull(s.linea(ahora[0]))
        s.cerrar()
    }

    @Test
    fun conTraduccionSeEnsenaLaTraduccion() {
        val ahora = longArrayOf(0)
        val s = SubtitulosLlamada(Motor(traduce = true), Deco(), { ahora[0] }, {})
        sonar(s, ahora, 250) { 1 }
        esperar { s.linea(ahora[0]) != null }
        assertEquals("traducido: trozo 1", s.linea(ahora[0])!!.texto)
        assertEquals("trozo 1", s.linea(ahora[0])!!.original)
        s.cerrar()
    }

    /** La carga del modelo (el primer trozo, lento) no apaga nada; un motor que nunca llega, sí, y lo dice una vez. */
    @Test
    fun laCargaNoCuentaYSiNoLlegaSeApaga() {
        val ahora = longArrayOf(0)
        var lento = false
        val motor = Motor(cuesta = { n -> if (n == 1 || lento) 8_000 else 0 })
        motor.avanzar = { ahora[0] += it }
        var cambios = 0
        // Trozos de unos 2 s (corte casi al final) y vueltas de 100 tramas: lo que espera cada trozo queda muy por debajo del tope.
        val s = SubtitulosLlamada(motor, Deco(), { ahora[0] }, { cambios++ }, minTramas = 90, maxTramas = 100)
        fun vuelta() {
            val antes = s.trozos
            sonar(s, ahora, 100) { 1 }
            esperar { s.trozos > antes }
            Thread.sleep(60)
        }
        vuelta()
        esperar { motor.idiomas.size == 1 && s.linea(ahora[0]) != null }
        assertFalse(s.atrasado)
        vuelta()
        esperar { motor.idiomas.size == 2 }
        assertFalse("un trozo tarde por la carga y otro a tiempo: nada", s.atrasado)
        lento = true
        var vueltas = 0
        while (!s.atrasado && vueltas++ < 10) vuelta()
        assertTrue(s.atrasado)
        assertNull(s.linea(ahora[0]))
        val antes = motor.idiomas.size
        sonar(s, ahora, 500) { 1 }
        Thread.sleep(100)
        assertEquals("apagado, ya no transcribe", antes, motor.idiomas.size)
        s.cerrar()
    }
}
