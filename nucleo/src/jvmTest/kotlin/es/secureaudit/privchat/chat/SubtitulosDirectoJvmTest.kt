package es.secureaudit.privchat.chat

import es.secureaudit.privchat.llamada.DescodificadorVoz
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Los subtítulos del directo (docs/diseno-traduccion-chats.md §10 y §14.5): el corte en pausas y el paso con lo que suena. */
class SubtitulosDirectoJvmTest {
    private fun voz() = ShortArray(320) { 8000 }
    private fun silencio() = ShortArray(320)

    @Test
    fun cortaEnLaPausaYNoEnElTope() {
        val c = CortePausas()
        var t: CortePausas.Trozo? = null
        for (n in 0L until 300L) {
            assertNull("no corta antes de llenar la ventana", t)
            t = c.meter(n, if (n in 200L..214L) silencio() else voz())
        }
        val trozo = t!!
        assertEquals(0L, trozo.desde)
        assertTrue("corta dentro de la pausa (200–214), no en ${trozo.hasta}", trozo.hasta in 201L..214L)
        assertEquals((trozo.hasta * 320).toInt(), trozo.pcm.size)
        // Lo que sobra sigue contando desde el corte.
        var otro: CortePausas.Trozo? = null
        var n = 300L
        while (otro == null) otro = c.meter(n++, voz())
        assertEquals(trozo.hasta, otro.desde)
    }

    @Test
    fun sinPausaCortaEntreElMinimoYElMaximo() {
        val c = CortePausas()
        var t: CortePausas.Trozo? = null
        for (n in 0L until 300L) t = c.meter(n, voz())
        assertTrue(t!!.hasta in CortePausas.MIN_TRAMAS.toLong()..CortePausas.MAX_TRAMAS.toLong())
    }

    @Test
    fun elRestoSaleAlAcabarYLoMuyCortoNo() {
        val c = CortePausas()
        for (n in 0L until 10L) c.meter(n, voz())
        assertNull(c.resto())
        for (n in 0L until 60L) c.meter(100 + n, voz())
        val r = c.resto()!!
        assertEquals(100L, r.desde)
        assertEquals(160L, r.hasta)
    }

    private class Motor(val traduce: Boolean = false) : MotorSubtitulos {
        val idiomasPedidos = ArrayList<String?>()
        override fun listo() = true
        override fun transcribir(pcm: FloatArray, idioma: String?): MotorSubtitulos.Texto? {
            idiomasPedidos.add(idioma)
            return MotorSubtitulos.Texto("trozo de ${pcm.size / 320} tramas", "ru")
        }
        override fun traducir(texto: String, origen: String): String? = if (traduce) "traducido: $texto" else null
    }

    private class Deco : DescodificadorVoz {
        var cerrado = false
        override fun descodificar(trama: ByteArray?): ShortArray = ShortArray(320) { if (trama != null && trama[0].toInt() == 0) 0 else 8000 }
        override fun cerrar() { cerrado = true }
    }

    private fun esperar(que: () -> Boolean) {
        val fin = System.currentTimeMillis() + 5_000
        while (!que() && System.currentTimeMillis() < fin) Thread.sleep(10)
        assertTrue(que())
    }

    private fun tramas(n: Int, pausaEn: IntRange? = null) = List(n) { i -> byteArrayOf(if (pausaEn != null && i in pausaEn) 0 else 1) }

    @Test
    fun laLineaSaleCuandoSuenaSuPrincipioYSeVaDespues() {
        var sonadas = 0L
        val motor = Motor()
        val deco = Deco()
        val s = SubtitulosDirecto(motor, deco, { sonadas }, {})
        s.meter(0, tramas(300, 200..214), System::currentTimeMillis)
        s.meter(300, tramas(300, 150..160), System::currentTimeMillis)
        esperar { s.para(0) != null }
        val primera = s.para(0)!!
        assertEquals(0L, primera.desde)
        assertNull("sin traducir no hay original aparte", primera.original)
        esperar { s.para(primera.hasta) !== primera && s.para(primera.hasta) != null }
        val segunda = s.para(primera.hasta)!!
        assertEquals(primera.hasta, segunda.desde)
        assertNull("pasada la gracia sin otra línea, nada", s.para(segunda.hasta + SubtitulosDirecto.GRACIA))
        // El idioma se detecta una vez y se mantiene.
        assertNull(motor.idiomasPedidos.first())
        assertEquals("ru", motor.idiomasPedidos[1])
        s.cerrar()
        assertTrue(deco.cerrado)
    }

    @Test
    fun conTraduccionSeEnsenaLaTraduccionYSeGuardaElOriginal() {
        val s = SubtitulosDirecto(Motor(traduce = true), Deco(), { 0L }, {})
        s.meter(0, tramas(300), System::currentTimeMillis)
        esperar { s.para(0) != null }
        val l = s.para(0)!!
        assertTrue(l.texto.startsWith("traducido: "))
        assertNotNull(l.original)
        s.cerrar()
    }

    @Test
    fun siLlegaTardeTresVecesSeApaga() {
        var avisos = 0
        val s = SubtitulosDirecto(Motor(), Deco(), { 1_000_000L }, { avisos++ })
        for (k in 0 until 4) s.meter(k * 300L, tramas(300), System::currentTimeMillis)
        esperar { s.atrasado }
        assertEquals(SubtitulosDirecto.TARDE_SEGUIDOS, s.saltados)
        assertEquals(1, avisos)
        assertNull(s.para(1_000_000L))
        assertFalse("apagado, ya no acepta más", run { s.meter(2_000, tramas(300), System::currentTimeMillis); s.para(2_000) != null })
        s.cerrar()
    }

    @Test
    fun unSaltoCierraLoQueHabiaAMedias() {
        val s = SubtitulosDirecto(Motor(), Deco(), { 0L }, {})
        s.meter(0, tramas(100), System::currentTimeMillis)
        s.meter(5_000, tramas(100), System::currentTimeMillis)
        esperar { s.para(0) != null }
        assertEquals(100L, s.para(0)!!.hasta)
        s.acabar(System::currentTimeMillis)
        esperar { s.para(5_000) != null && s.para(5_000)!!.desde == 5_000L }
        s.cerrar()
    }

    /** El descodificador del escritorio devuelve siempre su mismo búfer: lo que llega al motor tiene que ser cada trama, no la última repetida. */
    @Test
    fun unDescodificadorQueReutilizaSuBuferNoEstropeaElTrozo() {
        val deco = object : DescodificadorVoz {
            private val pcm = ShortArray(320)
            override fun descodificar(trama: ByteArray?): ShortArray {
                pcm.fill((trama!![0].toInt() * 100).toShort())
                return pcm
            }
        }
        var visto: FloatArray? = null
        val motor = object : MotorSubtitulos {
            override fun listo() = true
            override fun transcribir(pcm: FloatArray, idioma: String?): MotorSubtitulos.Texto? {
                if (visto == null) visto = pcm
                return MotorSubtitulos.Texto("x", "en")
            }
            override fun traducir(texto: String, origen: String): String? = null
        }
        val s = SubtitulosDirecto(motor, deco, { 0L }, {})
        s.meter(0, List(300) { byteArrayOf((it % 100 + 1).toByte()) }, { 0L })
        val fin = System.currentTimeMillis() + 5000
        while (visto == null && System.currentTimeMillis() < fin) Thread.sleep(20)
        s.cerrar()
        val pcm = visto!!
        assertEquals("la primera trama es la primera", 100 / 32768f, pcm[0], 1e-6f)
        assertEquals("y la cuadragésima, la suya", 4000 / 32768f, pcm[39 * 320], 1e-6f)
    }

    /** El primer trozo carga el modelo: tarda, llega tarde y el siguiente se salta. Eso no apaga los subtítulos; un aparato que sigue sin llegar, sí. */
    @Test
    fun laCargaDelModeloNoCuentaComoAtraso() {
        var sonadas = 0L
        var lento = false
        val motor = object : MotorSubtitulos {
            var llamadas = 0
            override fun listo() = true
            override fun transcribir(pcm: FloatArray, idioma: String?): MotorSubtitulos.Texto? {
                // La primera vez (la carga) y, después, mientras el aparato «no llega»: al volver, todo lo metido ya ha sonado.
                if (llamadas++ == 0) sonadas += 500 else if (lento) sonadas += 700
                return MotorSubtitulos.Texto("x", "en")
            }
            override fun traducir(texto: String, origen: String): String? = null
        }
        val s = SubtitulosDirecto(motor, Deco(), { sonadas }, {})
        // Tres trozos seguidos: el primero tarde por la carga, el segundo saltado, el tercero a tiempo.
        s.meter(0, tramas(300, 200..214), System::currentTimeMillis)
        s.meter(300, tramas(300, 150..164), System::currentTimeMillis)
        s.meter(600, tramas(600, 300..314), System::currentTimeMillis)
        esperar { s.trozos >= 3 }
        Thread.sleep(100)
        assertFalse("la carga y un salto no apagan nada", s.atrasado)
        assertEquals(1, s.saltados)
        // Ahora el aparato no llega de verdad: cada trozo que transcribe acaba tarde y el siguiente se salta.
        lento = true
        var base = 1200L
        while (!s.atrasado && base < 20_000) { s.meter(base, tramas(300, 200..214), System::currentTimeMillis); base += 300; Thread.sleep(30) }
        assertTrue(s.atrasado)
        s.cerrar()
    }

    /** Para las llamadas: pasado el mínimo, corta en cuanto se oye la pausa, sin esperar a llenar la ventana. */
    @Test
    fun conProntoCortaEnCuantoSeOyeLaPausa() {
        val c = CortePausas(150, 250, pronto = true)
        var t: CortePausas.Trozo? = null
        var cuando = -1L
        for (n in 0L until 250L) {
            // Una pausa corta antes del mínimo (no vale) y otra en 180–195.
            t = c.meter(n, if (n in 100L..112L || n in 180L..195L) ShortArray(320) { 40 } else voz())
            if (t != null) { cuando = n; break }
        }
        assertNotNull(t)
        assertTrue("no espera a las 250: cortó al llegar la trama $cuando", cuando in 189L..191L)
        assertEquals(0L, t!!.desde)
        assertTrue("en el centro de la pausa: ${t.hasta}", t.hasta in 183L..188L)
        // Sin pausa, como siempre: al llenar la ventana.
        val d = CortePausas(150, 250, pronto = true)
        var u: CortePausas.Trozo? = null
        var n = 0L
        while (u == null) u = d.meter(n++, voz())
        assertEquals(250L, n)
    }
}
