package es.secureaudit.privchat.llamada

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Lo que decide un teléfono que comparte pantalla (O333, docs/diseno-compartir-pantalla.md §8.1): las reglas del
 * escritorio del 30-11, aquí con un codificador de mentira que dice cuánto ocupa cada fotograma según el peldaño.
 */
class BuclePantallaJvmTest {

    /** Hace de codificador: un clave ocupa [claveEn] bytes por peldaño; un P, 2 000. Apunta lo que le piden. */
    private class Falso(var claveEn: (escalon: Int) -> Int = { 60_000 }, val darCodificador: Boolean = true) : CodificadorPantalla {
        val abiertos = ArrayList<Triple<Int, Int, Int>>()
        var codificados = 0
        var cerrados = 0
        private var escalon = 0
        override fun abrir(ancho: Int, alto: Int, peldano: CuentasPantallaComun.Peldano): Boolean {
            escalon = CuentasPantallaComun.PELDANOS.indexOf(peldano)
            abiertos.add(Triple(ancho, alto, escalon))
            return darCodificador
        }
        override fun codificar(nv12: ByteArray, clave: Boolean): Pair<ByteArray, Boolean> {
            codificados++
            return ByteArray(if (clave) claveEn(escalon) else 2_000) to clave
        }
        override fun cerrar() { cerrados++ }
    }

    private fun lisa(w: Int, h: Int, color: Int) = ImagenPantalla(IntArray(w * h) { color }, w, h)

    /** Una pantalla blanca con las [filas] de arriba (de 16) en negro: cada fila, 1/16 de la pantalla. */
    private fun conFilas(w: Int, h: Int, filas: Int) = ImagenPantalla(IntArray(w * h) { i -> if (i / w < h * filas / 16) 0 else 0xFFFFFF }, w, h)

    @Test
    fun elPrimeroEsClaveYLoQuietoVaComoP() {
        val f = Falso()
        val b = BuclePantalla(f)
        val primero = assertIs<BuclePantalla.Salida.Fotograma>(b.paso(lisa(1920, 1080, 0xFFFFFF), 0))
        assertTrue(primero.clave)
        assertEquals(1280 to 720, primero.ancho to primero.alto)
        assertEquals(listOf(Triple(1280, 720, 0)), f.abiertos, "un codificador, a 1280×720, en el primer peldaño")
        assertEquals(2, f.codificados, "el primero de un codificador nuevo se tira")
        val quieto = assertIs<BuclePantalla.Salida.Fotograma>(b.paso(lisa(1920, 1080, 0xFFFFFF), 500))
        assertTrue(!quieto.clave, "sin cambios, un P")
        b.pedirClave()
        assertTrue(assertIs<BuclePantalla.Salida.Fotograma>(b.paso(lisa(1920, 1080, 0xFFFFFF), 1000)).clave, "pedido, clave")
    }

    @Test
    fun unTelefonoDePieVaA720por1280SoloSiEsVertical() {
        val f = Falso()
        val de = assertIs<BuclePantalla.Salida.Fotograma>(BuclePantalla(f, vertical = true).paso(lisa(1080, 2400, 0), 0))
        assertEquals(576 to 1280, de.ancho to de.alto)
        // Al girarlo, otro tamaño: codificador nuevo y clave.
        val b = BuclePantalla(f, vertical = true)
        b.paso(lisa(1080, 2400, 0), 0)
        val tumbado = assertIs<BuclePantalla.Salida.Fotograma>(b.paso(lisa(2400, 1080, 0), 500))
        assertEquals(1280 to 576, tumbado.ancho to tumbado.alto)
        assertTrue(tumbado.clave)
    }

    @Test
    fun unCambioGrandeEsperaAQueSeQuedeQuietaYMandaClave() {
        val b = BuclePantalla(Falso())
        b.paso(conFilas(1280, 720, 0), 0)
        // Se mueve (cada captura, otra fila: un 6 %): nada mientras siga, hasta 3 s.
        assertEquals(BuclePantalla.Salida.Nada, b.paso(conFilas(1280, 720, 1), 500))
        assertEquals(BuclePantalla.Salida.Nada, b.paso(conFilas(1280, 720, 2), 1000))
        // Quieta: el clave que quedó pendiente.
        assertTrue(assertIs<BuclePantalla.Salida.Fotograma>(b.paso(conFilas(1280, 720, 2), 1500)).clave)
        // Algo que no para: como mucho 3 s sin mandar.
        var t = 2000L
        var filas = 3
        var mandados = 0
        while (t <= 6000) { if (b.paso(conFilas(1280, 720, filas++ % 16), t) is BuclePantalla.Salida.Fotograma) mandados++; t += 500 }
        assertTrue(mandados >= 1, "algo que no para manda un clave cada tanto")
        // Un cambio de golpe a otra cosa (más del 10 %): clave.
        val b2 = BuclePantalla(Falso())
        b2.paso(lisa(640, 480, 0xFFFFFF), 0)
        b2.paso(lisa(640, 480, 0), 500)
        assertTrue(assertIs<BuclePantalla.Salida.Fotograma>(b2.paso(lisa(640, 480, 0), 1000)).clave)
    }

    @Test
    fun laEscaleraBajaSiNoCabeYSubeA15Segundos() {
        // El clave no cabe en los dos primeros peldaños.
        val f = Falso(claveEn = { if (it < 2) 130_000 else 90_000 })
        val b = BuclePantalla(f)
        val r = assertIs<BuclePantalla.Salida.Fotograma>(b.paso(lisa(1280, 720, 0), 0))
        assertEquals(90_000, r.datos.size)
        assertEquals(2, b.escalon)
        assertEquals(listOf(0, 1, 2), f.abiertos.map { it.third })
        // Ya cabe en todos: al cabo de 15 s sin pasarse, el siguiente clave sube un peldaño.
        f.claveEn = { 60_000 }
        b.pedirClave()
        b.paso(lisa(1280, 720, 0), 10_000)
        assertEquals(2, b.escalon, "a los 10 s, todavía no")
        b.pedirClave()
        b.paso(lisa(1280, 720, 0), 16_000)
        assertEquals(1, b.escalon)
    }

    @Test
    fun loQueNoCabeNiAbajoNoSeMandaYElSiguienteEsClave() {
        val f = Falso(claveEn = { 125_000 })
        val b = BuclePantalla(f)
        val r = assertIs<BuclePantalla.Salida.NoCabe>(b.paso(lisa(1280, 720, 0), 0))
        assertEquals(125_000, r.bytes)
        assertEquals(CuentasPantallaComun.PELDANOS.lastIndex, b.escalon)
        f.claveEn = { 50_000 }
        assertTrue(assertIs<BuclePantalla.Salida.Fotograma>(b.paso(lisa(1280, 720, 0), 500)).clave)
    }

    @Test
    fun enPausaNoSeMandaNadaYSinCodificadorLanza() {
        val b = BuclePantalla(Falso())
        assertEquals(BuclePantalla.Salida.Pausada, b.paso(null, 0))
        assertFailsWith<IllegalStateException> { BuclePantalla(Falso(darCodificador = false)).paso(lisa(64, 64, 0), 0) }
        val f = Falso()
        BuclePantalla(f).apply { paso(lisa(64, 64, 0), 0); cerrar() }
        assertEquals(1, f.cerrados)
    }
}
