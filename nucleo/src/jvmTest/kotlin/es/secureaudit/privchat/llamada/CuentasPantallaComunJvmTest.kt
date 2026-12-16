package es.secureaudit.privchat.llamada

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Las cuentas comunes de la pantalla compartida (O333, docs/diseno-compartir-pantalla.md §8.1): las que usa el
 * escritorio desde el 30-11 y usarán los teléfonos. Lo de siempre no cambia; lo nuevo es el tamaño en vertical.
 */
class CuentasPantallaComunJvmTest {

    @Test
    fun elTamanoDeSiempreNoCambia() {
        assertEquals(1280 to 720, CuentasPantallaComun.tamano(1920, 1080))
        assertEquals(1280 to 720, CuentasPantallaComun.tamano(2560, 1440))
        assertEquals(640 to 480, CuentasPantallaComun.tamano(640, 480), "no se agranda")
        assertEquals(800 to 600, CuentasPantallaComun.tamano(801, 601), "pares")
        // Sin «vertical», una zona alta del escritorio sigue cabiendo en 1280×720, como el 30-11.
        assertEquals(324 to 720, CuentasPantallaComun.tamano(1080, 2400))
    }

    @Test
    fun unTelefonoDePieCabeEn720por1280() {
        // Un teléfono de 1080×2400 de pie: el lado largo, a 1280; nada de 324 puntos de ancho.
        assertEquals(576 to 1280, CuentasPantallaComun.tamano(1080, 2400, vertical = true))
        // Tumbado, como siempre.
        assertEquals(1280 to 576, CuentasPantallaComun.tamano(2400, 1080, vertical = true))
        assertEquals(720 to 1280, CuentasPantallaComun.tamano(720, 1280, vertical = true))
        val (w, h) = CuentasPantallaComun.tamano(1080, 2400, vertical = true)
        assertTrue(w * h <= 1280 * 720, "el mismo número de puntos como mucho")
    }

    @Test
    fun elCambioYLaMuestra() {
        val w = 16
        val h = 8
        val rgb = IntArray(w * h) { 0xFFFFFF }
        val a = ByteArray(w * h * 3 / 2)
        CuentasPantallaComun.nv12(rgb, w, h, a)
        val ma = CuentasPantallaComun.muestra(a, w, h)
        assertEquals(8, ma.size)
        assertEquals(1000, CuentasPantallaComun.cambioPorMil(null, ma), "sin antes, todo es nuevo")
        assertEquals(0, CuentasPantallaComun.cambioPorMil(ma, ma.copyOf()))
        val negro = IntArray(w * h)
        val b = ByteArray(w * h * 3 / 2)
        CuentasPantallaComun.nv12(negro, w, h, b)
        assertTrue(CuentasPantallaComun.cambioGrande(ma, CuentasPantallaComun.muestra(b, w, h)))
        assertEquals(7, CuentasPantallaComun.PELDANOS.size)
        assertTrue(CuentasPantallaComun.LIMITE_FOTOGRAMA < 120_000)
    }
}
