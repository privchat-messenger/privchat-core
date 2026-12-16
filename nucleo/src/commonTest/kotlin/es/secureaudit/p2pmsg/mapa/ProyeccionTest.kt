package es.secureaudit.p2pmsg.mapa

import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** docs/diseno-lugar-en-mapa.md §4: ida y vuelta contra la fórmula de la wiki de OSM. */
class ProyeccionTest {

    @Test
    fun laTeselaDeLaPuertaDelSolCoincideConLaWiki() {
        // Calculadas a mano con la fórmula de Slippy_map_tilenames (lat 40.4168, lon −3.7038).
        assertEquals(Tesela(0, 0, 0), Proyeccion.teselaDe(40.4168, -3.7038, 0))
        assertEquals(Tesela(12, 2005, 1544), Proyeccion.teselaDe(40.4168, -3.7038, 12))
        assertEquals(Tesela(16, 32093, 24711), Proyeccion.teselaDe(40.4168, -3.7038, 16))
        assertEquals(Tesela(18, 128374, 98844), Proyeccion.teselaDe(40.4168, -3.7038, 18))
    }

    @Test
    fun lasCuatroEsquinasDelMundo() {
        for (z in 0..18) {
            val n = (1 shl z) - 1
            assertEquals(Tesela(z, 0, 0), Proyeccion.teselaDe(89.0, -179.9999, z))
            assertEquals(Tesela(z, n, 0), Proyeccion.teselaDe(89.0, 179.9999, z))
            assertEquals(Tesela(z, 0, n), Proyeccion.teselaDe(-89.0, -179.9999, z))
            assertEquals(Tesela(z, n, n), Proyeccion.teselaDe(-89.0, 179.9999, z))
            // Los polos se recortan a lo que pinta Mercator: nunca fuera del mundo.
            assertEquals(0, Proyeccion.teselaDe(90.0, 0.0, z).y)
            assertEquals(n, Proyeccion.teselaDe(-90.0, 0.0, z).y)
        }
    }

    @Test
    fun idaYVueltaEnTodosLosZooms() {
        val puntos = listOf(40.4168 to -3.7038, -33.8688 to 151.2093, 64.1466 to -21.9426, 0.0 to 0.0, -54.8 to -68.3, 35.6762 to 139.6503)
        for ((lat, lon) in puntos) for (z in 0..19) {
            val (x, y) = Proyeccion.aPixel(lat, lon, z)
            val (la, lo) = Proyeccion.aLatLon(x, y, z)
            assertTrue(abs(la - lat) < 1e-9 && abs(lo - lon) < 1e-9, "z$z $lat,$lon -> $la,$lo")
        }
    }

    @Test
    fun laLineaDelCambioDeFechaDaLaVuelta() {
        val z = 5
        val lado = Proyeccion.ladoMundo(z)
        val (lat, lon) = Proyeccion.aLatLon(lado + 10.0, lado / 2, z)
        assertTrue(abs(lat) < 1e-9)
        assertTrue(lon > -180 && lon < -179, "$lon")
        val (_, lon2) = Proyeccion.aLatLon(-10.0, lado / 2, z)
        assertTrue(lon2 < 180 && lon2 > 179, "$lon2")
    }

    @Test
    fun elRecuadroDeUnaTeselaContieneSuPunto() {
        for (z in listOf(3, 10, 16, 19)) {
            val t = Proyeccion.teselaDe(40.4168, -3.7038, z)
            val r = Proyeccion.recuadro(t)
            assertTrue(r.contiene(40.4168, -3.7038), "z$z $r")
            assertTrue(r.norte > r.sur && r.este > r.oeste)
        }
    }

    @Test
    fun losDecimalesSonLosDeLaTablaDelDiseno() {
        assertEquals(3, Proyeccion.decimales(2))
        assertEquals(3, Proyeccion.decimales(10))
        assertEquals(4, Proyeccion.decimales(11))
        assertEquals(4, Proyeccion.decimales(13))
        assertEquals(5, Proyeccion.decimales(14))
        assertEquals(5, Proyeccion.decimales(16))
        assertEquals(6, Proyeccion.decimales(17))
        assertEquals(6, Proyeccion.decimales(19))
    }

    @Test
    fun metrosPorPixelComoElScript() {
        // §6.2: a z16 en Madrid ~1,8 m/px; a z10 ~116 m/px.
        assertTrue(abs(Proyeccion.metrosPorPixel(40.0, 16) - 1.83) < 0.02)
        assertTrue(abs(Proyeccion.metrosPorPixel(40.0, 10) - 117.1) < 1.0)
    }

    @Test
    fun formatearNoDependeDelIdiomaNiPintaMenosCero() {
        assertEquals("40.41680", Proyeccion.formatear(40.4168, 5))
        assertEquals("-3.70380", Proyeccion.formatear(-3.7038, 5))
        assertEquals("0.000", Proyeccion.formatear(-0.0001, 3))
        assertEquals("-0.001", Proyeccion.formatear(-0.0006, 3))
        assertEquals("180.000000", Proyeccion.formatear(180.0, 6))
        assertEquals("12", Proyeccion.formatear(12.3, 0))
    }
}
