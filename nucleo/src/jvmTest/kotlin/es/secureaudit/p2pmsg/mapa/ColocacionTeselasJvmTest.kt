package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Donde cae cada tesela (25-10-2026). Se vieron en el emulador «franjas
 * de píxeles al azar» en el visor y pidió fijar con pruebas que la
 * colocación es la que toca. Los valores de aquí están calculados a mano con
 * la fórmula de la wiki de OSM (x = ⌊(lon+180)/360·2^z⌋,
 * y = ⌊(1 − asinh(tan φ)/π)/2·2^z⌋) para la Puerta del Sol, y son los mismos
 * que escribe `docs/mediciones/teselas-etiquetadas-generar.py` en
 * `esperadas.txt`: el paquete etiquetado que se miró en el emulador y en el
 * PC tenía la tesela «CENTRO» justo ahí.
 */
class ColocacionTeselasJvmTest {

    private val lat = 40.41690
    private val lon = -3.70350

    /** z → (x, y) del centro, a mano. */
    private val esperadas = mapOf(
        10 to (501 to 386),
        11 to (1002 to 772),
        12 to (2005 to 1544),
        13 to (4011 to 3088),
        14 to (8023 to 6177),
        15 to (16046 to 12355),
        16 to (32093 to 24711),
        17 to (64187 to 49422),
    )

    private lateinit var m: MapasDePrueba.Montaje
    private lateinit var g: GestorMapas

    @Before fun antes() {
        m = MapasDePrueba.montaje()
        g = MapasDePrueba.gestor(m)
    }

    @After fun despues() { m.cerrar() }

    @Test
    fun latLonZoomDaLaTeselaCalculadaAMano() {
        for ((z, xy) in esperadas) {
            assertEquals("z$z", Tesela(z, xy.first, xy.second), Proyeccion.teselaDe(lat, lon, z))
            // Y el píxel del mundo cae dentro de esa tesela, no en el borde de otra.
            val (px, py) = Proyeccion.aPixel(lat, lon, z)
            assertEquals(xy.first, (px / Proyeccion.TESELA).toInt())
            assertEquals(xy.second, (py / Proyeccion.TESELA).toInt())
        }
    }

    @Test
    fun laFilaTmsDeUnMbtilesSeInvierteAZoomAlto() {
        // MBTiles 1.3 guarda la fila contando desde el sur: fila = 2^z − 1 − y.
        // A z17 la fila de la Puerta del Sol es 81649, no 49422.
        val ts = esperadas.map { (z, xy) -> Tesela(z, xy.first, xy.second) } +
            esperadas.map { (z, xy) -> Tesela(z, xy.first + 1, xy.second - 1) }
        val f = File(m.dir, "etiquetadas.mbtiles")
        MapasDePrueba.mbtiles(f, ts, mapOf("name" to "Etiquetadas", "format" to "png", "minzoom" to "10", "maxzoom" to "17"))
        val db = AlmacenJdbc.abrirPlanoSoloLectura(f.path)
        try {
            assertTrue(g.importar(ImportarMapa.mbtiles(db, f.name)) is GestorMapas.ResultadoImportacion.Hecha)
        } finally {
            db.cerrar()
        }
        assertEquals(81649, (1 shl 17) - 1 - 49422)
        runBlocking {
            for (t in ts) {
                val r = g.tesela(t) as GestorMapas.Resultado.Lista
                assertArrayEquals("la tesela $t es la suya", MapasDePrueba.tesela(t), r.bytes)
            }
        }
    }

    @Test
    fun laRejillaDeUnaPantallaDeTelefono() {
        // El visor del emulador (1080×2400 px a 2,625 px/dp): unos 411 × 738 dp
        // de mapa. Teselas de 256 dp, cuadradas.
        val ancho = 1080 / 2.625
        val alto = 1938 / 2.625
        val z = 17
        val (cx, cy) = Proyeccion.aPixel(lat, lon, z)
        val vis = VistaTeselas.visibles(cx, cy, z, ancho, alto)
        val centro = Tesela(z, 64187, 49422)
        assertEquals("la primera es la del centro", centro, vis.first())
        // Columnas y filas que tocan el rectángulo, calculadas a mano.
        val x0 = ((cx - ancho / 2) / 256).toInt(); val x1 = ((cx + ancho / 2) / 256).toInt()
        val y0 = ((cy - alto / 2) / 256).toInt(); val y1 = ((cy + alto / 2) / 256).toInt()
        val esperadas = (y0..y1).flatMap { y -> (x0..x1).map { x -> Tesela(z, x, y) } }.toSet()
        assertEquals(esperadas, vis.toSet())
        assertEquals("sin repetidas", vis.size, vis.toSet().size)
        assertTrue("una pantalla de teléfono: 6 a 15 teselas, no franjas sueltas", vis.size in 6..15)
        // Con el anillo, una más por cada lado y las visibles primero.
        val anillo = VistaTeselas.conAnillo(cx, cy, z, ancho, alto)
        assertEquals(vis, anillo.take(vis.size))
        assertEquals((x1 - x0 + 3) * (y1 - y0 + 3), anillo.size)
        // El marcador: dentro de la tesela del centro, a la fracción que toca.
        val fx = cx / 256 - 64187
        val fy = cy / 256 - 49422
        assertTrue(fx in 0.0..1.0 && fy in 0.0..1.0)
    }
}
