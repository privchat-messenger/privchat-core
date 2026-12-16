package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * El mapa del mundo de serie (2.22.0, decisión propia del 25-10-2026):
 * el fichero que va dentro de las apps se lee entero y bien, y está DEBAJO de
 * todo: un paquete importado manda, y sin nada, el mundo (ampliado por
 * encima de z5) en vez de una pantalla vacía.
 */
class MundoDeSerieJvmTest {

    private val fichero = listOf("../app/src/main/assets/mapas/mundo.pcm", "app/src/main/assets/mapas/mundo.pcm")
        .map(::File).first { it.isFile }

    private lateinit var m: MapasDePrueba.Montaje
    private lateinit var g: GestorMapas

    @Before fun antes() {
        m = MapasDePrueba.montaje()
        g = MapasDePrueba.gestor(m)
    }

    @After fun despues() { m.cerrar() }

    @Test
    fun elFicheroDeLaAppTraeLas1365TeselasDeZ0AZ5() {
        val mundo = MundoDeSerie(fichero.readBytes())
        assertEquals(5, mundo.maxZoom)
        var n = 0
        for (z in 0..5) for (x in 0 until (1 shl z)) for (y in 0 until (1 shl z)) {
            val b = mundo.bytes(Tesela(z, x, y))
            assertNotNull("z$z/$x/$y", b)
            b!!
            assertEquals("z$z/$x/$y es un PNG de 256×256", 256 to 256, ImagenTesela.dimensiones(b))
            assertTrue(ImagenTesela.aceptable(b))
            n++
        }
        assertEquals(1365, n)
        assertNull(mundo.bytes(Tesela(6, 0, 0)))
        assertTrue("cabe en los 8 MB pedidos", fichero.length() < 8L * 1024 * 1024)
        // Por encima de z5, la antepasada: la Puerta del Sol a z17 cae en z5 15/12.
        assertEquals(Tesela(5, 15, 12), mundo.cubre(Proyeccion.teselaDe(40.41690, -3.70350, 17)))
    }

    @Test
    fun unFicheroQueNoEsUnMundoSeIgnora() {
        g.ponerMundo(ByteArray(100) { 7 })
        assertNull(g.mundo)
        g.ponerMundo("PCMUNDO1".encodeToByteArray() + byteArrayOf(5, 0, 0, 0, 3))
        assertNull("índice cortado", g.mundo)
        assertTrue(!g.hayAlgoQueVer())
    }

    @Test
    fun sinMapasSeVeElMundoYUnImportadoMandaSobreEl() = runBlocking {
        g.ponerMundo(fichero.readBytes())
        assertTrue(g.hayAlgoQueVer())
        assertTrue("el mundo no cuenta como «mapas» (no quita la franja ni los avisos)", !g.hayMapas())
        val sol17 = Proyeccion.teselaDe(40.41690, -3.70350, 17)
        val r = g.tesela(sol17) as GestorMapas.Resultado.Mundo
        assertEquals(Tesela(5, 15, 12), r.desde)
        assertEquals(GestorMapas.Motivo.SIN_MAPAS, r.motivo)
        val z3 = g.tesela(Tesela(3, 3, 3)) as GestorMapas.Resultado.Mundo
        assertEquals(Tesela(3, 3, 3), z3.desde)

        // Un paquete importado con esa tesela: manda él.
        val f = File(m.dir, "uno.mbtiles")
        MapasDePrueba.mbtiles(f, listOf(sol17), mapOf("name" to "Uno", "format" to "png", "minzoom" to "17", "maxzoom" to "17"))
        val db = AlmacenJdbc.abrirPlanoSoloLectura(f.path)
        try {
            assertTrue(g.importar(ImportarMapa.mbtiles(db, f.name)) is GestorMapas.ResultadoImportacion.Hecha)
        } finally {
            db.cerrar()
        }
        val propia = g.tesela(sol17) as GestorMapas.Resultado.Lista
        assertArrayEquals(MapasDePrueba.tesela(sol17), propia.bytes)
        // Y lo que el paquete no cubre sigue siendo el mundo, diciendo por qué.
        val fuera = g.tesela(Tesela(17, 1, 1)) as GestorMapas.Resultado.Mundo
        assertEquals(GestorMapas.Motivo.FUERA_DEL_IMPORTADO, fuera.motivo)
    }
}
