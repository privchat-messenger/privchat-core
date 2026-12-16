package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import java.io.File
import java.sql.DriverManager
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** docs/diseno-lugar-en-mapa.md §7.1 y el «MBTiles hostil» de §12. Nada real en el árbol: todo sintético. */
class ImportarMapaJvmTest {

    private lateinit var m: MapasDePrueba.Montaje
    private lateinit var g: GestorMapas

    @Before fun antes() {
        m = MapasDePrueba.montaje()
        g = MapasDePrueba.gestor(m)
    }

    @After fun despues() { m.cerrar() }

    private fun importarMb(f: File): GestorMapas.ResultadoImportacion {
        val db = AlmacenJdbc.abrirPlanoSoloLectura(f.path)
        try {
            return g.importar(ImportarMapa.mbtiles(db, f.name))
        } finally {
            db.cerrar()
        }
    }

    private fun motivoMb(f: File): ImportarMapa.Motivo? {
        val db = AlmacenJdbc.abrirPlanoSoloLectura(f.path)
        try {
            ImportarMapa.mbtiles(db, f.name)
            return null
        } catch (e: ImportarMapa.Invalido) {
            return e.motivo
        } finally {
            db.cerrar()
        }
    }

    @Test
    fun dieciseisTeselasSinteticasConLaFilaInvertida() {
        val f = File(m.dir, "madrid.mbtiles")
        MapasDePrueba.mbtiles(f, MapasDePrueba.dieciseis, mapOf("name" to "Madrid", "format" to "png", "bounds" to "-180,-85,180,85", "minzoom" to "2", "maxzoom" to "2", "attribution" to "<a href=\"https://osm.org\">&copy; OpenStreetMap</a> contributors"))
        val r = importarMb(f) as GestorMapas.ResultadoImportacion.Hecha
        assertEquals(16L, r.teselas)
        assertEquals(0L, r.descartadas)
        val fuente = g.importados().single()
        assertEquals("Madrid", fuente.nombre)
        assertEquals(2, fuente.minzoom); assertEquals(2, fuente.maxzoom)
        assertEquals("© OpenStreetMap contributors", fuente.atribucion)
        assertTrue(g.hayMapas())
        runBlocking {
            for (t in MapasDePrueba.dieciseis) {
                val l = g.tesela(t) as GestorMapas.Resultado.Lista
                assertArrayEquals("la tesela $t es la suya (TMS bien invertido)", MapasDePrueba.tesela(t), l.bytes)
                assertFalse(l.enLinea)
            }
            // Fuera del paquete: «fuera del mapa importado», y nada en línea.
            assertEquals(GestorMapas.Resultado.Falta(GestorMapas.Motivo.FUERA_DEL_IMPORTADO), g.tesela(Tesela(3, 0, 0)))
        }
        assertEquals("el original se lee, no se toca", true, f.isFile)
    }

    @Test
    fun mbtilesHostiles() {
        val sinTiles = File(m.dir, "a.mbtiles").also { MapasDePrueba.mbtiles(it, emptyList(), conTablaTiles = false) }
        assertEquals(ImportarMapa.Motivo.NO_ES_MAPA, motivoMb(sinTiles))
        val pbf = File(m.dir, "b.mbtiles").also { MapasDePrueba.mbtiles(it, MapasDePrueba.dieciseis, mapOf("format" to "pbf")) }
        assertEquals(ImportarMapa.Motivo.VECTORIAL, motivoMb(pbf))
        val webp = File(m.dir, "c.mbtiles").also { MapasDePrueba.mbtiles(it, MapasDePrueba.dieciseis, mapOf("format" to "webp")) }
        assertEquals(ImportarMapa.Motivo.FORMATO, motivoMb(webp))
        // Un fichero que no es SQLite, y uno que no existe.
        val basura = File(m.dir, "d.mbtiles").also { it.writeBytes(ByteArray(10_000) { 0x55 }) }
        try { AlmacenJdbc.abrirPlanoSoloLectura(basura.path); fail("basura") } catch (_: Exception) {}
        try { AlmacenJdbc.abrirPlanoSoloLectura(File(m.dir, "no.mbtiles").path); fail("no existe") } catch (_: Exception) {}
        assertFalse(File(m.dir, "no.mbtiles").exists())
        assertTrue(g.importados().isEmpty())
        assertEquals(0, m.mapas.walkTopDown().count { it.isFile })
    }

    @Test
    fun rutasEnLaMetadataYTeselasMalasMezcladas() {
        val f = File(m.dir, "e.mbtiles")
        val raras = listOf(Tesela(3, 0, 0), Tesela(3, 1, 0), Tesela(3, 2, 0), Tesela(3, 3, 0), Tesela(3, 4, 0))
        MapasDePrueba.mbtiles(
            f, raras,
            mapOf("name" to "../../../../etc/passwd\u0000\u0007" + "x".repeat(300), "format" to "png", "bounds" to "999,abc", "center" to "1e400,2"),
            datos = { t: Tesela ->
            when (t.x) {
                0 -> MapasDePrueba.tesela(t)
                1 -> java.awt.image.BufferedImage(512, 512, java.awt.image.BufferedImage.TYPE_INT_RGB).let { img ->
                    java.io.ByteArrayOutputStream().also { javax.imageio.ImageIO.write(img, "png", it) }.toByteArray()
                }
                2 -> MapasDePrueba.tesela(t).copyOf(60) // PNG cortado
                3 -> null
                else -> ByteArray(4000) { (it * 31).toByte() }
            }
        },
        )
        val r = importarMb(f) as GestorMapas.ResultadoImportacion.Hecha
        assertEquals(1L, r.teselas)
        assertEquals(4L, r.descartadas)
        val fuente = g.importados().single()
        assertTrue(fuente.nombre.length <= 61)
        assertFalse(fuente.nombre.any { it.isISOControl() })
        // Los ficheros, con nombre al azar bajo mapas/<id>/: ningún nombre de la metadata llega al disco.
        val ficheros = m.mapas.walkTopDown().filter { it.isFile }.toList()
        assertEquals(1, ficheros.size)
        assertTrue(ficheros.single().canonicalPath.startsWith(m.mapas.canonicalPath))
        assertTrue(ficheros.single().name.matches(Regex("[0-9a-f]{32}")))
    }

    @Test
    fun unMillonDeFilasVaciasNoTumbanNada() {
        val f = File(m.dir, "f.mbtiles")
        MapasDePrueba.mbtiles(f, MapasDePrueba.dieciseis.take(2))
        DriverManager.getConnection("jdbc:sqlite:${f.path}").use { c ->
            c.autoCommit = false
            c.prepareStatement("INSERT INTO tiles VALUES (12, ?, ?, NULL)").use { ps ->
                for (i in 0 until 1_000_000) {
                    ps.setInt(1, i % 4096); ps.setInt(2, i / 4096); ps.addBatch()
                    if (i % 50_000 == 0) ps.executeBatch()
                }
                ps.executeBatch()
            }
            c.commit()
        }
        val t0 = System.nanoTime()
        val r = importarMb(f) as GestorMapas.ResultadoImportacion.Hecha
        assertEquals(2L, r.teselas)
        assertEquals(1_000_000L, r.descartadas)
        println("Un millón de filas vacías: ${(System.nanoTime() - t0) / 1_000_000} ms")
    }

    @Test
    fun laCarpetaZxy() {
        val raiz = File(m.dir, "carpeta").apply { mkdirs() }
        for (t in MapasDePrueba.dieciseis) File(raiz, "${t.z}/${t.x}/${t.y}.png").apply { parentFile.mkdirs(); writeBytes(MapasDePrueba.tesela(t)) }
        File(raiz, "2/1/9.png").writeBytes(MapasDePrueba.tesela(Tesela(2, 1, 1))) // y fuera de rango
        File(raiz, "2/x/1.png").apply { parentFile.mkdirs(); writeBytes(ByteArray(3)) }
        File(raiz, "LEEME.txt").writeText("hola")
        File(raiz, "30/0/0.png").apply { parentFile.mkdirs(); writeBytes(ByteArray(3)) } // zoom fuera de rango
        val origen = ImportarMapa.carpeta(ImportarMapa.NodoFichero(raiz))
        assertEquals(16L, origen.recuento.first)
        val r = g.importar(origen) as GestorMapas.ResultadoImportacion.Hecha
        assertEquals(16L, r.teselas)
        runBlocking { assertArrayEquals(MapasDePrueba.tesela(Tesela(2, 3, 1)), (g.tesela(Tesela(2, 3, 1)) as GestorMapas.Resultado.Lista).bytes) }
        // Una carpeta sin teselas, rechazada con motivo.
        try { ImportarMapa.carpeta(ImportarMapa.NodoFichero(File(m.dir, "vacia").apply { mkdirs() })); fail() } catch (e: ImportarMapa.Invalido) {
            assertEquals(ImportarMapa.Motivo.SIN_TESELAS, e.motivo)
        }
    }

    @Test
    fun espacioTopeYCancelar() {
        val enorme = object : ImportarMapa.Origen {
            override val nombre = "x"; override val atribucion: String? = null; override val recuadro: Recuadro? = null
            override val centro: Triple<Double, Double, Int>? = null; override val minzoom = 0; override val maxzoom = 19
            override val recuento = 10L to 5L * 1024 * 1024 * 1024
            override fun entradas() = emptySequence<ImportarMapa.Entrada>()
        }
        assertEquals(GestorMapas.ResultadoImportacion.Rechazada(ImportarMapa.Motivo.DEMASIADO_GRANDE), g.importar(enorme))
        assertFalse(g.cabe(Long.MAX_VALUE / 4))
        val f = File(m.dir, "g.mbtiles")
        MapasDePrueba.mbtiles(f, MapasDePrueba.dieciseis)
        val db = AlmacenJdbc.abrirPlanoSoloLectura(f.path)
        var vistas = 0
        val r = g.importar(ImportarMapa.mbtiles(db, f.name), cancelado = { ++vistas > 5 })
        db.cerrar()
        assertEquals(GestorMapas.ResultadoImportacion.Cancelada, r)
        // 2.24.2: lo cancelado se tritura fuera de la pantalla; se espera a que acabe.
        g.vaciarPapelera()
        assertEquals("cancelar no deja nada", 0, m.mapas.walkTopDown().count { it.isFile })
        assertEquals(0L to 0L, g.indice.filas())
    }
}
