package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import kotlinx.coroutines.CoroutineDispatcher
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.coroutines.CoroutineContext

/**
 * 2.24.2, el ANR de Ajustes → Mapas (visto en el teléfono ROOT el 30-10-2026):
 * crear el gestor llama a `comprobarCoherencia`, y esta trituraba en el acto
 * (sobrescribir y `sync` fichero a fichero) cada carpeta de teselas que el
 * índice no conoce. Con miles de teselas huérfanas eso eran minutos en el
 * hilo de la pantalla, y Android cerraba la app por no responder.
 *
 * Ahora lo que sobra se aparta a `mapas/.papelera` con un renombrado, que es
 * instantáneo, y se tritura después, fuera de la pantalla. Aquí el
 * despachador está parado a propósito: así se ve que nada se tritura hasta
 * que él corre, y que la papelera no cuenta como carpeta de teselas.
 */
class PapeleraMapasJvmTest {

    private lateinit var m: MapasDePrueba.Montaje

    /** Un despachador que guarda lo que le mandan y solo lo corre cuando se le pide. */
    private class Parado : CoroutineDispatcher() {
        val cola = ConcurrentLinkedQueue<Runnable>()
        override fun dispatch(context: CoroutineContext, block: Runnable) { cola.add(block) }
        fun correr() { while (true) { (cola.poll() ?: return).run() } }
    }

    @Before fun antes() { m = MapasDePrueba.montaje() }
    @After fun despues() { m.cerrar() }

    private fun gestor(d: CoroutineDispatcher) = GestorMapas(
        dirMapas = m.mapas,
        storage = m.storage,
        clave = { m.clave },
        red = DescargadorTeselas { _, _, _ -> error("no debía pedir nada") },
        torEnLinea = { true },
        decodifica = MapasDePrueba::decodifica,
        userAgent = GestorMapas.userAgentDe("9.9.9"),
        despachador = d,
    )

    private fun huerfana(nombre: String, ficheros: Int): File {
        val d = File(m.mapas, nombre).apply { mkdirs() }
        val trozo = ByteArray(4096) { it.toByte() }
        repeat(ficheros) { File(d, "%032x".format(it)).writeBytes(trozo) }
        return d
    }

    private fun papelera() = File(m.mapas, GestorMapas.PAPELERA)
    private fun enPapelera() = papelera().walkTopDown().count { it.isFile }

    @Test
    fun laCoherenciaApartaLoHuerfanoAlMomentoYLoTrituraDespues() {
        val vieja = huerfana("77", 3000)
        val parado = Parado()
        val g = gestor(parado)
        val t0 = System.nanoTime()
        g.comprobarCoherencia()
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertFalse("la carpeta huérfana ya no está entre las teselas", vieja.exists())
        assertEquals("y está entera en la papelera, sin triturar todavía", 3000, enPapelera())
        assertTrue("la papelera no es una carpeta de teselas", GestorMapas.directoriosDeTeselas(m.mapas).none { it.name == GestorMapas.PAPELERA })
        assertTrue("apartar 3000 teselas no puede tardar como triturarlas: $ms ms", ms < 2_000)
        parado.correr()
        assertEquals("el despachador la tritura", 0, enPapelera())
        assertFalse("y no queda ni la carpeta", papelera().walkTopDown().any { it.isDirectory && it != papelera() })
    }

    @Test
    fun borrarUnaFuenteNoEsperaAlTriturado() {
        val parado = Parado()
        val g = gestor(parado)
        val mb = File(m.dir, "p.mbtiles")
        MapasDePrueba.mbtiles(mb, MapasDePrueba.dieciseis)
        val db = AlmacenJdbc.abrirPlanoSoloLectura(mb.path)
        val r = g.importar(ImportarMapa.mbtiles(db, mb.name)) as GestorMapas.ResultadoImportacion.Hecha
        db.cerrar()
        g.borrarFuente(r.fuente)
        assertEquals("la fuente ya no está", 0, g.importados().size)
        assertTrue("ni su carpeta entre las teselas", GestorMapas.directoriosDeTeselas(m.mapas).isEmpty())
        assertEquals("sus 16 teselas esperan en la papelera", 16, enPapelera())
        parado.correr()
        assertEquals(0, m.mapas.walkTopDown().count { it.isFile })
    }

    @Test
    fun unaPapeleraQueQuedoAMediasSeVaciaAlVolver() {
        // El proceso murió triturando: lo que quedaba en la papelera se
        // termina la próxima vez, también fuera de la pantalla.
        File(papelera(), "5-abcd").apply { mkdirs() }.let { d -> repeat(10) { File(d, "f$it").writeBytes(ByteArray(100)) } }
        val parado = Parado()
        gestor(parado).comprobarCoherencia()
        assertEquals(10, enPapelera())
        parado.correr()
        assertEquals(0, enPapelera())
    }
}
