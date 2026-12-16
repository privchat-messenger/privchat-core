package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.ContentVault
import java.io.File
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * docs/diseno-lugar-en-mapa.md §7.2, §7.3 y §12: lo que se pide (con un
 * transporte espía), lo que se guarda (cifrado y con nombre al azar), el tope,
 * el 404, y que borrar no deja nada.
 */
class GestorMapasJvmTest {

    private lateinit var m: MapasDePrueba.Montaje

    /** Cuenta cada petición; contesta con una tesela buena salvo que se le diga otra cosa. */
    private class Espia(var contestar: (String) -> DescargadorTeselas.Respuesta? = { ruta -> ok(ruta) }) : DescargadorTeselas {
        val pedidas: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val agentes: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val aLaVez = AtomicInteger()
        val maxALaVez = AtomicInteger()
        override fun obtener(plantilla: PlantillaTeselas, ruta: String, userAgent: String): DescargadorTeselas.Respuesta? {
            pedidas.add(ruta)
            agentes.add(userAgent)
            val n = aLaVez.incrementAndGet()
            maxALaVez.accumulateAndGet(n) { a, b -> maxOf(a, b) }
            try {
                Thread.sleep(15)
                return contestar(ruta)
            } finally {
                aLaVez.decrementAndGet()
            }
        }
        companion object {
            fun ok(ruta: String): DescargadorTeselas.Respuesta {
                val (z, x, y) = ruta.removePrefix("/").removeSuffix(".png").split('/').map { it.toInt() }
                return DescargadorTeselas.Respuesta(200, MapasDePrueba.tesela(Tesela(z, x, y)))
            }
        }
    }

    @Before fun antes() { m = MapasDePrueba.montaje() }
    @After fun despues() { m.cerrar() }

    private fun conPlantilla(g: GestorMapas) {
        assertTrue(g.guardarPlantilla("https://teselas.ejemplo.org/{z}/{x}/{y}.png") is PlantillaTeselas.Resultado.Valida)
        assertTrue(g.ponerEnLinea(true))
    }

    @Test
    fun deFabricaNoHayMapasNiSePideNada() {
        val espia = Espia()
        val g = MapasDePrueba.gestor(m, espia)
        assertFalse(g.ajustes().enLinea)
        assertEquals("", g.ajustes().plantilla)
        assertFalse(g.hayMapas())
        runBlocking {
            for (t in VistaTeselas.conAnillo(1000.0, 1000.0, 3, 412.0, 915.0)) {
                assertEquals(GestorMapas.Resultado.Falta(GestorMapas.Motivo.SIN_MAPAS), g.tesela(t))
            }
        }
        assertTrue("sin plantilla no sale nada", espia.pedidas.isEmpty())
        // Encender sin plantilla, o con una http:// a clearnet, no se puede.
        assertFalse(g.ponerEnLinea(true))
        assertTrue(g.guardarPlantilla("http://teselas.ejemplo.org/{z}/{x}/{y}.png") is PlantillaTeselas.Resultado.Invalida)
        assertFalse(g.ponerEnLinea(true))
        assertFalse(g.ajustes().enLinea)
    }

    @Test
    fun recibirUnLugarNoPideNada() {
        // Detectar y pintar la tarjeta es texto: no toca el gestor. Con la
        // plantilla puesta y Tor publicado, el espía sigue a cero hasta que el
        // visor pide teselas.
        val espia = Espia()
        val g = MapasDePrueba.gestor(m, espia)
        conPlantilla(g)
        val texto = "Quedamos aquí\ngeo:40.4168,-3.7038?z=16"
        val l = Lugares.soloLugar(texto)!!
        Lugares.detectar(texto); Lugares.enlaceOsm(l); Lugares.geoUri(l)
        assertTrue(g.hayMapas())
        assertTrue(espia.pedidas.isEmpty())
    }

    @Test
    fun conPlantillaSoloLoVisibleYElAnillo() {
        val espia = Espia()
        val g = MapasDePrueba.gestor(m, espia)
        conPlantilla(g)
        val (cx, cy) = Proyeccion.aPixel(40.4168, -3.7038, 16)
        val vista = VistaTeselas.conAnillo(cx, cy, 16, 412.0, 915.0)
        runBlocking { vista.map { t -> async { g.tesela(t) } }.awaitAll() }
            .forEach { assertTrue(it is GestorMapas.Resultado.Lista) }
        assertEquals(vista.size, espia.pedidas.size)
        assertEquals(vista.map { "/${it.z}/${it.x}/${it.y}.png" }.toSet(), espia.pedidas.toSet())
        assertTrue("nunca más de 4 a la vez: ${espia.maxALaVez.get()}", espia.maxALaVez.get() <= GestorMapas.CONCURRENCIA)
        assertTrue(g.maximoEnVuelo <= GestorMapas.CONCURRENCIA)
        assertEquals(setOf("PrivChat/9.9.9 (https://privchat.wiki)"), espia.agentes.toSet())
        // El contador cuadra con lo que llegó.
        val llegados = vista.sumOf { MapasDePrueba.tesela(it).size.toLong() }
        assertEquals(llegados, g.bytesPorTor.value)
        // Volver a mirar lo mismo: de la caché, sin red.
        runBlocking { vista.forEach { g.tesela(it) } }
        assertEquals(vista.size, espia.pedidas.size)
    }

    @Test
    fun sinTorNoSePideYApagarLoParaTodo() {
        val espia = Espia()
        var tor = false
        val g = MapasDePrueba.gestor(m, espia, tor = { tor })
        conPlantilla(g)
        runBlocking { assertEquals(GestorMapas.Resultado.Falta(GestorMapas.Motivo.SIN_TOR), g.tesela(Tesela(5, 1, 1))) }
        assertTrue(espia.pedidas.isEmpty())
        tor = true
        runBlocking { assertTrue(g.tesela(Tesela(5, 1, 1)) is GestorMapas.Resultado.Lista) }
        assertEquals(1, espia.pedidas.size)
        // Apagado con plantilla: lo cacheado ya no se usa como «en línea» y nada sale.
        g.ponerEnLinea(false)
        runBlocking { assertTrue(g.tesela(Tesela(5, 2, 2)) is GestorMapas.Resultado.Falta) }
        assertEquals(1, espia.pedidas.size)
    }

    @Test
    fun las404SeRecuerdanUnDiaYLoMaloNoSeGuarda() {
        var ahora = 1_800_000_000_000L
        val espia = Espia { ruta ->
            when {
                ruta.startsWith("/7/0/") -> DescargadorTeselas.Respuesta(404, ByteArray(0))
                ruta.startsWith("/7/1/") -> DescargadorTeselas.Respuesta(200, "<html>403 Tor</html>".toByteArray())
                ruta.startsWith("/7/2/") -> DescargadorTeselas.Respuesta(403, ByteArray(0))
                ruta.startsWith("/7/3/") -> null
                else -> Espia.ok(ruta)
            }
        }
        val g = MapasDePrueba.gestor(m, espia, reloj = { ahora })
        conPlantilla(g)
        runBlocking {
            for (x in 0..3) assertEquals(GestorMapas.Resultado.Falta(GestorMapas.Motivo.NO_DISPONIBLE), g.tesela(Tesela(7, x, 5)))
            for (x in 0..3) g.tesela(Tesela(7, x, 5))
        }
        // El 404 no se repite; lo demás tampoco dentro del minuto de espera.
        assertEquals(4, espia.pedidas.size)
        assertEquals(0L, g.estadoCache().first)
        ahora += 2 * 60_000
        runBlocking { for (x in 0..3) g.tesela(Tesela(7, x, 5)) }
        assertEquals("el 404 sigue recordado; los fallos se reintentan", 7, espia.pedidas.size)
        ahora += 25L * 3600 * 1000
        runBlocking { g.tesela(Tesela(7, 0, 5)) }
        assertEquals("a las 24 h el 404 caduca", 8, espia.pedidas.size)
    }

    @Test
    fun lasTeselasVanCifradasYConNombreAlAzar() {
        val g = MapasDePrueba.gestor(m, Espia())
        conPlantilla(g)
        val t = Tesela(16, 32093, 24711)
        runBlocking { g.tesela(t) }
        val ficheros = m.mapas.walkTopDown().filter { it.isFile }.toList()
        assertEquals(1, ficheros.size)
        val f = ficheros.single()
        assertTrue(f.name.matches(Regex("[0-9a-f]{32}")))
        assertFalse("ningún z/x/y en la ruta", f.path.contains("32093") || f.path.contains("24711"))
        val claro = MapasDePrueba.tesela(t)
        val enDisco = f.readBytes()
        assertTrue(ContentVault.isProtected(enDisco))
        assertFalse("ni la firma PNG en claro", String(enDisco, Charsets.ISO_8859_1).contains("IHDR"))
        assertTrue(ContentVault.unwrap(m.clave, enDisco).contentEquals(claro))
    }

    @Test
    fun elTopePodaLoMenosUsado() {
        var ahora = 1_800_000_000_000L
        val grande = ByteArray(300_000)
        val espia = Espia { ruta ->
            // Una tesela «gorda» (PNG válido de 256×256 con 300 KB de relleno al final) para llegar al tope pronto.
            val base = Espia.ok(ruta).cuerpo
            DescargadorTeselas.Respuesta(200, base + grande)
        }
        val g = MapasDePrueba.gestor(m, espia, reloj = { ahora++ })
        conPlantilla(g)
        g.ponerTope(20)
        runBlocking { for (x in 0 until 100) g.tesela(Tesela(10, x, 1)) }
        val (n, bytes) = g.estadoCache()
        assertTrue("$bytes bajo el tope", bytes <= 20L * 1024 * 1024)
        assertTrue(n in 50..70)
        // Las primeras (menos usadas) fueron las que se fueron.
        val idEnLinea = g.indice.fuentes().single { it.tipo == IndiceMapas.Tipo.EN_LINEA }.id
        assertEquals(null, g.indice.tesela(idEnLinea, Tesela(10, 0, 1)))
        assertTrue(g.indice.tesela(idEnLinea, Tesela(10, 99, 1))?.fichero != null)
        assertEquals("ficheros y filas cuadran", n.toInt(), m.mapas.walkTopDown().count { it.isFile })
    }

    @Test
    fun borrarCacheBorrarMapaYCambiarDeServidorNoDejanNada() {
        val g = MapasDePrueba.gestor(m, Espia())
        conPlantilla(g)
        runBlocking { for (x in 0..9) g.tesela(Tesela(8, x, 3)) }
        assertEquals(10L, g.estadoCache().first)
        g.borrarCacheEnLinea()
        g.vaciarPapelera()
        assertEquals(0, m.mapas.walkTopDown().count { it.isFile })
        assertEquals(0L to 0L, g.indice.filas())
        // Cambiar de servidor también se lleva la caché del anterior.
        runBlocking { for (x in 0..4) g.tesela(Tesela(8, x, 3)) }
        g.guardarPlantilla("https://otro.ejemplo.org/{z}/{x}/{y}.png")
        g.vaciarPapelera()
        assertEquals(0, m.mapas.walkTopDown().count { it.isFile })
        assertEquals(0L, g.indice.filas().second)
        // Un paquete importado y borrado: nada bajo mapas/ y ninguna fila.
        val mb = File(m.dir, "p.mbtiles")
        MapasDePrueba.mbtiles(mb, MapasDePrueba.dieciseis)
        val db = AlmacenJdbc.abrirPlanoSoloLectura(mb.path)
        val r = g.importar(ImportarMapa.mbtiles(db, mb.name)) as GestorMapas.ResultadoImportacion.Hecha
        db.cerrar()
        assertEquals(16L, r.teselas)
        g.borrarFuente(r.fuente)
        g.borrarCacheEnLinea()
        // 2.24.2: lo borrado espera en la papelera y se tritura fuera de la
        // pantalla; aquí se espera a que termine antes de contar.
        g.vaciarPapelera()
        assertEquals(0, m.mapas.walkTopDown().count { it.isFile })
        assertEquals(0L to 0L, g.indice.filas())
    }

    @Test
    fun laCoherenciaQuitaLoQueLaMudanzaNoTrajo() {
        val g = MapasDePrueba.gestor(m, Espia())
        val mb = File(m.dir, "p.mbtiles")
        MapasDePrueba.mbtiles(mb, MapasDePrueba.dieciseis)
        AlmacenJdbc.abrirPlanoSoloLectura(mb.path).let { db -> g.importar(ImportarMapa.mbtiles(db, mb.name)); db.cerrar() }
        assertEquals(1, g.importados().size)
        // La base llega a otro aparato sin la carpeta mapas/.
        m.mapas.deleteRecursively()
        g.comprobarCoherencia()
        assertEquals(0, g.importados().size)
        assertEquals(0L to 0L, g.indice.filas())
        assertFalse(g.hayMapas())
    }

    /**
     * 2.24.1: el cambio de PIN recifra las teselas por el camino del fallo 124
     * (fichero a fichero, probando las dos claves) sobre las carpetas que da
     * `directoriosDeTeselas`; aquí se comprueba que esa lista las cubre todas
     * y que una tesela recifrada así abre con la clave nueva.
     */
    @Test
    fun cambiarElPinRecifraLasTeselas() {
        val g = MapasDePrueba.gestor(m, Espia())
        conPlantilla(g)
        runBlocking { g.tesela(Tesela(4, 1, 1)) }
        val nueva = ByteArray(32) { 9 }
        val carpetas = GestorMapas.directoriosDeTeselas(m.mapas)
        val todas = m.mapas.walkTopDown().filter { it.isFile }.toList()
        assertTrue("la lista cubre todas las teselas", todas.isNotEmpty() && todas.all { f -> carpetas.any { f.startsWith(it) } })
        for (d in carpetas) d.walkTopDown().filter { it.isFile }.forEach { ContentVault.recifrarConCualquiera(it, listOf(m.clave), nueva) }
        val f = todas.single()
        assertTrue(ContentVault.unwrap(nueva, f.readBytes()).contentEquals(MapasDePrueba.tesela(Tesela(4, 1, 1))))
    }
}
