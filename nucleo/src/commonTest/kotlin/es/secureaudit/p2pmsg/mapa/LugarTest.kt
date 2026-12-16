package es.secureaudit.p2pmsg.mapa

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/diseno-lugar-en-mapa.md §5.1, §6.2 y el fuzzing de §12. */
class LugarTest {

    private fun uno(texto: String): Lugar? = Lugares.detectar(texto).singleOrNull()?.lugar

    @Test
    fun loQueMandaPrivChat() {
        val texto = Lugares.componer(40.41681234, -3.70379876, 16, "Quedamos aquí")
        assertEquals("Quedamos aquí\ngeo:40.41681,-3.70380?z=16", texto)
        val l = assertNotNull(Lugares.soloLugar(texto))
        assertEquals("Quedamos aquí", l.etiqueta)
        assertEquals(16, l.zoom)
        assertEquals("40.41681", l.textoLat)
        assertEquals("-3.70380", l.textoLon)
    }

    @Test
    fun losDecimalesDelTextoSonLosDelZoom() {
        assertEquals("geo:40.417,-3.704?z=10", Lugares.componer(40.4168, -3.7038, 10, null))
        assertEquals("geo:40.4168,-3.7038?z=12", Lugares.componer(40.4168, -3.7038, 12, " "))
        assertEquals("geo:40.416800,-3.703800?z=18", Lugares.componer(40.4168, -3.7038, 18, null))
        // Zoom fuera de rango se recorta, etiqueta larga se corta, saltos fuera.
        assertEquals("geo:1.000,2.000?z=2", Lugares.componer(1.0, 2.0, 0, null))
        val largo = Lugares.componer(1.0, 2.0, 25, "a\nb" + "x".repeat(200))
        val (et, geo) = largo.split('\n')
        assertEquals(Lugares.ETIQUETA_MAX, et.length)
        assertTrue(et.startsWith("a b"))
        assertEquals("geo:1.000000,2.000000?z=19", geo)
    }

    @Test
    fun formasBuenas() {
        assertEquals(Lugar(40.4168, -3.7038, 16, null, null, "40.4168", "-3.7038"), uno("geo:40.4168,-3.7038?z=16"))
        uno("geo:0,0?q=40.4168,-3.7038(Quedamos aquí)")!!.let {
            assertEquals(40.4168, it.lat); assertEquals(-3.7038, it.lon); assertEquals("Quedamos aquí", it.etiqueta)
        }
        uno("geo:0,0?q=40.4168,-3.7038(Quedamos%20aqu%C3%AD)")!!.let { assertEquals("Quedamos aquí", it.etiqueta) }
        uno("geo:48.2010,16.3695,183;u=40")!!.let {
            assertEquals(48.2010, it.lat); assertEquals(40, it.incertidumbreM); assertNull(it.zoom)
        }
        uno("geo:48.2010,16.3695;crs=wgs84;u=12")!!.let { assertEquals(12, it.incertidumbreM) }
        uno("https://www.openstreetmap.org/?mlat=40.4168&mlon=-3.7038#map=16/40.4168/-3.7038")!!.let {
            assertEquals(40.4168, it.lat); assertEquals(16, it.zoom)
        }
        uno("https://www.openstreetmap.org/#map=14/40.41/-3.70")!!.let {
            assertEquals(40.41, it.lat); assertEquals(-3.70, it.lon); assertEquals(14, it.zoom)
        }
        uno("GEO:1,2")!!.let { assertEquals(1.0, it.lat) }
        uno("geo:90,180")!!.let { assertEquals(180.0, it.lon) }
        uno("geo:1,2?z=25")!!.let { assertEquals(19, it.zoom) }
        uno("geo:1,2?z=0")!!.let { assertEquals(2, it.zoom) }
    }

    @Test
    fun dentroDeUnTexto() {
        val t = "Nos vemos en geo:40.4168,-3.7038?z=16, junto a la fuente."
        val c = Lugares.detectar(t).single()
        assertEquals("geo:40.4168,-3.7038?z=16", c.textoEn(t))
        assertNull(Lugares.soloLugar(t))
        val dos = "(geo:1,2) y https://www.openstreetmap.org/#map=10/3/4."
        val l = Lugares.detectar(dos)
        assertEquals(2, l.size)
        assertEquals("geo:1,2", l[0].textoEn(dos))
        assertEquals("https://www.openstreetmap.org/#map=10/3/4", l[1].textoEn(dos))
    }

    @Test
    fun formasMalasYConTrampa() {
        for (malo in listOf(
            "geo:94,0", "geo:0,181", "geo:-90.0001,0", "geo:", "geo:1", "geo:1,", "geo:,2", "geo:a,b",
            "geo:1,2;crs=epsg:3857", "geo:0,0?q=calle+Mayor+3", "geo:1.2.3,4",
            "https://x.com/?p=geo:1,2", "xgeo:1,2", "urlgeo:1,2", "/geo:1,2", "=geo:1,2",
            "https://www.google.com/maps/@40.4168,-3.7038,16z", "https://maps.apple.com/?ll=40.4,-3.7",
            "https://osm.org/go/b_wQ2--", "https://www.openstreetmap.org/#map=14/94/1",
            "https://openstreetmap.org.evil.com/#map=14/1/1", "https://www.openstreetmap.org/?mlat=1&mlon=x",
            "geo:1" + "0".repeat(40) + ",2", "geo:NaN,1", "geo:1e5,1", "geo:Infinity,0",
        )) {
            assertTrue(Lugares.detectar(malo).isEmpty(), "no debería ser un lugar: $malo")
        }
        // Etiqueta con ')': se corta en el primer ')'.
        uno("geo:0,0?q=1,2(a)b)")!!.let { assertEquals("a", it.etiqueta) }
    }

    @Test
    fun soloLugarExigeUnaEtiquetaYUnGeoNadaMas() {
        assertNotNull(Lugares.soloLugar("geo:1,2"))
        assertNotNull(Lugares.soloLugar("  Casa \n geo:1,2?z=12 \n"))
        assertNull(Lugares.soloLugar("uno\ndos\ngeo:1,2"))
        assertNull(Lugares.soloLugar("geo:1,2\nadiós"))
        assertNull(Lugares.soloLugar("geo:1,2 y más"))
        assertNull(Lugares.soloLugar("geo:3,4\ngeo:1,2"))
        assertNull(Lugares.soloLugar("https://www.openstreetmap.org/#map=1/2/3"))
    }

    @Test
    fun losEnlacesDeSalida() {
        val l = Lugares.soloLugar("Sol\ngeo:40.41681,-3.70380?z=16")!!
        assertEquals("geo:40.41681,-3.70380?z=16", Lugares.geoUri(l))
        assertEquals("https://www.openstreetmap.org/?mlat=40.41681&mlon=-3.70380#map=16/40.41681/-3.70380", Lugares.enlaceOsm(l))
        assertEquals(15, Lugares.soloLugar("geo:1,2")!!.zoomOPorDefecto)
    }

    /** §12: 100 000 cadenas al azar y mutaciones de las buenas: nunca una excepción, nunca un lugar fuera de rango. */
    @Test
    fun fuzzingDelDetector() {
        val r = Random(20261024)
        val buenas = listOf(
            "geo:40.4168,-3.7038?z=16", "Quedamos aquí\ngeo:40.4168,-3.7038?z=16", "geo:0,0?q=40.4168,-3.7038(Sol)",
            "geo:48.2010,16.3695,183;u=40", "https://www.openstreetmap.org/?mlat=40.4168&mlon=-3.7038#map=16/40.4168/-3.7038",
            "https://www.openstreetmap.org/#map=14/40.41/-3.70",
        )
        val alfabeto = "geo:0123456789.,-+;=?&()#/%zuqcrsmlatonhpw \n\t)(«»\"'éñ中".toCharArray()
        var vistos = 0
        repeat(100_000) { i ->
            val s = if (i % 2 == 0) {
                val b = StringBuilder(buenas[r.nextInt(buenas.size)])
                repeat(1 + r.nextInt(4)) {
                    when (r.nextInt(3)) {
                        0 -> if (b.isNotEmpty()) b.deleteAt(r.nextInt(b.length))
                        1 -> b.insert(r.nextInt(b.length + 1), alfabeto[r.nextInt(alfabeto.size)])
                        else -> if (b.isNotEmpty()) b.set(r.nextInt(b.length), alfabeto[r.nextInt(alfabeto.size)])
                    }
                }
                b.toString()
            } else {
                CharArray(r.nextInt(80)) { alfabeto[r.nextInt(alfabeto.size)] }.concatToString()
            }
            for (c in Lugares.detectar(s)) {
                vistos++
                val l = c.lugar
                assertTrue(l.lat in -90.0..90.0 && l.lon in -180.0..180.0, "fuera de rango en «$s»")
                assertTrue(l.zoom == null || l.zoom in Proyeccion.ZOOM_LUGAR_MIN..Proyeccion.ZOOM_LUGAR_MAX)
                assertTrue((l.etiqueta?.length ?: 0) <= Lugares.ETIQUETA_MAX)
                assertTrue(c.inicio in 0 until c.fin && c.fin <= s.length, "rango malo en «$s»")
            }
            Lugares.soloLugar(s)
        }
        assertTrue(vistos > 1000, "el fuzzing tiene que encontrar lugares, no solo basura: $vistos")
    }
}
