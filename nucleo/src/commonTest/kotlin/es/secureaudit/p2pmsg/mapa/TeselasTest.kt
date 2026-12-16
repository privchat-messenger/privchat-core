package es.secureaudit.p2pmsg.mapa

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** docs/diseno-lugar-en-mapa.md §7.2 (plantilla), §2 de los números (qué se pide) y §4 (imagen ajena). */
class TeselasTest {

    private fun motivo(s: String) = (PlantillaTeselas.analizar(s) as? PlantillaTeselas.Resultado.Invalida)?.motivo

    @Test
    fun plantillasQueValen() {
        val p = assertIs<PlantillaTeselas.Resultado.Valida>(PlantillaTeselas.analizar(" https://teselas.ejemplo.org/{z}/{x}/{y}.png ")).plantilla
        assertTrue(p.tls); assertEquals("teselas.ejemplo.org", p.host); assertEquals(443, p.puerto)
        assertEquals("/16/32093/24711.png", p.rutaDe(Tesela(16, 32093, 24711)))
        val o = assertIs<PlantillaTeselas.Resultado.Valida>(
            PlantillaTeselas.analizar("http://ag66rlb5cb6mgjw6i6qymidb54b6krtif7azilugitdk75udnz5xhbad.onion:8080/t/{z}-{x}-{y}.jpg"),
        ).plantilla
        assertFalse(o.tls); assertTrue(o.esOnion); assertEquals(8080, o.puerto); assertEquals("/t/1-0-1.jpg", o.rutaDe(Tesela(1, 0, 1)))
        // tile.openstreetmap.org ni se prohíbe ni se sugiere (Apéndice B 4).
        assertIs<PlantillaTeselas.Resultado.Valida>(PlantillaTeselas.analizar("https://tile.openstreetmap.org/{z}/{x}/{y}.png"))
    }

    @Test
    fun plantillasQueNo() {
        assertEquals(PlantillaTeselas.Motivo.VACIA, motivo(""))
        assertEquals(PlantillaTeselas.Motivo.HTTP_CLARO, motivo("http://teselas.ejemplo.org/{z}/{x}/{y}.png"))
        assertEquals(PlantillaTeselas.Motivo.ESQUEMA, motivo("ftp://a.org/{z}/{x}/{y}"))
        assertEquals(PlantillaTeselas.Motivo.ESQUEMA, motivo("teselas.org/{z}/{x}/{y}"))
        assertEquals(PlantillaTeselas.Motivo.SUBDOMINIOS, motivo("https://{s}.tile.org/{z}/{x}/{y}.png"))
        assertEquals(PlantillaTeselas.Motivo.PARAMETROS, motivo("https://a.org/{z}/{x}/{y}.png?apikey=abc"))
        assertEquals(PlantillaTeselas.Motivo.PARAMETROS, motivo("https://a.org/{z}/{x}/{y}.png#x"))
        assertEquals(PlantillaTeselas.Motivo.USUARIO, motivo("https://yo:clave@a.org/{z}/{x}/{y}.png"))
        assertEquals(PlantillaTeselas.Motivo.MARCADORES, motivo("https://a.org/{z}/{x}.png"))
        assertEquals(PlantillaTeselas.Motivo.MARCADORES, motivo("https://a.org/{z}/{x}/{y}/{y}.png"))
        assertEquals(PlantillaTeselas.Motivo.MARCADORES, motivo("https://a.org/{z}/{x}/{y}/{apikey}.png"))
        assertEquals(PlantillaTeselas.Motivo.PUERTO, motivo("https://a.org:99999/{z}/{x}/{y}"))
        assertEquals(PlantillaTeselas.Motivo.HOST, motivo("https://a..org/{z}/{x}/{y}"))
        assertEquals(PlantillaTeselas.Motivo.HOST, motivo("https://localhost/{z}/{x}/{y}"))
        assertEquals(PlantillaTeselas.Motivo.ESQUEMA, motivo("https://a.org/{z}/{x}/{y}\r\nX: y"))
        assertEquals(PlantillaTeselas.Motivo.LARGA, motivo("https://a.org/" + "a".repeat(600) + "{z}{x}{y}"))
    }

    /** Un teléfono de 412×915 dp: 3×5 = 15 visibles como mucho, 35 con el anillo; nunca más. */
    @Test
    fun loQueSePideParaUnaPantallaDeTelefono() {
        var maxVis = 0
        var maxAnillo = 0
        for (z in 3..18) for (dx in listOf(0.0, 37.5, 128.0, 200.0, 255.9)) for (dy in listOf(0.0, 64.0, 190.0)) {
            val (cx, cy) = Proyeccion.aPixel(40.4168, -3.7038, z)
            val vis = VistaTeselas.visibles(cx + dx, cy + dy, z, 412.0, 915.0)
            val todo = VistaTeselas.conAnillo(cx + dx, cy + dy, z, 412.0, 915.0)
            assertEquals(vis, todo.take(vis.size), "las visibles van primero")
            assertEquals(todo.size, todo.toSet().size, "sin repetidas")
            maxVis = maxOf(maxVis, vis.size)
            maxAnillo = maxOf(maxAnillo, todo.size)
            assertTrue(todo.all { it.z == z }, "ningún zoom vecino")
        }
        assertEquals(15, maxVis)
        assertEquals(35, maxAnillo)
        // Centrada en una junta de teselas, exactamente 15 y 35.
        val c = 256.0 * 1000 + 128
        assertEquals(15, VistaTeselas.visibles(c, 256.0 * 800 + 128, 12, 412.0, 915.0).size)
        assertEquals(35, VistaTeselas.conAnillo(c, 256.0 * 800 + 128, 12, 412.0, 915.0).size)
        // Y alineada con la junta: 2×4 y 4×6.
        assertEquals(8, VistaTeselas.visibles(256.0 * 1000 + 206, 256.0 * 800 + 457.5, 12, 412.0, 915.0).size)
    }

    @Test
    fun laPrimeraEsLaDelCentroYLaYNoSaleDelMundo() {
        val (cx, cy) = Proyeccion.aPixel(40.4168, -3.7038, 16)
        assertEquals(Proyeccion.teselaDe(40.4168, -3.7038, 16), VistaTeselas.visibles(cx, cy, 16, 412.0, 915.0).first())
        // Arriba del todo a zoom 2: ninguna fila negativa; a lo ancho, una vuelta como mucho.
        val arriba = VistaTeselas.conAnillo(512.0, 10.0, 2, 3000.0, 915.0)
        assertTrue(arriba.all { it.y >= 0 && it.x in 0..3 })
        assertEquals(arriba.size, arriba.toSet().size)
    }

    private fun png(w: Int, h: Int): ByteArray {
        val b = ByteArray(33)
        byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 0x0D, 0x0A, 0x1A, 0x0A).copyInto(b)
        b[11] = 13
        "IHDR".encodeToByteArray().copyInto(b, 12)
        fun put(i: Int, v: Int) { b[i] = (v ushr 24).toByte(); b[i + 1] = (v ushr 16).toByte(); b[i + 2] = (v ushr 8).toByte(); b[i + 3] = v.toByte() }
        put(16, w); put(20, h)
        return b
    }

    private fun jpeg(w: Int, h: Int): ByteArray = byteArrayOf(
        0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0, 4, 0, 0,
        0xFF.toByte(), 0xC0.toByte(), 0, 11, 8, (h ushr 8).toByte(), h.toByte(), (w ushr 8).toByte(), w.toByte(), 1, 0, 0, 0,
    )

    @Test
    fun imagenAjenaSeMiraAntesDeDecodificar() {
        assertTrue(ImagenTesela.aceptable(png(256, 256)))
        assertTrue(ImagenTesela.aceptable(jpeg(256, 256)))
        assertFalse(ImagenTesela.aceptable(png(20_000, 20_000)), "PNG que declara 20 000×20 000")
        assertFalse(ImagenTesela.aceptable(png(512, 512)), "teselas de 512: no en v1")
        assertFalse(ImagenTesela.aceptable(jpeg(256, 300)))
        assertFalse(ImagenTesela.aceptable(png(256, 256).copyOf(20)), "truncado")
        assertFalse(ImagenTesela.aceptable(png(256, 256) + ByteArray(5 * 1024 * 1024)), "PNG de 5 MB")
        assertFalse(ImagenTesela.aceptable(ByteArray(0)))
        assertFalse(ImagenTesela.aceptable("<html>403</html>".encodeToByteArray()))
        assertFalse(ImagenTesela.aceptable(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())), "JPEG sin SOF")
        // WebP (RIFF): no en v1.
        assertFalse(ImagenTesela.aceptable("RIFF\u0000\u0000\u0000\u0000WEBPVP8 ".encodeToByteArray()))
        val r = kotlin.random.Random(7)
        repeat(20_000) { ImagenTesela.aceptable(r.nextBytes(r.nextInt(64))) }
    }
}
