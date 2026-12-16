package es.secureaudit.p2pmsg.escaner

import kotlin.math.abs
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * El escáner en código común, sin AWT ni ImageIO: corre en la JVM y en el
 * simulador del iPhone (`iosSimulatorArm64Test`), que es donde se ve que
 * Kotlin/Native hace lo mismo con los píxeles y con el PDF. La hoja se pinta
 * a mano (un cuadrilátero relleno con renglones) sobre una «mesa» con ruido.
 */
class EscanerComunTest {

    private val esquinas = listOf(Punto(0.28, 0.12), Punto(0.80, 0.18), Punto(0.74, 0.90), Punto(0.20, 0.84))

    /** ¿Está (x, y) dentro del cuadrilátero? (cruce de rayos) */
    private fun dentro(x: Double, y: Double, q: List<Punto>): Boolean {
        var si = false
        var j = q.size - 1
        for (i in q.indices) {
            val a = q[i]; val b = q[j]
            if ((a.y > y) != (b.y > y) && x < (b.x - a.x) * (y - a.y) / (b.y - a.y) + a.x) si = !si
            j = i
        }
        return si
    }

    private fun escena(w: Int, h: Int): Raster {
        val rnd = Random(3)
        val q = esquinas.map { Punto(it.x * w, it.y * h) }
        val px = IntArray(w * h) { i ->
            val x = (i % w) + 0.5; val y = (i / w) + 0.5
            val ruido = rnd.nextInt(-6, 7)
            if (dentro(x, y, q)) {
                // Renglones: franjas oscuras en coordenadas de la hoja (aprox.).
                val t = (y - q[0].y) / (q[3].y - q[0].y)
                val renglon = t in 0.15..0.85 && ((t * 40).toInt() % 2 == 0) && x > q[0].x + 0.12 * (q[1].x - q[0].x) && x < q[0].x + 0.7 * (q[1].x - q[0].x)
                val v = if (renglon) 40 else 240
                Raster.argb(v + ruido, v + ruido, v - 4 + ruido)
            } else {
                Raster.argb(115 + ruido, 78 + ruido, 50 + ruido)
            }
        }
        return Raster(w, h, px)
    }

    @Test
    fun laHojaSeEncuentraSeEnderezaYAcabaEnUnPdf() {
        val foto = escena(480, 640)
        val q = assertNotNull(Bordes.detectar(foto), "la hoja tiene que encontrarse")
        val error = q.esquinas.zip(esquinas).maxOf { (a, b) -> maxOf(abs(a.x - b.x), abs(a.y - b.y)) }
        assertTrue(error < 0.04, "error de esquina $error")

        val hoja = Perspectiva.enderezar(foto, q, 800)
        assertTrue(hoja.alto > hoja.ancho, "la hoja es vertical: ${hoja.ancho}x${hoja.alto}")
        // Lo de fuera de la hoja (la mesa marrón) no puede quedar en las esquinas.
        for ((x, y) in listOf(2 to 2, hoja.ancho - 3 to 2, 2 to hoja.alto - 3, hoja.ancho - 3 to hoja.alto - 3)) {
            val p = hoja.pixeles[y * hoja.ancho + x]
            assertTrue(((p shr 16) and 0xFF) > 180 && (p and 0xFF) > 170, "esquina ($x,$y) de mesa: ${p.toString(16)}")
        }
        val doc = Filtros.documento(hoja)
        val blancos = doc.pixeles.count { (it and 0xFFFFFF) == 0xFFFFFF }
        assertTrue(blancos > doc.pixeles.size / 2, "fondo blanco: $blancos")
        val negros = doc.pixeles.count { (it and 0xFFFFFF) == 0 }
        assertTrue(negros > doc.pixeles.size / 50, "con tinta: $negros")
    }

    /** Un «JPEG» mínimo: lo justo para que la cabecera diga sus medidas (el PDF no lo descodifica). */
    private fun jpegFalso(w: Int, h: Int, comp: Int, relleno: Int): ByteArray {
        val sof = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(),
            0xFF.toByte(), 0xE0.toByte(), 0, 4, 0, 0,
            0xFF.toByte(), 0xC0.toByte(), 0, (8 + 3 * comp).toByte(), 8,
            (h shr 8).toByte(), h.toByte(), (w shr 8).toByte(), w.toByte(), comp.toByte(),
        ) + ByteArray(3 * comp)
        return sof + ByteArray(relleno) { (it * 7).toByte() } + byteArrayOf(0xFF.toByte(), 0xD9.toByte())
    }

    @Test
    fun elPdfEnFlujoEsIgualQueEnMemoriaYSuTablaCuadra() {
        val paginas = listOf(jpegFalso(1654, 2339, 3, 5000), jpegFalso(2339, 1654, 1, 70_000))
        val doc = EscritorPdf.preparar(paginas.map { PaginaPdf.deJpeg(it) }, "Prueba común")
        val memoria = doc.enMemoria()
        assertEquals(doc.tamano, memoria.size.toLong())
        val flujo = doc.abrir()
        val leido = ArrayList<Byte>()
        val buf = ByteArray(777)
        while (true) {
            val n = flujo.read(buf, 0, buf.size)
            if (n < 0) break
            for (i in 0 until n) leido += buf[i]
        }
        assertTrue(memoria.contentEquals(leido.toByteArray()))
        val texto = memoria.map { (it.toInt() and 0xFF).toChar() }.joinToString("")
        val inicio = Regex("startxref\n(\\d+)\n%%EOF\n$").find(texto)!!.groupValues[1].toInt()
        val lineas = texto.substring(inicio).split("\n")
        val n = lineas[1].split(" ")[1].toInt()
        for (k in 1 until n) {
            val pos = lineas[2 + k].substring(0, 10).toInt()
            assertTrue(texto.startsWith("$k 0 obj\n", pos), "objeto $k en $pos")
        }
        assertTrue(texto.contains("/ColorSpace /DeviceGray"))
        assertTrue(!texto.contains("/Producer") && !texto.contains("/CreationDate"))
    }
}
