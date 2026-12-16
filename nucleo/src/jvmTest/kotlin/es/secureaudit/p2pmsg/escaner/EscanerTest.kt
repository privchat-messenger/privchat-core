package es.secureaudit.p2pmsg.escaner

import java.awt.BasicStroke
import java.awt.Color
import java.awt.GradientPaint
import java.awt.Polygon
import java.awt.RenderingHints
import java.awt.geom.AffineTransform
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import javax.imageio.IIOImage
import javax.imageio.ImageIO
import javax.imageio.ImageWriteParam
import javax.imageio.stream.MemoryCacheImageOutputStream
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin
import kotlin.random.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * El escáner de documentos (docs/diseno-escaner-pdf.md §8): el PDF tiene la
 * forma que dice la norma y ningún metadato salvo el título, la hoja se
 * encuentra en fotos de folios sobre mesas, y los filtros hacen lo que dicen.
 */
class EscanerTest {

    /** El códec de la JVM: el mismo ImageIO que usa el escritorio. */
    private val codec = object : CodecImagen {
        override fun descodificar(bytes: ByteArray, ladoMax: Int): Raster? {
            val img = ImageIO.read(ByteArrayInputStream(bytes)) ?: return null
            return deImagen(img).reducida(ladoMax)
        }

        override fun codificar(r: Raster, calidad: Int): ByteArray = jpeg(aImagen(r), calidad / 100f)
    }

    // ---------------------------------------------------------------- PDF

    @Test
    fun `la cabecera de un JPEG da ancho, alto y componentes`() {
        val j = jpeg(BufferedImage(321, 123, BufferedImage.TYPE_INT_RGB), 0.8f)
        val info = Jpeg.info(j)!!
        assertEquals(321, info.ancho)
        assertEquals(123, info.alto)
        assertEquals(3, info.componentes)
        val gris = jpeg(BufferedImage(40, 50, BufferedImage.TYPE_BYTE_GRAY), 0.8f)
        assertEquals(1, Jpeg.info(gris)!!.componentes)
        assertNull(Jpeg.info(byteArrayOf(1, 2, 3, 4, 5)))
        assertNull(Jpeg.info(j.copyOf(20)))
    }

    @Test
    fun `el PDF tiene sus paginas, su tabla de posiciones correcta y ningun metadato salvo el titulo`() {
        val paginas = listOf(
            jpeg(BufferedImage(1654, 2339, BufferedImage.TYPE_INT_RGB).also { pintar(it, Color.WHITE) }, 0.8f),
            jpeg(BufferedImage(2339, 1654, BufferedImage.TYPE_INT_RGB).also { pintar(it, Color.YELLOW) }, 0.8f),
            jpeg(BufferedImage(800, 600, BufferedImage.TYPE_BYTE_GRAY), 0.8f),
        )
        val titulo = "Contrato — Ñandú 合同 договор"
        val doc = EscritorPdf.preparar(paginas.map { PaginaPdf.deJpeg(it) }, titulo)
        val pdf = doc.enMemoria()
        assertEquals(doc.tamano, pdf.size.toLong())
        // El flujo produce exactamente lo mismo que la versión en memoria.
        assertArrayEquals(pdf, doc.abrir().readBytes())

        val texto = String(pdf, Charsets.ISO_8859_1)
        assertTrue(texto.startsWith("%PDF-1.4\n"))
        assertTrue(texto.endsWith("%%EOF\n"))
        for (prohibido in listOf("/Producer", "/Author", "/Creator", "/CreationDate", "/ModDate", "/JavaScript", "/JS", "/AA", "/OpenAction", "/Font", "/Metadata")) {
            assertFalse("el PDF no puede llevar $prohibido", texto.contains(prohibido))
        }
        assertTrue(texto.contains("/Title " + EscritorPdf.textoPdf(titulo)))
        assertEquals(3, Regex("/Type /Page ").findAll(texto).count())
        assertTrue(texto.contains("/Count 3"))
        assertTrue(texto.contains("/ColorSpace /DeviceGray"))

        // La tabla: cada entrada apunta exactamente al «n 0 obj» de su objeto.
        val inicio = Regex("startxref\n(\\d+)\n%%EOF\n$").find(texto)!!.groupValues[1].toInt()
        assertTrue(texto.startsWith("xref\n", inicio))
        val lineas = texto.substring(inicio).split("\n")
        val n = lineas[1].split(" ")[1].toInt()
        assertEquals(3 + 3 * 3 + 1, n)
        for (k in 1 until n) {
            val entrada = lineas[2 + k]
            assertEquals("entrada de 20 bytes con su salto", 19, entrada.length)
            val pos = entrada.substring(0, 10).toInt()
            assertTrue("objeto $k en $pos", texto.startsWith("$k 0 obj\n", pos))
        }
        // Cada imagen está tal cual, con la longitud declarada.
        val imagenes = Regex("/Filter /DCTDecode /Length (\\d+) >>\nstream\n").findAll(texto).toList()
        assertEquals(3, imagenes.size)
        imagenes.forEachIndexed { i, m ->
            val largo = m.groupValues[1].toInt()
            val desde = m.range.last + 1
            assertArrayEquals(paginas[i], pdf.copyOfRange(desde, desde + largo))
            assertTrue(texto.startsWith("\nendstream", desde + largo))
        }
        // Las medidas: el lado largo es el de un A4 (842 pt).
        assertTrue(texto.contains("/MediaBox [0 0 595.41 842.00]"))
        assertTrue(texto.contains("/MediaBox [0 0 842.00 595.41]"))
        val f = File(System.getProperty("java.io.tmpdir"), "escaner-prueba.pdf")
        f.writeBytes(pdf)
        println("PDF de prueba en ${f.absolutePath}")
    }

    @Test
    fun `una pagina que no mide lo anunciado corta el flujo`() {
        val j = jpeg(BufferedImage(10, 10, BufferedImage.TYPE_INT_RGB), 0.8f)
        val trampa = PaginaPdf(10, 10, 3, j.size.toLong()) { j.copyOf(j.size - 1) }
        val doc = EscritorPdf.preparar(listOf(trampa), "x")
        assertTrue(runCatching { doc.abrir().readBytes() }.isFailure)
        assertTrue(runCatching { doc.enMemoria() }.isFailure)
    }

    @Test
    fun `el nombre del archivo se limpia y acaba en pdf`() {
        assertEquals("Factura luz.pdf", EscanerPdf.nombreLimpio("  Factura luz.PDF ", "Documento"))
        assertEquals("a b c.pdf", EscanerPdf.nombreLimpio("a/b\\c", "Documento"))
        assertEquals("Documento.pdf", EscanerPdf.nombreLimpio("   ", "Documento"))
        assertEquals("x y.pdf", EscanerPdf.nombreLimpio("x\u0000y", "Documento"))
    }

    // --------------------------------------------- páginas cifradas en disco

    @Test
    fun `las paginas se guardan cifradas y el documento sale entero`() {
        val dir = Files.createTempDirectory("escaner").toFile()
        val paginas = PaginasEscaneadas(File(dir, "s"))
        val claro = jpeg(BufferedImage(1200, 1700, BufferedImage.TYPE_INT_RGB).also { pintar(it, Color(240, 230, 200)) }, 0.9f)
        val a = paginas.anadir(claro)
        val b = paginas.anadir(claro)
        // En disco no está el JPEG: ni su firma ni sus bytes.
        File(dir, "s").listFiles()!!.forEach { f ->
            val bytes = f.readBytes()
            assertFalse(bytes.size >= 2 && bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte())
            assertFalse(String(bytes, Charsets.ISO_8859_1).contains("JFIF"))
        }
        assertArrayEquals(claro, paginas.leer(a))
        var ultimo = -1
        val doc = paginas.preparar(listOf(a to 0, b to 1), FiltroEscaner.GRISES, codec, "Prueba") { hechas, _ -> ultimo = hechas }
        assertEquals(2, ultimo)
        val texto = String(doc.enMemoria(), Charsets.ISO_8859_1)
        assertTrue(texto.contains("/Width 1200 /Height 1700"))
        // La segunda página va girada un cuarto.
        assertTrue(texto.contains("/Width 1700 /Height 1200"))
        // Con otra clave (otro objeto, otro proceso) lo que hay en disco no se abre.
        val otro = PaginasEscaneadas(File(dir, "s"))
        assertTrue(runCatching { otro.leer(a) }.isFailure)
        paginas.cerrar()
        assertFalse(File(dir, "s").exists())
        dir.deleteRecursively()
    }

    // ------------------------------------------------------------ filtros

    @Test
    fun `el filtro documento deja blanco el fondo con sombra y negra la tinta`() {
        val w = 600; val h = 800
        val img = BufferedImage(w, h, BufferedImage.TYPE_INT_RGB)
        val g = img.createGraphics()
        // Papel con una sombra fuerte de izquierda a derecha.
        g.paint = GradientPaint(0f, 0f, Color(235, 235, 230), w.toFloat(), 0f, Color(120, 118, 110))
        g.fillRect(0, 0, w, h)
        g.color = Color(30, 30, 40)
        for (y in 100 until 700 step 40) g.fillRect(60, y, 480, 8)
        g.dispose()
        val r = Filtros.documento(deImagen(img))
        fun en(x: Int, y: Int) = r.pixeles[y * w + x] and 0xFFFFFF
        // Fondo claro y fondo en sombra: los dos blancos.
        assertEquals(0xFFFFFF, en(30, 30))
        assertEquals(0xFFFFFF, en(570, 30))
        assertEquals(0xFFFFFF, en(570, 120))
        // La tinta, en la zona clara y en la sombra: negra.
        assertEquals(0, en(100, 104))
        assertEquals(0, en(500, 104))
        val blancos = r.pixeles.count { (it and 0xFFFFFF) == 0xFFFFFF }
        assertTrue("casi todo blanco: $blancos de ${r.pixeles.size}", blancos > r.pixeles.size * 0.8)
    }

    @Test
    fun `el filtro color pone blanco el papel amarillento`() {
        val img = BufferedImage(200, 200, BufferedImage.TYPE_INT_RGB)
        val g = img.createGraphics()
        g.color = Color(210, 190, 140)
        g.fillRect(0, 0, 200, 200)
        g.color = Color(60, 50, 40)
        g.fillRect(20, 20, 160, 40)
        g.dispose()
        val r = Filtros.color(deImagen(img))
        val p = r.pixeles[150 * 200 + 100]
        assertTrue(((p shr 16) and 0xFF) > 245 && ((p shr 8) and 0xFF) > 245 && (p and 0xFF) > 245)
    }

    @Test
    fun `enderezar devuelve el rectangulo de la hoja`() {
        // Una hoja blanca con una marca roja en su esquina superior izquierda,
        // vista torcida; tras enderezar, la marca tiene que estar arriba a la izquierda.
        val esquinas = listOf(Punto(0.25, 0.15), Punto(0.80, 0.22), Punto(0.75, 0.85), Punto(0.18, 0.80))
        val img = escena(800, 1000, esquinas, Random(1), marca = true, texto = false, sombra = false, dedo = false)
        val q = Cuadrilatero(esquinas[0], esquinas[1], esquinas[2], esquinas[3])
        val r = Perspectiva.enderezar(deImagen(img), q, 1000)
        assertTrue(r.alto > r.ancho)
        val p = r.pixeles[(r.alto * 0.06).toInt() * r.ancho + (r.ancho * 0.06).toInt()]
        assertTrue("la marca roja arriba a la izquierda", ((p shr 16) and 0xFF) > 180 && ((p shr 8) and 0xFF) < 90)
        val centro = r.pixeles[(r.alto / 2) * r.ancho + r.ancho / 2]
        assertTrue("el centro blanco", (centro and 0xFF) > 200)
    }

    @Test
    fun `el cuadrilatero girado y ordenado`() {
        val q = Cuadrilatero.ordenar(listOf(Punto(0.9, 0.9), Punto(0.1, 0.1), Punto(0.1, 0.9), Punto(0.9, 0.1)))
        assertEquals(Punto(0.1, 0.1), q.a)
        assertEquals(Punto(0.9, 0.1), q.b)
        assertEquals(Punto(0.9, 0.9), q.c)
        assertEquals(Punto(0.1, 0.9), q.d)
        assertTrue(q.convexo())
        assertEquals(0.64, q.area(), 1e-9)
        val cruzado = Cuadrilatero(q.a, q.c, q.b, q.d)
        assertFalse(cruzado.convexo())
    }

    // ------------------------------------------------- detección de bordes

    /**
     * Veinte fotos sintéticas de un folio sobre una mesa: colores de mesa
     * distintos, ruido y vetas, el folio torcido y en perspectiva, con
     * texto, con sombra encima y a veces con un dedo sobre un borde, y
     * pasadas por JPEG como las de verdad. Cada esquina tiene que quedar a
     * menos del 3 % del lado.
     */
    @Test
    fun `encuentra la hoja en veinte fotos de folios sobre mesas`() {
        val rnd = Random(20261011)
        val mesas = listOf(Color(120, 80, 50), Color(60, 60, 65), Color(150, 140, 120), Color(40, 70, 110), Color(170, 60, 50))
        var aciertos = 0
        val errores = ArrayList<String>()
        val salida = File(System.getProperty("java.io.tmpdir"), "escaner-bordes").also { it.mkdirs() }
        for (caso in 0 until 20) {
            val w = if (caso % 3 == 0) 640 else 480
            val h = if (caso % 3 == 0) 480 else 640
            val esquinas = hojaAlAzar(rnd, w, h)
            val img = escena(
                w, h, esquinas, rnd, mesa = mesas[caso % mesas.size],
                texto = true, sombra = caso % 2 == 0, dedo = caso % 4 == 1,
            )
            val foto = ImageIO.read(ByteArrayInputStream(jpeg(img, 0.75f)))
            val q = Bordes.detectar(deImagen(foto))
            val esperado = Cuadrilatero.ordenar(esquinas)
            val error = q?.esquinas?.zip(esperado.esquinas)?.maxOf { (a, b) -> maxOf(abs(a.x - b.x), abs(a.y - b.y)) }
            if (error != null && error < 0.03) aciertos++ else {
                errores += "caso $caso: error=${error ?: "sin hoja"}"
                ImageIO.write(foto, "png", File(salida, "fallo-$caso.png"))
            }
        }
        println("Bordes: $aciertos de 20; ${errores.joinToString("; ")}")
        assertEquals("fallos: $errores (imágenes en $salida)", 20, aciertos)
    }

    /**
     * La tubería entera, como la usa la pantalla: tres fotos de folios
     * torcidos, la hoja detectada, enderezada y con un filtro distinto cada
     * una, y el PDF en el temporal para abrirlo con un lector de verdad.
     */
    @Test
    fun `de tres fotos torcidas a un pdf que se puede abrir`() {
        val rnd = Random(99)
        val dir = Files.createTempDirectory("escaner-real").toFile()
        val paginas = PaginasEscaneadas(File(dir, "s"))
        val orden = (0 until 3).map { i ->
            val esquinas = hojaAlAzar(rnd, 1200, 1600)
            val img = escena(1200, 1600, esquinas, rnd, mesa = listOf(Color(120, 80, 50), Color(60, 60, 65), Color(150, 140, 120))[i], marca = true, sombra = i == 1)
            val foto = codec.descodificar(jpeg(img, 0.85f), EscanerPdf.LADO_FOTO)!!
            val q = Bordes.detectar(foto)
            assertNotNull("la hoja $i se encuentra", q)
            val hoja = Perspectiva.enderezar(foto, q!!, EscanerPdf.LADO_PAGINA)
            paginas.anadir(codec.codificar(hoja, 95)) to 0
        }
        // Preparar otra vez invalida el documento anterior (sus ficheros se
        // borran): cada uno se escribe antes de preparar el siguiente.
        var anterior: DocumentoPdf? = null
        for (filtro in FiltroEscaner.values()) {
            val d = paginas.preparar(orden, filtro, codec, "Prueba ${filtro.name}")
            val f = File(System.getProperty("java.io.tmpdir"), "escaner-real-${filtro.name.lowercase()}.pdf")
            f.writeBytes(d.enMemoria())
            println("PDF real en ${f.absolutePath} (${f.length()} bytes)")
            anterior?.let { viejo -> assertTrue(runCatching { viejo.enMemoria() }.isFailure) }
            anterior = d
        }
        paginas.cerrar()
        dir.deleteRecursively()
    }

    @Test
    fun `sin hoja no inventa una`() {
        val rnd = Random(7)
        // Una mesa con vetas y nada encima.
        val img = BufferedImage(640, 480, BufferedImage.TYPE_INT_RGB)
        val g = img.createGraphics()
        g.color = Color(120, 80, 50)
        g.fillRect(0, 0, 640, 480)
        g.dispose()
        ruido(img, rnd, 12)
        assertNull(Bordes.detectar(deImagen(img)))
    }

    /**
     * La escena virtual de la cámara del emulador (una habitación con
     * estantería, tele y alfombra), tal como la vio el escáner el 11-10: con
     * rectas de sobra pero sin ninguna hoja. Antes de la prueba de polaridad
     * el detector se inventaba una y el disparo automático saltaba solo.
     */
    @Test
    fun `en una habitacion sin papel no hay hoja`() {
        val bytes = javaClass.getResourceAsStream("/escaner/habitacion-sin-hoja.jpg")!!.readBytes()
        val foto = codec.descodificar(bytes, EscanerPdf.LADO_FOTO)!!
        assertNull(Bordes.detectar(foto))
        // Y también a la resolución de la vista previa y a la del recorte.
        assertNull(Bordes.detectar(foto.reducida(640)))
        assertNull(Bordes.detectar(foto.reducida(1280)))
    }

    @Test
    fun `la estabilidad dispara tras un segundo quieto`() {
        val e = Estabilidad()
        val q = Cuadrilatero.marco()
        assertFalse(e.observar(q, 0))
        assertFalse(e.observar(q, 500))
        assertTrue(e.observar(q, 1000))
        // Un movimiento reinicia la cuenta.
        val movido = q.con(0, Punto(0.2, 0.2))
        assertFalse(e.observar(movido, 1100))
        assertFalse(e.observar(movido, 1900))
        assertTrue(e.observar(movido, 2100))
        assertFalse(e.observar(null, 2200))
    }

    // ------------------------------------------------------------ ayudas

    private fun hojaAlAzar(rnd: Random, w: Int, h: Int): List<Punto> {
        // Un folio A4 (1:1,414) torcido hasta ±25° y con algo de perspectiva.
        val ang = (rnd.nextDouble() - 0.5) * 50 * Math.PI / 180
        val escala = 0.55 + rnd.nextDouble() * 0.25
        val alto = minOf(w, h) * escala * (if (h > w) 1.25 else 1.0)
        val ancho = alto / 1.414
        val cx = w / 2.0 + (rnd.nextDouble() - 0.5) * w * 0.1
        val cy = h / 2.0 + (rnd.nextDouble() - 0.5) * h * 0.1
        val pers = rnd.nextDouble() * 0.12
        val base = listOf(
            -ancho / 2 * (1 - pers) to -alto / 2, ancho / 2 * (1 - pers) to -alto / 2,
            ancho / 2 to alto / 2, -ancho / 2 to alto / 2,
        )
        return base.map { (x, y) ->
            Punto((cx + x * cos(ang) - y * sin(ang)) / w, (cy + x * sin(ang) + y * cos(ang)) / h)
        }
    }

    private fun escena(
        w: Int, h: Int, esquinas: List<Punto>, rnd: Random,
        mesa: Color = Color(120, 80, 50), marca: Boolean = false,
        texto: Boolean = true, sombra: Boolean = false, dedo: Boolean = false,
    ): BufferedImage {
        val img = BufferedImage(w, h, BufferedImage.TYPE_INT_RGB)
        val g = img.createGraphics()
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g.color = mesa
        g.fillRect(0, 0, w, h)
        // Vetas de la mesa.
        g.stroke = BasicStroke(1.5f)
        repeat(25) {
            val y = rnd.nextInt(h)
            g.color = Color((mesa.red * 0.85).toInt(), (mesa.green * 0.85).toInt(), (mesa.blue * 0.85).toInt())
            g.drawLine(0, y, w, y + rnd.nextInt(-20, 20))
        }
        val poly = Polygon(esquinas.map { (it.x * w).toInt() }.toIntArray(), esquinas.map { (it.y * h).toInt() }.toIntArray(), 4)
        g.color = Color(245, 244, 238)
        g.fillPolygon(poly)
        // El contenido de la hoja, en sus coordenadas: se proyecta con una afín aproximada.
        val o = esquinas[0]; val ux = esquinas[1]; val uy = esquinas[3]
        val t = AffineTransform(
            (ux.x - o.x) * w, (ux.y - o.y) * h, (uy.x - o.x) * w, (uy.y - o.y) * h, o.x * w, o.y * h,
        )
        val g2 = img.createGraphics()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.transform(t)
        if (texto) {
            g2.color = Color(40, 40, 50)
            var y = 0.12
            while (y < 0.88) {
                val largo = 0.5 + rnd.nextDouble() * 0.35
                g2.fill(java.awt.geom.Rectangle2D.Double(0.1, y, largo, 0.012))
                y += 0.035
            }
        }
        if (marca) {
            g2.color = Color(220, 30, 30)
            g2.fill(java.awt.geom.Rectangle2D.Double(0.0, 0.0, 0.15, 0.12))
        }
        g2.dispose()
        if (sombra) {
            g.paint = GradientPaint(0f, 0f, Color(0, 0, 0, 0), w.toFloat(), h * 0.4f, Color(0, 0, 0, 110))
            g.fillRect(0, 0, w, h)
        }
        if (dedo) {
            // Un dedo que tapa parte de un borde.
            val p = esquinas[2]; val q = esquinas[3]
            val fx = ((p.x + q.x) / 2 * w).toInt(); val fy = ((p.y + q.y) / 2 * h).toInt()
            g.color = Color(225, 175, 150)
            g.fillOval(fx - 18, fy - 10, 36, 90)
        }
        g.dispose()
        ruido(img, rnd, 6)
        return img
    }

    private fun ruido(img: BufferedImage, rnd: Random, amplitud: Int) {
        for (y in 0 until img.height) for (x in 0 until img.width) {
            val p = img.getRGB(x, y)
            val d = rnd.nextInt(-amplitud, amplitud + 1)
            val r = (((p shr 16) and 0xFF) + d).coerceIn(0, 255)
            val gg = (((p shr 8) and 0xFF) + d).coerceIn(0, 255)
            val b = ((p and 0xFF) + d).coerceIn(0, 255)
            img.setRGB(x, y, (r shl 16) or (gg shl 8) or b)
        }
    }

    private fun pintar(img: BufferedImage, c: Color) {
        val g = img.createGraphics()
        g.color = c
        g.fillRect(0, 0, img.width, img.height)
        g.dispose()
    }

    private fun deImagen(img: BufferedImage): Raster {
        val px = IntArray(img.width * img.height)
        img.getRGB(0, 0, img.width, img.height, px, 0, img.width)
        return Raster(img.width, img.height, px)
    }

    private fun aImagen(r: Raster): BufferedImage {
        val img = BufferedImage(r.ancho, r.alto, BufferedImage.TYPE_INT_RGB)
        img.setRGB(0, 0, r.ancho, r.alto, r.pixeles, 0, r.ancho)
        return img
    }

    private fun jpeg(img: BufferedImage, calidad: Float): ByteArray {
        val salida = ByteArrayOutputStream()
        val escritor = ImageIO.getImageWritersByFormatName("jpeg").next()
        MemoryCacheImageOutputStream(salida).use { flujo ->
            escritor.output = flujo
            val p = escritor.defaultWriteParam.apply {
                compressionMode = ImageWriteParam.MODE_EXPLICIT
                compressionQuality = calidad
            }
            escritor.write(null, IIOImage(img, null, null), p)
        }
        escritor.dispose()
        return salida.toByteArray()
    }

    @Suppress("unused")
    private fun distancia(a: Punto, b: Punto) = hypot(a.x - b.x, a.y - b.y)
}
