package es.secureaudit.p2pmsg.escaner

import es.secureaudit.p2pmsg.comun.FuenteBytes

/*
 * El PDF del escáner de documentos (docs/diseno-escaner-pdf.md §4): una
 * página por imagen y cada imagen como **JPEG tal cual** (`/DCTDecode`, sin
 * recomprimir). Nada más: ni fuentes, ni texto, ni JavaScript, ni
 * formularios, ni metadatos salvo el título. Es lo más pequeño y aburrido que
 * un lector de PDF sabe abrir, y por tanto lo menos atacable, y lo mismo en
 * Android, el escritorio y el iPhone (`android.graphics.pdf.PdfDocument`
 * recomprime y no existe en los otros dos).
 *
 * Se escribe **en flujo**: todo lo que no son las imágenes se conoce antes
 * de empezar (las tablas de posiciones solo necesitan el tamaño de cada
 * JPEG), así que el tamaño total se sabe sin generar nada y el documento sale
 * leyendo una página cada vez. Un documento de 300 páginas no tiene que estar
 * entero en memoria nunca; es lo que pide `sendAttachmentStream`, que quiere
 * el tamaño exacto por adelantado.
 */

/** Lo que dice la cabecera de un JPEG, sin descodificarlo. */
class InfoJpeg(val ancho: Int, val alto: Int, val componentes: Int)

object Jpeg {
    /**
     * Ancho, alto y número de componentes, leídos del marcador SOF. null si
     * no es un JPEG o no se llega al SOF antes de los datos de imagen.
     */
    fun info(b: ByteArray): InfoJpeg? {
        if (b.size < 4 || b[0] != 0xFF.toByte() || b[1] != 0xD8.toByte()) return null
        var i = 2
        while (i + 3 < b.size) {
            if (b[i] != 0xFF.toByte()) return null
            // Los FF de relleno entre marcadores son legales.
            var m = b[i + 1].toInt() and 0xFF
            while (m == 0xFF && i + 2 < b.size) {
                i++
                m = b[i + 1].toInt() and 0xFF
            }
            i += 2
            if (m == 0x01 || m in 0xD0..0xD7) continue
            if (m == 0xD9 || m == 0xDA) return null
            if (i + 1 >= b.size) return null
            val largo = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            if (largo < 2) return null
            val esSof = m in 0xC0..0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC
            if (esSof) {
                if (i + 7 >= b.size) return null
                val alto = ((b[i + 3].toInt() and 0xFF) shl 8) or (b[i + 4].toInt() and 0xFF)
                val ancho = ((b[i + 5].toInt() and 0xFF) shl 8) or (b[i + 6].toInt() and 0xFF)
                val comp = b[i + 7].toInt() and 0xFF
                if (ancho <= 0 || alto <= 0) return null
                return InfoJpeg(ancho, alto, comp)
            }
            i += largo
        }
        return null
    }
}

/**
 * Una página del PDF: sus medidas (de la cabecera del JPEG), cuántos bytes
 * ocupa y cómo leerla. [leer] se llama una sola vez por cada vez que se
 * recorre el documento y tiene que devolver exactamente [bytes] bytes.
 */
class PaginaPdf(
    val ancho: Int,
    val alto: Int,
    val componentes: Int,
    val bytes: Long,
    val leer: () -> ByteArray,
) {
    companion object {
        /** Una página que ya está en memoria. */
        fun deJpeg(jpeg: ByteArray): PaginaPdf {
            val info = Jpeg.info(jpeg) ?: throw IllegalArgumentException("no es un JPEG")
            return PaginaPdf(info.ancho, info.alto, info.componentes, jpeg.size.toLong()) { jpeg }
        }
    }
}

/** Un PDF ya calculado: su tamaño exacto y un flujo que lo produce desde el principio. */
class DocumentoPdf internal constructor(private val trozos: List<Trozo>) {
    val tamano: Long = trozos.sumOf { it.largo }

    /** El documento entero, de principio a fin; se puede abrir más de una vez. */
    fun abrir(): FuenteBytes = FlujoPdf(trozos)

    /** El documento en memoria (para los que caben: ver `EscanerPdf.EN_MEMORIA`). */
    fun enMemoria(): ByteArray {
        require(tamano <= Int.MAX_VALUE) { "demasiado grande para memoria" }
        val salida = ByteArray(tamano.toInt())
        var pos = 0
        for (t in trozos) {
            val datos = t.datos()
            check(datos.size.toLong() == t.largo) { "la página no mide lo anunciado" }
            datos.copyInto(salida, pos)
            pos += datos.size
        }
        return salida
    }
}

internal class Trozo(val largo: Long, val datos: () -> ByteArray)

/** El PDF en flujo: un trozo cada vez, y cada página se lee solo cuando le toca. */
private class FlujoPdf(private val trozos: List<Trozo>) : FuenteBytes() {
    private var indice = 0
    private var actual: ByteArray? = null
    private var pos = 0

    private fun asegurar(): Boolean {
        while (actual == null || pos >= actual!!.size) {
            if (indice >= trozos.size) return false
            val t = trozos[indice++]
            val datos = t.datos()
            // Si una página midiera otra cosa, todas las posiciones de la
            // tabla serían mentira y el PDF no abriría: mejor cortar aquí.
            if (datos.size.toLong() != t.largo) throw IllegalStateException("la página no mide lo anunciado")
            actual = datos
            pos = 0
        }
        return true
    }

    override fun read(): Int {
        if (!asegurar()) return -1
        return actual!![pos++].toInt() and 0xFF
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        if (!asegurar()) return -1
        val a = actual!!
        val n = minOf(len, a.size - pos)
        a.copyInto(b, off, pos, pos + n)
        pos += n
        return n
    }

    override fun close() {
        actual = null
        indice = trozos.size
    }
}

object EscritorPdf {
    /**
     * El lado largo de cada página, en puntos: el de un A4 (297 mm). Se fija
     * el tamaño de impresión y no los píxeles por pulgada para que un
     * documento salga del tamaño de un folio lo haya hecho el móvil que sea.
     */
    const val LADO_LARGO_PT = 842.0

    /**
     * Calcula el documento sin leer ninguna imagen. [titulo] es lo único
     * que lleva de metadatos (el nombre del archivo): ni `/Producer`, ni
     * `/Author`, ni fechas (§5 del diseño).
     */
    fun preparar(paginas: List<PaginaPdf>, titulo: String): DocumentoPdf {
        require(paginas.isNotEmpty()) { "un PDF sin páginas" }
        for (p in paginas) require(p.componentes == 1 || p.componentes == 3) { "JPEG de ${p.componentes} componentes" }
        val trozos = ArrayList<Trozo>()
        val posiciones = LongArray(3 + 3 * paginas.size + 1)
        var pos = 0L
        fun literal(texto: String) {
            val b = texto.encodeToByteArray()
            trozos += Trozo(b.size.toLong()) { b }
            pos += b.size
        }
        fun binario(b: ByteArray) {
            trozos += Trozo(b.size.toLong()) { b }
            pos += b.size
        }
        // Cabecera, con la línea de bytes altos que dice «esto es binario» a
        // los programas que adivinan.
        literal("%PDF-1.4\n")
        binario(byteArrayOf('%'.code.toByte(), 0xE2.toByte(), 0xE3.toByte(), 0xCF.toByte(), 0xD3.toByte(), '\n'.code.toByte()))

        // Objetos 1 (catálogo), 2 (árbol de páginas) y 3 (información); luego
        // por cada página i: 4+3i la página, 5+3i su contenido, 6+3i la imagen.
        fun objPagina(i: Int) = 4 + 3 * i
        posiciones[1] = pos
        literal("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
        posiciones[2] = pos
        literal(
            "2 0 obj\n<< /Type /Pages /Kids [" +
                paginas.indices.joinToString(" ") { "${objPagina(it)} 0 R" } +
                "] /Count ${paginas.size} >>\nendobj\n",
        )
        posiciones[3] = pos
        literal("3 0 obj\n<< /Title ${textoPdf(titulo)} >>\nendobj\n")

        paginas.forEachIndexed { i, p ->
            val escala = LADO_LARGO_PT / maxOf(p.ancho, p.alto)
            val w = puntos(p.ancho * escala)
            val h = puntos(p.alto * escala)
            val nPag = objPagina(i)
            posiciones[nPag] = pos
            literal(
                "$nPag 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 $w $h] " +
                    "/Resources << /XObject << /Im0 ${nPag + 2} 0 R >> >> /Contents ${nPag + 1} 0 R >>\nendobj\n",
            )
            val dibujo = "q $w 0 0 $h 0 0 cm /Im0 Do Q"
            posiciones[nPag + 1] = pos
            literal("${nPag + 1} 0 obj\n<< /Length ${dibujo.length} >>\nstream\n$dibujo\nendstream\nendobj\n")
            posiciones[nPag + 2] = pos
            val espacio = if (p.componentes == 1) "/DeviceGray" else "/DeviceRGB"
            literal(
                "${nPag + 2} 0 obj\n<< /Type /XObject /Subtype /Image /Width ${p.ancho} /Height ${p.alto} " +
                    "/ColorSpace $espacio /BitsPerComponent 8 /Filter /DCTDecode /Length ${p.bytes} >>\nstream\n",
            )
            trozos += Trozo(p.bytes, p.leer)
            pos += p.bytes
            literal("\nendstream\nendobj\n")
        }

        val nObjetos = 3 + 3 * paginas.size
        val inicioTabla = pos
        val tabla = StringBuilder()
        tabla.append("xref\n0 ${nObjetos + 1}\n0000000000 65535 f \n")
        for (n in 1..nObjetos) tabla.append(diezCifras(posiciones[n])).append(" 00000 n \n")
        tabla.append("trailer\n<< /Size ${nObjetos + 1} /Root 1 0 R /Info 3 0 R >>\nstartxref\n$inicioTabla\n%%EOF\n")
        literal(tabla.toString())
        return DocumentoPdf(trozos)
    }

    /** Un número de puntos con dos decimales, sin depender del idioma del sistema. */
    private fun puntos(v: Double): String {
        val centesimas = kotlin.math.round(v * 100).toLong()
        val resto = centesimas % 100
        return "${centesimas / 100}." + (if (resto < 10) "0" else "") + resto
    }

    private fun diezCifras(n: Long): String = n.toString().padStart(10, '0')

    /**
     * Un texto como cadena hexadecimal UTF-16BE con su marca: es la forma
     * que todos los lectores entienden para cualquier idioma (el nombre
     * puede ir en ruso o en chino) y no hay nada que escapar.
     */
    internal fun textoPdf(s: String): String {
        val hex = "0123456789ABCDEF"
        val sb = StringBuilder("<FEFF")
        for (c in s) {
            val v = c.code
            sb.append(hex[(v shr 12) and 0xF]).append(hex[(v shr 8) and 0xF])
                .append(hex[(v shr 4) and 0xF]).append(hex[v and 0xF])
        }
        return sb.append('>').toString()
    }
}
