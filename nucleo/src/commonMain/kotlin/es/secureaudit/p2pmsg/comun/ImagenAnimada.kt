package es.secureaudit.p2pmsg.comun

/**
 * GIF y WebP animados, pegatinas (O99 de docs/diseno-apariencia.md, 14-11).
 *
 * La regla de siempre es «toda imagen se recomprime antes de salir» (el EXIF
 * de una foto lleva GPS y modelo de móvil). Un GIF recomprimido a JPEG se
 * queda en su primer fotograma, así que para los animados la regla se amplía,
 * no se quita: [limpiar] reescribe el fichero bloque a bloque y deja SOLO lo
 * que hace falta para pintarlo (paleta, fotogramas, tiempos, bucle). Fuera
 * comentarios, texto plano, XMP, EXIF, ICC y cualquier bloque desconocido.
 * Los fotogramas no se tocan: no hay calidad que perder.
 *
 * Código común (Android, PC, iPhone, bot): el mismo limpiador en todas partes.
 */
object ImagenAnimada {

    /** Tope de un GIF o WebP animado que se manda (los del teclado pesan cientos de KB). */
    const val MAX_BYTES = 8 * 1024 * 1024

    /** Prefijo del nombre de una pegatina: así la ve el que recibe, y una versión vieja la ve como foto. */
    const val PREFIJO_PEGATINA = "pegatina-"

    /** Prefijo del nombre de un GIF animado que se manda. */
    const val PREFIJO_GIF = "gif-"

    enum class Formato(val extension: String) { GIF("gif"), WEBP("webp") }

    fun esGif(b: ByteArray): Boolean =
        b.size >= 6 && b[0] == 'G'.code.toByte() && b[1] == 'I'.code.toByte() && b[2] == 'F'.code.toByte() &&
            b[3] == '8'.code.toByte() && (b[4] == '7'.code.toByte() || b[4] == '9'.code.toByte()) && b[5] == 'a'.code.toByte()

    fun esWebp(b: ByteArray): Boolean =
        b.size >= 12 && ascii(b, 0, 4) == "RIFF" && ascii(b, 8, 4) == "WEBP"

    /** true si es un GIF con más de un fotograma o un WebP con animación. */
    fun esAnimada(b: ByteArray): Boolean = when {
        esGif(b) -> runCatching { recorrerGif(b, null) >= 2 }.getOrDefault(false)
        esWebp(b) -> runCatching { webpAnimado(b) }.getOrDefault(false)
        else -> false
    }

    /** true si el nombre es el de una pegatina (prefijo [PREFIJO_PEGATINA]). */
    fun esPegatina(nombre: String): Boolean = nombre.substringAfterLast('/').startsWith(PREFIJO_PEGATINA)

    /**
     * El fichero sin nada más que lo que se pinta, o null si no es un GIF o
     * WebP bien formado (o se pasa de [MAX_BYTES]): mejor no mandarlo que
     * mandar algo que no se sabe qué lleva.
     */
    fun limpiar(b: ByteArray): Pair<Formato, ByteArray>? {
        if (b.size > MAX_BYTES) return null
        return runCatching {
            when {
                esGif(b) -> Formato.GIF to limpiarGif(b)
                esWebp(b) -> Formato.WEBP to limpiarWebp(b)
                else -> null
            }
        }.getOrNull()
    }

    // ---------- GIF ----------

    private fun limpiarGif(b: ByteArray): ByteArray {
        val salida = Salida(b.size)
        val fotogramas = recorrerGif(b, salida)
        require(fotogramas >= 1)
        return salida.bytes()
    }

    /**
     * Recorre el GIF y, si [salida] no es null, copia en ella lo que se queda.
     * Devuelve el número de fotogramas. Lanza si el fichero está mal formado.
     */
    private fun recorrerGif(b: ByteArray, salida: Salida?): Int {
        var i = 0
        fun copiar(desde: Int, hasta: Int) { salida?.escribir(b, desde, hasta) }
        fun byte(p: Int): Int { require(p < b.size); return b[p].toInt() and 0xFF }
        /** Salta sub-bloques (tamaño + datos) hasta el terminador 0; devuelve la posición tras él. */
        fun subbloques(desde: Int): Int {
            var p = desde
            while (true) {
                val n = byte(p)
                p += 1 + n
                require(p <= b.size)
                if (n == 0) return p
            }
        }
        // Cabecera (6) + descriptor de pantalla (7) + paleta global.
        require(b.size >= 13)
        val banderas = byte(10)
        var fin = 13
        if (banderas and 0x80 != 0) fin += 3 * (1 shl ((banderas and 0x07) + 1))
        require(fin <= b.size)
        copiar(0, fin)
        i = fin
        var fotogramas = 0
        while (true) {
            when (byte(i)) {
                0x3B -> { copiar(i, i + 1); return fotogramas } // final
                0x2C -> { // imagen
                    require(i + 10 <= b.size)
                    val f = byte(i + 9)
                    var p = i + 10
                    if (f and 0x80 != 0) p += 3 * (1 shl ((f and 0x07) + 1))
                    p += 1 // tamaño mínimo del código LZW
                    require(p <= b.size)
                    val hasta = subbloques(p)
                    copiar(i, hasta)
                    i = hasta
                    fotogramas++
                }
                0x21 -> { // extensión
                    val etiqueta = byte(i + 1)
                    val hasta = subbloques(i + 2)
                    val seQueda = when (etiqueta) {
                        0xF9 -> true // control gráfico: tiempos y transparencia
                        0xFF -> { // de aplicación: solo el bucle (NETSCAPE2.0 / ANIMEXTS1.0)
                            byte(i + 2) == 11 && ascii(b, i + 3, 11).let { it == "NETSCAPE2.0" || it == "ANIMEXTS1.0" }
                        }
                        else -> false // 0xFE comentario, 0x01 texto plano, y lo que no se conozca
                    }
                    if (seQueda) copiar(i, hasta)
                    i = hasta
                }
                else -> throw IllegalArgumentException("bloque GIF desconocido")
            }
        }
    }

    // ---------- WebP ----------

    private val TROZOS_WEBP = setOf("VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF")

    private fun limpiarWebp(b: ByteArray): ByteArray {
        val cuerpo = Salida(b.size)
        var tieneImagen = false
        trozosWebp(b) { nombre, desde, hasta ->
            if (nombre in TROZOS_WEBP) {
                val inicio = cuerpo.tam
                cuerpo.escribir(b, desde, hasta)
                if (nombre == "VP8X") {
                    // Banderas: fuera ICC (0x20), EXIF (0x08) y XMP (0x04), que ya no van.
                    cuerpo.poner(inicio + 8, (b[desde + 8].toInt() and 0x20.inv() and 0x08.inv() and 0x04.inv()).toByte())
                }
                if (nombre != "VP8X" && nombre != "ANIM") tieneImagen = true
            }
        }
        require(tieneImagen)
        val c = cuerpo.bytes()
        val salida = Salida(c.size + 12)
        salida.escribir("RIFF".encodeToByteArray(), 0, 4)
        salida.escribirLe32(c.size + 4)
        salida.escribir("WEBP".encodeToByteArray(), 0, 4)
        salida.escribir(c, 0, c.size)
        return salida.bytes()
    }

    private fun webpAnimado(b: ByteArray): Boolean {
        var anmf = 0
        trozosWebp(b) { nombre, _, _ -> if (nombre == "ANMF") anmf++ }
        return anmf >= 1
    }

    /** Recorre los trozos RIFF; [cada] recibe el nombre y los límites del trozo entero (cabecera y relleno incluidos). */
    private fun trozosWebp(b: ByteArray, cada: (String, Int, Int) -> Unit) {
        require(esWebp(b))
        val largoRiff = le32(b, 4)
        val fin = minOf(b.size, 8 + largoRiff)
        var i = 12
        while (i + 8 <= fin) {
            val nombre = ascii(b, i, 4)
            val n = le32(b, i + 4)
            require(n >= 0)
            val hasta = i + 8 + n + (n and 1)
            require(hasta <= b.size)
            cada(nombre, i, hasta)
            i = hasta
        }
        require(i == fin || i + 8 > fin)
    }

    // ---------- útiles ----------

    private fun ascii(b: ByteArray, desde: Int, n: Int): String {
        if (desde + n > b.size) return ""
        return CharArray(n) { (b[desde + it].toInt() and 0xFF).toChar() }.concatToString()
    }

    private fun le32(b: ByteArray, p: Int): Int {
        require(p + 4 <= b.size)
        return (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8) or
            ((b[p + 2].toInt() and 0xFF) shl 16) or ((b[p + 3].toInt() and 0xFF) shl 24)
    }

    private class Salida(capacidad: Int) {
        private var datos = ByteArray(maxOf(16, capacidad))
        var tam = 0
            private set

        private fun sitio(n: Int) {
            if (tam + n > datos.size) datos = datos.copyOf(maxOf(datos.size * 2, tam + n))
        }

        fun escribir(b: ByteArray, desde: Int, hasta: Int) {
            val n = hasta - desde
            sitio(n)
            b.copyInto(datos, tam, desde, hasta)
            tam += n
        }

        fun escribirLe32(v: Int) {
            sitio(4)
            for (k in 0 until 4) datos[tam + k] = (v ushr (8 * k)).toByte()
            tam += 4
        }

        fun poner(p: Int, v: Byte) { datos[p] = v }

        fun bytes(): ByteArray = datos.copyOf(tam)
    }
}
