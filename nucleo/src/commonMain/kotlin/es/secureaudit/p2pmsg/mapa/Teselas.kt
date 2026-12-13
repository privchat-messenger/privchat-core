package es.secureaudit.p2pmsg.mapa

import kotlin.math.floor

/**
 * La plantilla de un servidor de teselas en línea (docs/diseno-lugar-en-mapa.md
 * §7.2). **De fábrica no hay ninguna**: la escribe la persona. Solo se admite
 * `https://host[:puerto]/…{z}…{x}…{y}…` o `http://….onion[:puerto]/…`:
 *  - `http://` a un host que no sea `.onion` se rechaza: el nodo de salida de
 *    Tor vería la URL entera, es decir, la zona que se mira;
 *  - nada de `{s}` (subdominios) ni de parámetros `?…`: una clave de API va
 *    ahí y te identifica ante el servidor en cada petición (Apéndice B 7);
 *  - nada de usuario y contraseña en la URL.
 */
class PlantillaTeselas private constructor(
    val tls: Boolean,
    val host: String,
    val puerto: Int,
    /** La ruta con `{z}`, `{x}` e `{y}`, empezando por `/`. */
    val ruta: String,
    /** El texto tal cual lo escribió la persona (ya sin espacios alrededor). */
    val texto: String,
) {
    val esOnion: Boolean get() = host.endsWith(".onion")

    /** La ruta de una tesela concreta. */
    fun rutaDe(t: Tesela): String =
        ruta.replace("{z}", t.z.toString()).replace("{x}", t.x.toString()).replace("{y}", t.y.toString())

    enum class Motivo { VACIA, ESQUEMA, HTTP_CLARO, HOST, PUERTO, MARCADORES, SUBDOMINIOS, PARAMETROS, USUARIO, LARGA }

    sealed interface Resultado {
        data class Valida(val plantilla: PlantillaTeselas) : Resultado
        data class Invalida(val motivo: Motivo) : Resultado
    }

    companion object {
        private const val LARGO_MAX = 512

        fun analizar(entrada: String): Resultado {
            val t = entrada.trim()
            if (t.isEmpty()) return Resultado.Invalida(Motivo.VACIA)
            if (t.length > LARGO_MAX) return Resultado.Invalida(Motivo.LARGA)
            if (t.any { it.isWhitespace() || it.isISOControl() }) return Resultado.Invalida(Motivo.ESQUEMA)
            val tls = when {
                t.startsWith("https://", ignoreCase = true) -> true
                t.startsWith("http://", ignoreCase = true) -> false
                else -> return Resultado.Invalida(Motivo.ESQUEMA)
            }
            if ("{s}" in t) return Resultado.Invalida(Motivo.SUBDOMINIOS)
            val resto = t.substringAfter("://")
            val autoridad = resto.substringBefore('/')
            if (autoridad.isEmpty() || autoridad.length == resto.length) return Resultado.Invalida(Motivo.HOST)
            if ('@' in autoridad) return Resultado.Invalida(Motivo.USUARIO)
            val ruta = resto.substring(autoridad.length)
            val host = autoridad.substringBefore(':').lowercase()
            val puerto = if (':' in autoridad) {
                autoridad.substringAfter(':').takeIf { p -> p.isNotEmpty() && p.all { it in '0'..'9' } && p.length <= 5 }
                    ?.toInt()?.takeIf { it in 1..65535 } ?: return Resultado.Invalida(Motivo.PUERTO)
            } else if (tls) 443 else 80
            if (!hostValido(host)) return Resultado.Invalida(Motivo.HOST)
            if (!tls && !host.endsWith(".onion")) return Resultado.Invalida(Motivo.HTTP_CLARO)
            if ('?' in ruta || '#' in ruta) return Resultado.Invalida(Motivo.PARAMETROS)
            if ("{s}" in ruta) return Resultado.Invalida(Motivo.SUBDOMINIOS)
            for (m in listOf("{z}", "{x}", "{y}")) {
                if (ruta.split(m).size != 2) return Resultado.Invalida(Motivo.MARCADORES)
            }
            // Ninguna otra llave: `{r}`, `{apikey}`… no se rellenan.
            val sinMarcadores = ruta.replace("{z}", "").replace("{x}", "").replace("{y}", "")
            if ('{' in sinMarcadores || '}' in sinMarcadores) return Resultado.Invalida(Motivo.MARCADORES)
            if (sinMarcadores.any { it.code < 0x21 || it.code > 0x7e }) return Resultado.Invalida(Motivo.ESQUEMA)
            return Resultado.Valida(PlantillaTeselas(tls, host, puerto, ruta, t))
        }

        private fun hostValido(h: String): Boolean {
            if (h.isEmpty() || h.length > 253 || h.startsWith('.') || h.endsWith('.') || ".." in h) return false
            if (!h.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }) return false
            if (!h.contains('.')) return false
            return true
        }
    }
}

/**
 * Qué teselas hacen falta para una vista (§7.2): **las visibles y un anillo
 * de una tesela** alrededor para arrastrar sin huecos, nada más: ni zooms
 * vecinos, ni precarga. Las visibles van primero, de la del centro hacia
 * fuera; el anillo, después.
 *
 * Todo en dp: una tesela se pinta a 256 dp (§2 de los números), así que el
 * píxel del mundo y el dp coinciden.
 */
object VistaTeselas {

    /** Las teselas que se ven en un rectángulo de [ancho]×[alto] centrado en el píxel del mundo ([cx], [cy]). */
    fun visibles(cx: Double, cy: Double, z: Int, ancho: Double, alto: Double): List<Tesela> =
        rejilla(cx, cy, z, ancho, alto, anillo = 0)

    /** Las visibles más el anillo de una tesela. */
    fun conAnillo(cx: Double, cy: Double, z: Int, ancho: Double, alto: Double): List<Tesela> {
        val vis = visibles(cx, cy, z, ancho, alto)
        val todas = rejilla(cx, cy, z, ancho, alto, anillo = 1)
        val enVis = vis.toHashSet()
        return vis + todas.filter { it !in enVis }
    }

    private fun rejilla(cx: Double, cy: Double, z: Int, ancho: Double, alto: Double, anillo: Int): List<Tesela> {
        require(ancho >= 0 && alto >= 0)
        val lado = Proyeccion.TESELA.toDouble()
        val n = 1 shl z
        val x0 = floor((cx - ancho / 2) / lado).toInt() - anillo
        // El borde derecho/inferior es abierto: un borde justo en la junta no pide la siguiente.
        val x1 = floor((cx + ancho / 2 - 1e-9) / lado).toInt() + anillo
        val y0 = (floor((cy - alto / 2) / lado).toInt() - anillo).coerceAtLeast(0)
        val y1 = (floor((cy + alto / 2 - 1e-9) / lado).toInt() + anillo).coerceAtMost(n - 1)
        val salida = mutableListOf<Tesela>()
        val vistas = HashSet<Long>()
        for (ty in y0..y1) for (tx in x0..x1) {
            // La x da la vuelta al mundo; a zoom bajo una pantalla ancha
            // podría pedir la misma tesela dos veces: se pide una.
            val xx = ((tx % n) + n) % n
            if (vistas.add(ty.toLong() * n + xx)) salida.add(Tesela(z, xx, ty))
        }
        // De la del centro hacia fuera.
        val ccx = cx / lado
        val ccy = cy / lado
        return salida.sortedBy { t ->
            val dx = distanciaX(t.x + 0.5, ccx, n)
            val dy = t.y + 0.5 - ccy
            dx * dx + dy * dy
        }
    }

    private fun distanciaX(a: Double, b: Double, n: Int): Double {
        val d = kotlin.math.abs(a - b) % n
        return minOf(d, n - d)
    }
}

/**
 * Lo que se mira de una imagen ajena **antes** de entregarla al
 * decodificador (§4, la regla de `Plataforma.kt`): una tesela es un PNG o un
 * JPEG de 256×256 y no más de 1 MiB. Lo que declare otras dimensiones, otro
 * formato o venga de más no se decodifica nunca.
 */
object ImagenTesela {
    const val TOPE_BYTES = 1024 * 1024

    enum class Formato { PNG, JPEG }

    fun formato(b: ByteArray): Formato? = when {
        b.size >= 8 && b[0] == 0x89.toByte() && b[1] == 'P'.code.toByte() && b[2] == 'N'.code.toByte() && b[3] == 'G'.code.toByte() &&
            b[4] == 0x0D.toByte() && b[5] == 0x0A.toByte() && b[6] == 0x1A.toByte() && b[7] == 0x0A.toByte() -> Formato.PNG
        b.size >= 3 && b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte() && b[2] == 0xFF.toByte() -> Formato.JPEG
        else -> null
    }

    /** Ancho y alto declarados, o null si no se pueden leer sin decodificar. */
    fun dimensiones(b: ByteArray): Pair<Int, Int>? = when (formato(b)) {
        Formato.PNG -> dimensionesPng(b)
        Formato.JPEG -> dimensionesJpeg(b)
        null -> null
    }

    /** true si vale la pena pasarla al decodificador: formato, tamaño y 256×256. */
    fun aceptable(b: ByteArray): Boolean {
        if (b.isEmpty() || b.size > TOPE_BYTES) return false
        val d = dimensiones(b) ?: return false
        return d.first == Proyeccion.TESELA && d.second == Proyeccion.TESELA
    }

    private fun u32(b: ByteArray, i: Int): Long =
        ((b[i].toLong() and 0xff) shl 24) or ((b[i + 1].toLong() and 0xff) shl 16) or
            ((b[i + 2].toLong() and 0xff) shl 8) or (b[i + 3].toLong() and 0xff)

    private fun dimensionesPng(b: ByteArray): Pair<Int, Int>? {
        // Firma(8) + largo(4) + "IHDR"(4) + ancho(4) + alto(4).
        if (b.size < 24) return null
        if (u32(b, 8) != 13L) return null
        if (b[12] != 'I'.code.toByte() || b[13] != 'H'.code.toByte() || b[14] != 'D'.code.toByte() || b[15] != 'R'.code.toByte()) return null
        val w = u32(b, 16)
        val h = u32(b, 20)
        if (w <= 0 || h <= 0 || w > 1_000_000 || h > 1_000_000) return null
        return w.toInt() to h.toInt()
    }

    private fun dimensionesJpeg(b: ByteArray): Pair<Int, Int>? {
        var i = 2
        var vueltas = 0
        while (i + 3 < b.size && vueltas++ < 512) {
            if (b[i] != 0xFF.toByte()) return null
            var m = b[i + 1].toInt() and 0xff
            // Relleno de 0xFF entre marcadores.
            while (m == 0xFF && i + 2 < b.size) {
                i++
                m = b[i + 1].toInt() and 0xff
            }
            if (m == 0xD8 || m in 0xD0..0xD7 || m == 0x01) {
                i += 2
                continue
            }
            if (m == 0xD9 || m == 0xDA) return null // fin o datos antes de un SOF
            if (i + 3 >= b.size) return null
            val largo = ((b[i + 2].toInt() and 0xff) shl 8) or (b[i + 3].toInt() and 0xff)
            if (largo < 2) return null
            val esSof = m in 0xC0..0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC
            if (esSof) {
                if (i + 8 >= b.size) return null
                val h = ((b[i + 5].toInt() and 0xff) shl 8) or (b[i + 6].toInt() and 0xff)
                val w = ((b[i + 7].toInt() and 0xff) shl 8) or (b[i + 8].toInt() and 0xff)
                if (w <= 0 || h <= 0) return null
                return w to h
            }
            i += 2 + largo
        }
        return null
    }
}
