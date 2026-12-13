package es.secureaudit.p2pmsg.mapa

import kotlin.math.PI
import kotlin.math.atan
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.floor
import kotlin.math.ln
import kotlin.math.pow
import kotlin.math.roundToLong
import kotlin.math.tan

/**
 * Una tesela del mapa deslizante: zoom, columna y fila con el origen arriba a
 * la izquierda (el esquema XYZ de OpenStreetMap; el TMS de MBTiles invierte
 * la fila y se traduce al leer, docs/diseno-lugar-en-mapa.md §3.1).
 */
data class Tesela(val z: Int, val x: Int, val y: Int) {
    init {
        require(z in 0..Proyeccion.ZOOM_TESELA_MAX) { "zoom fuera de rango" }
        val n = 1 shl z
        require(x in 0 until n && y in 0 until n) { "tesela fuera del mundo" }
    }

    override fun toString(): String = "$z/$x/$y"
}

/** Un recuadro en grados: lo que cubre una tesela o un paquete importado. */
data class Recuadro(val oeste: Double, val sur: Double, val este: Double, val norte: Double) {
    val centroLat: Double get() = (sur + norte) / 2
    val centroLon: Double get() = (oeste + este) / 2
    fun contiene(lat: Double, lon: Double): Boolean = lat in sur..norte && lon in oeste..este
}

/**
 * Mercator esférico, la fórmula de `wiki.openstreetmap.org/wiki/Slippy_map_tilenames`
 * (docs/diseno-lugar-en-mapa.md §4). Todo en «píxeles del mundo»: a zoom `z`
 * el mundo mide `256 · 2^z` de lado, con (0, 0) en la esquina noroeste.
 *
 * Es matemática y nada más: sin red, sin disco y sin plataforma. Lo usan el
 * visor de las tres interfaces, el selector al mandar y el redondeo de lo
 * que viaja.
 */
object Proyeccion {
    /** Lado de una tesela en píxeles de imagen (y en dp al pintarla, §2 de los números). */
    const val TESELA = 256

    /** Los zooms que se piden o se importan (OSM llega a 19). */
    const val ZOOM_TESELA_MAX = 19

    /** Lo que se puede mandar o recibir en un lugar: RFC 5870 no lo limita; la app sí (§5.1). */
    const val ZOOM_LUGAR_MIN = 2
    const val ZOOM_LUGAR_MAX = 19

    /** El zoom de un lugar que no dice ninguno (§5.3). */
    const val ZOOM_POR_DEFECTO = 15

    /** Mercator no llega a los polos: la latitud en la que el mundo es cuadrado. */
    const val LAT_MAX = 85.05112877980659

    /** Metros por píxel en el ecuador a zoom 0 con teselas de 256 (la cifra de la wiki). */
    const val METROS_PX_Z0 = 156543.03392804097

    fun ladoMundo(z: Int): Double = TESELA * 2.0.pow(z)

    /** lat/lon → píxel del mundo a zoom [z]. La latitud se recorta a lo que Mercator pinta. */
    fun aPixel(lat: Double, lon: Double, z: Int): Pair<Double, Double> {
        val lado = ladoMundo(z)
        val la = lat.coerceIn(-LAT_MAX, LAT_MAX) * PI / 180
        val x = (lon + 180.0) / 360.0 * lado
        val y = (1.0 - ln(tan(la) + 1.0 / cos(la)) / PI) / 2.0 * lado
        return x to y
    }

    /** Píxel del mundo → lat/lon. La x da la vuelta al mundo (cambio de fecha); la y se recorta. */
    fun aLatLon(x: Double, y: Double, z: Int): Pair<Double, Double> {
        val lado = ladoMundo(z)
        val yy = y.coerceIn(0.0, lado)
        val n = PI - 2.0 * PI * yy / lado
        val lat = 180.0 / PI * atan(0.5 * (exp(n) - exp(-n)))
        var lon = (envolverX(x, z) / lado) * 360.0 - 180.0
        if (lon >= 180.0) lon -= 360.0
        return lat to lon
    }

    /** La x llevada a [0, lado): pasar de 180° a −180° no rompe el arrastre. */
    fun envolverX(x: Double, z: Int): Double {
        val lado = ladoMundo(z)
        val r = x - floor(x / lado) * lado
        return if (r >= lado) 0.0 else r
    }

    /** La tesela que contiene el punto. */
    fun teselaDe(lat: Double, lon: Double, z: Int): Tesela {
        val (x, y) = aPixel(lat, lon, z)
        val n = 1 shl z
        val tx = floor(envolverX(x, z) / TESELA).toInt().coerceIn(0, n - 1)
        val ty = floor(y / TESELA).toInt().coerceIn(0, n - 1)
        return Tesela(z, tx, ty)
    }

    /** Lo que cubre una tesela, en grados. */
    fun recuadro(t: Tesela): Recuadro {
        val (norte, oeste) = aLatLon(t.x.toDouble() * TESELA, t.y.toDouble() * TESELA, t.z)
        val (sur, _) = aLatLon(0.0, (t.y + 1.0) * TESELA, t.z)
        val n = 1 shl t.z
        val este = (t.x + 1.0) / n * 360.0 - 180.0
        return Recuadro(oeste = oeste, sur = sur, este = este, norte = norte)
    }

    /** `156543,03 · cos(lat) / 2^z` (§6.2). */
    fun metrosPorPixel(lat: Double, z: Int): Double =
        METROS_PX_Z0 * cos(lat.coerceIn(-LAT_MAX, LAT_MAX) * PI / 180) / 2.0.pow(z)

    /**
     * Cuántos decimales viajan a un zoom (la tabla de §6.2): lo que el zoom
     * resuelve, ni la precisión inventada de seis decimales a z12 ni los dos
     * que perderían el portal a z18.
     */
    fun decimales(z: Int): Int = when {
        z <= 10 -> 3
        z <= 13 -> 4
        z <= 16 -> 5
        else -> 6
    }

    /** Redondea a [decimales] (mitad hacia fuera), sin pasar por texto. */
    fun redondear(valor: Double, decimales: Int): Double {
        val f = 10.0.pow(decimales)
        return (valor * f).roundToLong() / f
    }

    /**
     * El número con exactamente [decimales] cifras tras el punto, sin
     * notación científica ni coma de ningún idioma: es lo que viaja en el
     * `geo:` y tiene que leerse igual en las tres plataformas. Un «−0» sale
     * como «0».
     */
    fun formatear(valor: Double, decimales: Int): String {
        require(decimales in 0..9)
        val f = 10.0.pow(decimales).toLong()
        var entero = (valor * f).roundToLong()
        val negativo = entero < 0
        if (negativo) entero = -entero
        val parteEntera = entero / f
        val parteDecimal = entero % f
        val sb = StringBuilder()
        if (negativo && entero != 0L) sb.append('-')
        sb.append(parteEntera)
        if (decimales > 0) {
            sb.append('.')
            sb.append(parteDecimal.toString().padStart(decimales, '0'))
        }
        return sb.toString()
    }

    /** «2 m», «150 m», «1,2 km»…: la escala que enseña el selector (§9.3). */
    fun escalaTexto(lat: Double, z: Int, separadorDecimal: Char = ','): String {
        val m = metrosPorPixel(lat, z)
        return when {
            m < 1 -> "${formatear(m, 1).replace('.', separadorDecimal)} m"
            m < 1000 -> "${m.roundToLong()} m"
            else -> "${formatear(m / 1000, 1).replace('.', separadorDecimal)} km"
        }
    }
}
