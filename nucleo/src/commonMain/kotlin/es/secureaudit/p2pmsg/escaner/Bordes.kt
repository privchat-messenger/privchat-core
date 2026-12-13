package es.secureaudit.p2pmsg.escaner

import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Encontrar la hoja en una foto (docs/diseno-escaner-pdf.md §3), en Kotlin
 * puro: OpenCV pesaría de 10 a 20 MB por arquitectura y el escáner de Google
 * exige Play Services, que la app no usa en ningún sitio.
 *
 * El camino, sobre una copia de unos 320 píxeles de lado:
 *  1. desenfoque 5x5 (quita la textura del papel y de la mesa);
 *  2. gradiente de Sobel, adelgazado a una línea (supresión de no máximos)
 *     y con umbral doble con histéresis: los bordes de Canny, en pequeño;
 *  3. transformada de Hough de rectas en la que cada píxel de borde solo
 *     vota los ángulos próximos a su gradiente (así una letra no inventa
 *     rectas en todas direcciones y cuesta la décima parte);
 *  4. de las rectas más fuertes, cada combinación de dos parejas casi
 *     paralelas da un cuadrilátero; gana el que tiene sus cuatro lados
 *     sostenidos por bordes reales y más área. Un cuadrilátero con un lado
 *     al aire (el borde de la mesa, una sombra) no pasa.
 *
 * Si nada convence devuelve null y la pantalla propone el marco entero:
 * las esquinas siempre se pueden arrastrar.
 */
object Bordes {
    /** El lado mayor de la copia de trabajo. */
    const val LADO_TRABAJO = 320

    /** La hoja tiene que ocupar al menos esto de la imagen. */
    private const val AREA_MINIMA = 0.20

    /** Fracción de cada lado que tiene que caer sobre bordes reales. */
    private const val APOYO_MINIMO = 0.55

    /** Desde un raster cualquiera (la foto entera, o una imagen elegida en el PC). */
    fun detectar(r: Raster): Cuadrilatero? {
        val p = r.reducida(LADO_TRABAJO)
        return detectarLuma(p.luma(), p.ancho, p.alto)
    }

    /**
     * Desde una luminancia ya reducida: es lo que hace la vista previa de la
     * cámara con el plano Y del sensor, sin pasar por ARGB. Si llega más
     * grande que [LADO_TRABAJO], se reduce aquí.
     */
    fun detectarLuma(luma: IntArray, ancho: Int, alto: Int): Cuadrilatero? {
        require(luma.size == ancho * alto)
        var l = luma; var w = ancho; var h = alto
        if (max(w, h) > LADO_TRABAJO * 3 / 2) {
            val paso = (max(w, h) + LADO_TRABAJO - 1) / LADO_TRABAJO
            val nw = w / paso; val nh = h / paso
            l = IntArray(nw * nh) { i ->
                val x = (i % nw) * paso; val y = (i / nw) * paso
                var s = 0
                for (yy in y until y + paso) for (xx in x until x + paso) s += luma[yy * w + xx]
                s / (paso * paso)
            }
            w = nw; h = nh
        }
        if (w < 32 || h < 32) return null
        val suave = desenfocar(l, w, h)
        val bordes = canny(suave, w, h) ?: return null
        val rectas = hough(bordes, w, h)
        if (rectas.size < 4) return null
        return mejorCuadrilatero(rectas, bordes, suave, w, h)
    }

    // ---- 1. Desenfoque gaussiano separable [1 4 6 4 1] ----

    private fun desenfocar(l: IntArray, w: Int, h: Int): IntArray {
        val k = intArrayOf(1, 4, 6, 4, 1)
        val tmp = IntArray(w * h)
        for (y in 0 until h) for (x in 0 until w) {
            var s = 0
            for (i in -2..2) s += k[i + 2] * l[y * w + (x + i).coerceIn(0, w - 1)]
            tmp[y * w + x] = s
        }
        val out = IntArray(w * h)
        for (y in 0 until h) for (x in 0 until w) {
            var s = 0
            for (i in -2..2) s += k[i + 2] * tmp[(y + i).coerceIn(0, h - 1) * w + x]
            out[y * w + x] = s / 256
        }
        return out
    }

    // ---- 2. Bordes: Sobel, no máximos, histéresis ----

    /** El mapa de bordes, con el ángulo del gradiente en grados (0..179) o -1 donde no hay borde. */
    private class MapaBordes(val angulo: IntArray, val n: Int)

    private fun canny(l: IntArray, w: Int, h: Int): MapaBordes? {
        val mag = FloatArray(w * h)
        val ang = FloatArray(w * h)
        for (y in 1 until h - 1) for (x in 1 until w - 1) {
            val i = y * w + x
            val gx = (l[i - w + 1] + 2 * l[i + 1] + l[i + w + 1]) - (l[i - w - 1] + 2 * l[i - 1] + l[i + w - 1])
            val gy = (l[i + w - 1] + 2 * l[i + w] + l[i + w + 1]) - (l[i - w - 1] + 2 * l[i - w] + l[i - w + 1])
            mag[i] = hypot(gx.toFloat(), gy.toFloat())
            ang[i] = atan2(gy.toFloat(), gx.toFloat())
        }
        // Umbrales ABSOLUTOS, no relativos a la imagen: el texto negro sobre
        // el papel tiene cuatro veces más gradiente que el borde entre una
        // hoja blanca y una mesa clara, y un umbral en el percentil 90 dejaba
        // fuera justo el borde que se busca (se vio con mesas beis). Solo se
        // suben si la mesa tiene tanta textura que casi todo es «borde».
        val ordenados = mag.filter { it > 8f }.sorted()
        if (ordenados.size < 50) return null
        val p75 = ordenados[(ordenados.size * 0.75).toInt().coerceAtMost(ordenados.size - 1)]
        val alto = max(48f, if (ordenados.size > w * h / 4) p75 else 0f)
        val bajo = alto * 0.5f

        // Supresión de no máximos: solo queda el pico del gradiente a lo
        // ancho del borde, que es lo que hace que una recta vote recta.
        val fino = FloatArray(w * h)
        for (y in 1 until h - 1) for (x in 1 until w - 1) {
            val i = y * w + x
            val m = mag[i]
            if (m < bajo) continue
            var a = ang[i] * 180f / PI.toFloat()
            if (a < 0) a += 180f
            val (dx, dy) = when {
                a < 22.5f || a >= 157.5f -> 1 to 0
                a < 67.5f -> 1 to 1
                a < 112.5f -> 0 to 1
                else -> -1 to 1
            }
            if (m >= mag[i + dy * w + dx] && m >= mag[i - dy * w - dx]) fino[i] = m
        }
        // Histéresis: lo débil solo cuenta si está unido a algo fuerte.
        val angulo = IntArray(w * h) { -1 }
        val pila = IntArray(w * h)
        var tope = 0
        var n = 0
        fun marcar(i: Int) {
            var a = (ang[i] * 180.0 / PI).roundToInt()
            if (a < 0) a += 180
            angulo[i] = a % 180
            n++
            pila[tope++] = i
        }
        for (i in fino.indices) if (fino[i] >= alto && angulo[i] < 0) {
            marcar(i)
            while (tope > 0) {
                val j = pila[--tope]
                val jx = j % w; val jy = j / w
                for (dy in -1..1) for (dx in -1..1) {
                    val x = jx + dx; val y = jy + dy
                    if (x <= 0 || y <= 0 || x >= w - 1 || y >= h - 1) continue
                    val k = y * w + x
                    if (angulo[k] < 0 && fino[k] >= bajo) marcar(k)
                }
            }
        }
        return if (n < 40) null else MapaBordes(angulo, n)
    }

    // ---- 3. Hough orientado ----

    /** Una recta en forma normal: x·cos θ + y·sin θ = ρ, con θ en grados (0..179). */
    private class Recta(val theta: Int, val rho: Double, val votos: Int) {
        val c = cos(theta * PI / 180)
        val s = sin(theta * PI / 180)
    }

    private fun hough(m: MapaBordes, w: Int, h: Int): List<Recta> {
        val diag = sqrt((w * w + h * h).toDouble()).toInt() + 1
        val nRho = 2 * diag + 1
        val acc = IntArray(180 * nRho)
        val cosT = DoubleArray(180) { cos(it * PI / 180) }
        val sinT = DoubleArray(180) { sin(it * PI / 180) }
        for (y in 0 until h) for (x in 0 until w) {
            val a = m.angulo[y * w + x]
            if (a < 0) continue
            // El gradiente es la normal de la recta: solo se votan ±12°.
            for (d in -12..12) {
                val t = ((a + d) % 180 + 180) % 180
                val rho = (x * cosT[t] + y * sinT[t]).roundToInt() + diag
                acc[t * nRho + rho]++
            }
        }
        // Picos: máximos locales en una ventana de ±4° y ±4 de ρ, de los más
        // votados hacia abajo.
        val minVotos = max(15, min(w, h) / 8)
        val candidatos = ArrayList<Recta>()
        for (t in 0 until 180) for (r in 0 until nRho) {
            val v = acc[t * nRho + r]
            if (v < minVotos) continue
            var esPico = true
            loop@ for (dt in -4..4) for (dr in -4..4) {
                if (dt == 0 && dr == 0) continue
                val tt = t + dt
                var rr = r + dr
                // θ da la vuelta: (θ+180, -ρ) es la misma recta.
                val t2 = when {
                    tt < 0 -> { rr = 2 * diag - rr; tt + 180 }
                    tt >= 180 -> { rr = 2 * diag - rr; tt - 180 }
                    else -> tt
                }
                if (rr < 0 || rr >= nRho) continue
                val o = acc[t2 * nRho + rr]
                if (o > v || (o == v && (dt < 0 || (dt == 0 && dr < 0)))) { esPico = false; break@loop }
            }
            if (esPico) candidatos += Recta(t, (r - diag).toDouble(), v)
        }
        return candidatos.sortedByDescending { it.votos }.take(30)
    }

    // ---- 4. El mejor cuadrilátero ----

    private fun mejorCuadrilatero(rectas: List<Recta>, m: MapaBordes, l: IntArray, w: Int, h: Int): Cuadrilatero? {
        // Bordes engordados un píxel, para que un lado que tiembla un píxel
        // siga contando como apoyado.
        val gordo = BooleanArray(w * h)
        for (y in 0 until h) for (x in 0 until w) if (m.angulo[y * w + x] >= 0) {
            for (dy in -1..1) for (dx in -1..1) {
                val xx = x + dx; val yy = y + dy
                if (xx in 0 until w && yy in 0 until h) gordo[yy * w + xx] = true
            }
        }
        // Parejas casi paralelas (hasta 25° de diferencia) y separadas.
        class Pareja(val p: Recta, val q: Recta, val angulo: Double)
        val parejas = ArrayList<Pareja>()
        for (i in rectas.indices) for (j in i + 1 until rectas.size) {
            val a = rectas[i]; val b = rectas[j]
            val dif = difAngulo(a.theta, b.theta)
            if (dif > 25) continue
            // Distancia entre las rectas a lo largo de la normal media.
            val sep = abs(a.rho - if (abs(a.theta - b.theta) > 90) -b.rho else b.rho)
            if (sep < min(w, h) * 0.25) continue
            parejas += Pareja(a, b, a.theta.toDouble())
        }
        var mejor: Cuadrilatero? = null
        var mejorPuntos = 0.0
        for (i in parejas.indices) for (j in i + 1 until parejas.size) {
            val u = parejas[i]; val v = parejas[j]
            if (difAngulo(u.p.theta, v.p.theta) < 50) continue
            val esquinas = listOf(
                corte(u.p, v.p), corte(u.p, v.q), corte(u.q, v.q), corte(u.q, v.p),
            )
            if (esquinas.any { it == null }) continue
            // Se permite que una esquina se salga un poco (la hoja cortada
            // por el borde de la foto); mucho no.
            val fuera = esquinas.any { it!!.x < -0.08 * w || it.x > 1.08 * w || it.y < -0.08 * h || it.y > 1.08 * h }
            if (fuera) continue
            val q = Cuadrilatero.ordenar(esquinas.map { Punto(it!!.x / w, it.y / h) })
            if (!q.convexo()) continue
            val area = q.area()
            if (area < AREA_MINIMA) continue
            val apoyos = (0 until 4).map { k -> apoyo(q.esquinas[k], q.esquinas[(k + 1) % 4], gordo, w, h) }
            if (apoyos.any { it < APOYO_MINIMO }) continue
            if (!polaridadConstante(q, l, w, h)) continue
            // Más área y mejor apoyo; el apoyo pesa más, para que el borde de
            // la mesa (más grande, peor sostenido) no gane a la hoja.
            val puntos = apoyos.average() * 2 + area
            if (puntos > mejorPuntos) {
                mejorPuntos = puntos
                mejor = q
            }
        }
        return mejor?.let { recortar(it) }
    }

    private fun difAngulo(a: Int, b: Int): Int {
        val d = abs(a - b) % 180
        return min(d, 180 - d)
    }

    private class P(val x: Double, val y: Double)

    private fun corte(a: Recta, b: Recta): P? {
        val det = a.c * b.s - a.s * b.c
        if (abs(det) < 1e-6) return null
        return P((a.rho * b.s - b.rho * a.s) / det, (a.c * b.rho - b.c * a.rho) / det)
    }

    /** Qué fracción de los puntos del segmento caen sobre un borde. */
    private fun apoyo(p: Punto, q: Punto, gordo: BooleanArray, w: Int, h: Int): Double {
        val x0 = p.x * w; val y0 = p.y * h; val x1 = q.x * w; val y1 = q.y * h
        val largo = hypot(x1 - x0, y1 - y0)
        val n = max(8, largo.toInt())
        var dentro = 0
        var si = 0
        // Se ignoran los extremos (un 8 % a cada lado): las esquinas reales
        // suelen estar redondeadas, sombreadas o tapadas por un dedo.
        for (k in 0..n) {
            val t = k.toDouble() / n
            if (t < 0.08 || t > 0.92) continue
            val x = (x0 + (x1 - x0) * t).roundToInt(); val y = (y0 + (y1 - y0) * t).roundToInt()
            if (x !in 0 until w || y !in 0 until h) continue
            dentro++
            if (gordo[y * w + x]) si++
        }
        return if (dentro < n / 2) 0.0 else si.toDouble() / dentro
    }

    /**
     * El borde detectado está en el centro de la transición entre hoja y
     * mesa, así que medio desenfoque es mesa: enderezado tal cual, quedaba
     * una línea oscura en el filo de la página (se vio al abrir el PDF con el
     * lector de Windows). Se encoge un 2 % hacia el centro (con un 1 % aún asomaba un hilo en el emulador). Solo lo
     * detectado: si la persona mueve las esquinas, se respeta lo que ponga.
     */
    /**
     * Una hoja de verdad es, a lo largo de sus cuatro lados, más clara (o
     * más oscura) que lo que tiene fuera, y siempre en el mismo sentido. Un
     * cuadrilátero hecho con rectas sueltas de una habitación (la pared, una
     * estantería, el suelo) no lo cumple: a un lado de cada recta hay de
     * todo. Sin esta prueba el emulador «veía» hojas en su escena virtual y
     * el disparo automático saltaba solo (11-10-2026).
     */
    private fun polaridadConstante(q: Cuadrilatero, l: IntArray, w: Int, h: Int): Boolean {
        val e = q.esquinas.map { P(it.x * w, it.y * h) }
        val cx = e.sumOf { it.x } / 4
        val cy = e.sumOf { it.y } / 4
        fun luma(x: Double, y: Double): Int? {
            val xi = x.roundToInt(); val yi = y.roundToInt()
            return if (xi in 0 until w && yi in 0 until h) l[yi * w + xi] else null
        }
        val porLado = (0 until 4).map { k ->
            val p = e[k]; val r = e[(k + 1) % 4]
            val largo = hypot(r.x - p.x, r.y - p.y)
            var nx = -(r.y - p.y) / largo; var ny = (r.x - p.x) / largo
            // La normal, hacia dentro de la hoja.
            val mx = (p.x + r.x) / 2; val my = (p.y + r.y) / 2
            if ((cx - mx) * nx + (cy - my) * ny < 0) { nx = -nx; ny = -ny }
            var claros = 0; var oscuros = 0; var total = 0
            val n = max(8, largo.toInt() / 2)
            for (i in 0..n) {
                val t = 0.1 + 0.8 * i / n
                val x = p.x + (r.x - p.x) * t; val y = p.y + (r.y - p.y) * t
                val dentro = luma(x + nx * 3, y + ny * 3) ?: continue
                val fuera = luma(x - nx * 3, y - ny * 3) ?: continue
                total++
                if (dentro - fuera > 8) claros++ else if (fuera - dentro > 8) oscuros++
            }
            Triple(claros, oscuros, total)
        }
        // Lados casi enteros fuera de la foto (hoja cortada por el borde): no votan.
        val validos = porLado.filter { it.third >= 6 }
        if (validos.size < 3) return false
        val masClara = validos.sumOf { it.first } >= validos.sumOf { it.second }
        return validos.all { (claros, oscuros, total) ->
            (if (masClara) claros else oscuros) >= total * 0.6
        }
    }

    private fun recortar(q: Cuadrilatero): Cuadrilatero {
        val cx = q.esquinas.sumOf { it.x } / 4
        val cy = q.esquinas.sumOf { it.y } / 4
        fun dentro(p: Punto) = lim(Punto(cx + (p.x - cx) * 0.98, cy + (p.y - cy) * 0.98))
        return Cuadrilatero(dentro(q.a), dentro(q.b), dentro(q.c), dentro(q.d))
    }

    private fun lim(p: Punto) = Punto(p.x.coerceIn(0.0, 1.0), p.y.coerceIn(0.0, 1.0))
}

/**
 * Si la hoja está quieta (para el disparo automático, decisión 3 del
 * diseño): se le dan los cuadriláteros de la vista previa según llegan y
 * dice cuándo lleva [estableMs] sin moverse más de [tolerancia] (fracción de
 * la imagen) en ninguna esquina.
 */
class Estabilidad(private val estableMs: Long = 1000, private val tolerancia: Double = 0.02) {
    private var referencia: Cuadrilatero? = null
    private var desde = 0L

    /** El cuadrilátero de este fotograma (o null) y la hora; true si ya toca disparar. */
    fun observar(q: Cuadrilatero?, ahoraMs: Long): Boolean {
        val ref = referencia
        if (q == null) {
            referencia = null
            return false
        }
        val quieto = ref != null && q.esquinas.zip(ref.esquinas).all { (a, b) ->
            abs(a.x - b.x) <= tolerancia && abs(a.y - b.y) <= tolerancia
        }
        if (!quieto) {
            referencia = q
            desde = ahoraMs
            return false
        }
        return ahoraMs - desde >= estableMs
    }

    fun reiniciar() {
        referencia = null
    }
}
