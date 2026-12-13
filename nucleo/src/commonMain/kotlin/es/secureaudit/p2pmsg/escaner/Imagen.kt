package es.secureaudit.p2pmsg.escaner

import kotlin.math.abs
import kotlin.math.floor
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/*
 * Lo que el escáner hace con los píxeles, en Kotlin común y sin bibliotecas
 * (docs/diseno-escaner-pdf.md §3): enderezar la hoja y los tres filtros.
 * Cada plataforma solo pone el descodificador y el codificador de JPEG
 * (BitmapFactory, ImageIO, UIKit); lo demás es esto, igual en las tres, y se
 * prueba una vez en la JVM.
 */

/** Una imagen en memoria: píxeles ARGB (0xAARRGGBB), fila a fila. */
class Raster(val ancho: Int, val alto: Int, val pixeles: IntArray) {
    init {
        require(ancho > 0 && alto > 0 && pixeles.size == ancho * alto) { "raster de ${ancho}x$alto con ${pixeles.size} píxeles" }
    }

    /** La luminancia (0..255) de cada píxel, para detectar bordes y para los grises. */
    fun luma(): IntArray = IntArray(pixeles.size) { lumaDe(pixeles[it]) }

    /** Reducida (por promedio de cajas) hasta que el lado mayor no pase de [ladoMax]. */
    fun reducida(ladoMax: Int): Raster {
        val lado = max(ancho, alto)
        if (lado <= ladoMax) return this
        val f = ladoMax.toDouble() / lado
        val w = max(1, (ancho * f).roundToInt())
        val h = max(1, (alto * f).roundToInt())
        val out = IntArray(w * h)
        for (y in 0 until h) {
            val y0 = y * alto / h
            val y1 = max(y0 + 1, (y + 1) * alto / h)
            for (x in 0 until w) {
                val x0 = x * ancho / w
                val x1 = max(x0 + 1, (x + 1) * ancho / w)
                var r = 0L; var g = 0L; var b = 0L; var n = 0L
                for (yy in y0 until y1) {
                    val fila = yy * ancho
                    for (xx in x0 until x1) {
                        val p = pixeles[fila + xx]
                        r += (p shr 16) and 0xFF; g += (p shr 8) and 0xFF; b += p and 0xFF; n++
                    }
                }
                out[y * w + x] = argb((r / n).toInt(), (g / n).toInt(), (b / n).toInt())
            }
        }
        return Raster(w, h, out)
    }

    /** Girada [cuartos] cuartos de vuelta en el sentido de las agujas del reloj. */
    fun girada(cuartos: Int): Raster {
        val q = ((cuartos % 4) + 4) % 4
        if (q == 0) return this
        val w = if (q % 2 == 1) alto else ancho
        val h = if (q % 2 == 1) ancho else alto
        val out = IntArray(w * h)
        for (y in 0 until alto) for (x in 0 until ancho) {
            val (nx, ny) = when (q) {
                1 -> (alto - 1 - y) to x
                2 -> (ancho - 1 - x) to (alto - 1 - y)
                else -> y to (ancho - 1 - x)
            }
            out[ny * w + nx] = pixeles[y * ancho + x]
        }
        return Raster(w, h, out)
    }

    companion object {
        fun argb(r: Int, g: Int, b: Int): Int =
            (0xFF shl 24) or (r.coerceIn(0, 255) shl 16) or (g.coerceIn(0, 255) shl 8) or b.coerceIn(0, 255)

        fun lumaDe(p: Int): Int = (((p shr 16) and 0xFF) * 77 + ((p shr 8) and 0xFF) * 150 + (p and 0xFF) * 29) shr 8
    }
}

/** Un punto en coordenadas normalizadas (0..1 del ancho y del alto). */
data class Punto(val x: Double, val y: Double)

/**
 * Las cuatro esquinas de la hoja, en coordenadas normalizadas y en el orden
 * de las agujas del reloj desde arriba a la izquierda. Normalizadas para que
 * el mismo cuadrilátero sirva sobre la vista previa reducida, sobre la foto
 * entera y sobre la pantalla, cada una con su tamaño.
 */
data class Cuadrilatero(val a: Punto, val b: Punto, val c: Punto, val d: Punto) {
    val esquinas: List<Punto> get() = listOf(a, b, c, d)

    fun con(indice: Int, p: Punto): Cuadrilatero = when (indice) {
        0 -> copy(a = p)
        1 -> copy(b = p)
        2 -> copy(c = p)
        else -> copy(d = p)
    }

    /** Si es convexo y no se cruza: lo que hace falta para poder enderezarlo. */
    fun convexo(): Boolean {
        val e = esquinas
        var signo = 0
        for (i in 0 until 4) {
            val p = e[i]; val q = e[(i + 1) % 4]; val r = e[(i + 2) % 4]
            val z = (q.x - p.x) * (r.y - q.y) - (q.y - p.y) * (r.x - q.x)
            if (abs(z) < 1e-9) return false
            val s = if (z > 0) 1 else -1
            if (signo == 0) signo = s else if (s != signo) return false
        }
        return true
    }

    /** El área, en fracción de la imagen (fórmula del cordón). */
    fun area(): Double {
        val e = esquinas
        var s = 0.0
        for (i in 0 until 4) {
            val p = e[i]; val q = e[(i + 1) % 4]
            s += p.x * q.y - q.x * p.y
        }
        return abs(s) / 2
    }

    /** La misma hoja vista tras girar la imagen un cuarto de vuelta a la derecha. */
    fun giradoUnCuarto(): Cuadrilatero = Cuadrilatero(gira(d), gira(a), gira(b), gira(c))

    private fun gira(p: Punto) = Punto(1 - p.y, p.x)

    companion object {
        /** El marco entero con un margen: lo que se propone cuando no se encuentra la hoja. */
        fun marco(margen: Double = 0.06) = Cuadrilatero(
            Punto(margen, margen), Punto(1 - margen, margen), Punto(1 - margen, 1 - margen), Punto(margen, 1 - margen),
        )

        /**
         * Cuatro puntos en cualquier orden, ordenados como hace falta: por
         * ángulo alrededor del centro y empezando por el de arriba a la izquierda.
         */
        fun ordenar(puntos: List<Punto>): Cuadrilatero {
            require(puntos.size == 4)
            val cx = puntos.sumOf { it.x } / 4
            val cy = puntos.sumOf { it.y } / 4
            val giro = puntos.sortedBy { kotlin.math.atan2(it.y - cy, it.x - cx) }
            val inicio = giro.indices.minByOrNull { giro[it].x + giro[it].y }!!
            val o = List(4) { giro[(inicio + it) % 4] }
            return Cuadrilatero(o[0], o[1], o[2], o[3])
        }
    }
}

object Perspectiva {
    /**
     * Endereza la hoja: el cuadrilátero [q] de [origen] pasa a ser un
     * rectángulo. Las medidas salen de los lados del propio cuadrilátero (el
     * más largo de cada pareja), escaladas para que el lado largo sea
     * [ladoLargo] sin agrandar nunca más de lo que la foto tiene. Es lo mismo
     * que hace `Matrix.setPolyToPoly` de Android, pero común a las tres plataformas.
     */
    fun enderezar(origen: Raster, q: Cuadrilatero, ladoLargo: Int): Raster {
        val w0 = origen.ancho.toDouble(); val h0 = origen.alto.toDouble()
        val px = q.esquinas.map { Punto(it.x * w0, it.y * h0) }
        val arriba = dist(px[0], px[1]); val abajo = dist(px[3], px[2])
        val izq = dist(px[0], px[3]); val der = dist(px[1], px[2])
        var ancho = max(arriba, abajo)
        var alto = max(izq, der)
        val escala = min(1.0, ladoLargo / max(ancho, alto))
        ancho = max(1.0, ancho * escala); alto = max(1.0, alto * escala)
        val w = ancho.roundToInt(); val h = alto.roundToInt()

        // Si la foto es mucho mayor que el resultado, la interpolación
        // bilineal se salta píxeles y salen dientes: antes se reduce por cajas.
        val reduccion = max(arriba, abajo) / w
        val fuente = if (reduccion > 2.0) origen.reducida((max(origen.ancho, origen.alto) / (reduccion / 1.5)).toInt()) else origen
        val fx = fuente.ancho / w0; val fy = fuente.alto / h0
        val dst = listOf(Punto(0.0, 0.0), Punto(w.toDouble(), 0.0), Punto(w.toDouble(), h.toDouble()), Punto(0.0, h.toDouble()))
        val src = px.map { Punto(it.x * fx, it.y * fy) }
        val m = homografia(dst, src)

        val out = IntArray(w * h)
        val fw = fuente.ancho; val fh = fuente.alto; val fp = fuente.pixeles
        for (y in 0 until h) {
            val yc = y + 0.5
            for (x in 0 until w) {
                val xc = x + 0.5
                val den = m[6] * xc + m[7] * yc + m[8]
                val u = (m[0] * xc + m[1] * yc + m[2]) / den - 0.5
                val v = (m[3] * xc + m[4] * yc + m[5]) / den - 0.5
                out[y * w + x] = muestra(fp, fw, fh, u, v)
            }
        }
        return Raster(w, h, out)
    }

    private fun dist(p: Punto, q: Punto) = hypot(p.x - q.x, p.y - q.y)

    /** Interpolación bilineal, con los bordes repetidos. */
    private fun muestra(p: IntArray, w: Int, h: Int, u: Double, v: Double): Int {
        val x0 = floor(u).toInt(); val y0 = floor(v).toInt()
        val ax = u - x0; val ay = v - y0
        val xa = x0.coerceIn(0, w - 1); val xb = (x0 + 1).coerceIn(0, w - 1)
        val ya = y0.coerceIn(0, h - 1); val yb = (y0 + 1).coerceIn(0, h - 1)
        val p00 = p[ya * w + xa]; val p10 = p[ya * w + xb]; val p01 = p[yb * w + xa]; val p11 = p[yb * w + xb]
        fun canal(s: Int): Int {
            val c00 = (p00 shr s) and 0xFF; val c10 = (p10 shr s) and 0xFF
            val c01 = (p01 shr s) and 0xFF; val c11 = (p11 shr s) and 0xFF
            val arriba = c00 + (c10 - c00) * ax
            val abajo = c01 + (c11 - c01) * ax
            return (arriba + (abajo - arriba) * ay).roundToInt()
        }
        return Raster.argb(canal(16), canal(8), canal(0))
    }

    /**
     * La homografía que lleva los cuatro puntos [de] a los cuatro [a]: el
     * sistema de 8 ecuaciones de siempre, resuelto por Gauss con pivote.
     * Devuelve la matriz 3x3 por filas, con el último término a 1.
     */
    internal fun homografia(de: List<Punto>, a: List<Punto>): DoubleArray {
        val mat = Array(8) { DoubleArray(9) }
        for (i in 0 until 4) {
            val x = de[i].x; val y = de[i].y; val u = a[i].x; val v = a[i].y
            mat[2 * i] = doubleArrayOf(x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y, u)
            mat[2 * i + 1] = doubleArrayOf(0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y, v)
        }
        for (col in 0 until 8) {
            var piv = col
            for (r in col + 1 until 8) if (abs(mat[r][col]) > abs(mat[piv][col])) piv = r
            val t = mat[col]; mat[col] = mat[piv]; mat[piv] = t
            val d = mat[col][col]
            require(abs(d) > 1e-12) { "cuadrilátero degenerado" }
            for (k in col until 9) mat[col][k] /= d
            for (r in 0 until 8) if (r != col) {
                val f = mat[r][col]
                if (f != 0.0) for (k in col until 9) mat[r][k] -= f * mat[col][k]
            }
        }
        return DoubleArray(9) { if (it < 8) mat[it][8] else 1.0 }
    }
}

/** Los tres acabados de una página (§3 del diseño). */
enum class FiltroEscaner {
    /** Lo que se ve, con el blanco del papel puesto en blanco y algo de contraste. */
    COLOR,
    /** Escala de grises con el mismo estiramiento. */
    GRISES,
    /** Blanco y negro con umbral adaptativo: fondo blanco, texto negro (facturas, contratos). */
    DOCUMENTO,
}

object Filtros {
    fun aplicar(r: Raster, filtro: FiltroEscaner): Raster = when (filtro) {
        FiltroEscaner.COLOR -> color(r)
        FiltroEscaner.GRISES -> grises(r)
        FiltroEscaner.DOCUMENTO -> documento(r)
    }

    /**
     * Cada canal se estira entre sus percentiles 1 y 99,5: el papel, que es
     * casi siempre lo más claro, pasa a blanco aunque la foto se hiciera con
     * luz amarilla o en sombra (eso es el balance de blancos), y la tinta se
     * oscurece. Sin tocar el tono de lo que de verdad tiene color, salvo esa
     * corrección.
     */
    fun color(r: Raster): Raster {
        val rr = IntArray(256); val gg = IntArray(256); val bb = IntArray(256)
        for (p in r.pixeles) { rr[(p shr 16) and 0xFF]++; gg[(p shr 8) and 0xFF]++; bb[p and 0xFF]++ }
        val tr = tabla(rr, r.pixeles.size); val tg = tabla(gg, r.pixeles.size); val tb = tabla(bb, r.pixeles.size)
        val out = IntArray(r.pixeles.size) {
            val p = r.pixeles[it]
            Raster.argb(tr[(p shr 16) and 0xFF], tg[(p shr 8) and 0xFF], tb[p and 0xFF])
        }
        return Raster(r.ancho, r.alto, out)
    }

    fun grises(r: Raster): Raster {
        val l = r.luma()
        val h = IntArray(256)
        for (v in l) h[v]++
        val t = tabla(h, l.size)
        val out = IntArray(l.size) { val v = t[l[it]]; Raster.argb(v, v, v) }
        return Raster(r.ancho, r.alto, out)
    }

    /**
     * Umbral adaptativo de Bradley con la imagen integral: un píxel es negro
     * si es claramente más oscuro que la media de su vecindario (un cuadrado
     * de 1/12 del lado mayor). Así una sombra que cruza la hoja no se vuelve
     * una mancha negra, que es lo que pasa con un umbral único.
     */
    fun documento(r: Raster): Raster {
        val w = r.ancho; val h = r.alto
        val l = r.luma()
        val integral = LongArray((w + 1) * (h + 1))
        for (y in 0 until h) {
            var fila = 0L
            for (x in 0 until w) {
                fila += l[y * w + x]
                integral[(y + 1) * (w + 1) + x + 1] = integral[y * (w + 1) + x + 1] + fila
            }
        }
        val radio = max(8, max(w, h) / 24)
        // Segunda regla: lo que no llega a la mitad del brillo del papel (su
        // percentil 90) es negro siempre. Sin ella, una mancha oscura más
        // grande que el vecindario (un logotipo, un sello, una foto) se
        // comparaba consigo misma y salía moteada por dentro.
        val hist = IntArray(256)
        for (v in l) hist[v]++
        var acum = 0
        var papel = 255
        for (i in 0..255) { acum += hist[i]; if (acum >= l.size * 9 / 10) { papel = i; break } }
        val siempreNegro = papel / 2
        val out = IntArray(w * h)
        for (y in 0 until h) {
            val y0 = max(0, y - radio); val y1 = min(h, y + radio + 1)
            for (x in 0 until w) {
                val x0 = max(0, x - radio); val x1 = min(w, x + radio + 1)
                val n = (x1 - x0).toLong() * (y1 - y0)
                val suma = integral[y1 * (w + 1) + x1] - integral[y0 * (w + 1) + x1] -
                    integral[y1 * (w + 1) + x0] + integral[y0 * (w + 1) + x0]
                // 0,85: un 15 % más oscuro que su entorno es tinta.
                val negro = l[y * w + x] < siempreNegro || l[y * w + x] * n * 100 < suma * 85
                out[y * w + x] = if (negro) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            }
        }
        return Raster(w, h, out)
    }

    /** Tabla de estiramiento lineal entre los percentiles 1 y 99,5 de un histograma. */
    private fun tabla(hist: IntArray, total: Int): IntArray {
        val bajoN = total / 100
        val altoN = total - total / 200
        var acum = 0
        var bajo = 0
        var alto = 255
        for (i in 0..255) { acum += hist[i]; if (acum > bajoN) { bajo = i; break } }
        acum = 0
        for (i in 0..255) { acum += hist[i]; if (acum >= altoN) { alto = i; break } }
        // Una imagen casi plana (una hoja en blanco) no se estira: amplificaría ruido.
        if (alto - bajo < 32) return IntArray(256) { it }
        return IntArray(256) { ((it - bajo) * 255.0 / (alto - bajo)).roundToInt().coerceIn(0, 255) }
    }
}
