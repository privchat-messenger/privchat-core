package es.secureaudit.privchat.llamada

import kotlin.math.abs
import kotlin.math.floor

/**
 * Las cuentas de la **pantalla compartida** que no dependen de la plataforma: el tamaño, la escalera de calidad, el
 * tope por fotograma, cuándo ha cambiado lo bastante para mandar un clave, y pasar de RGB a NV12.
 *
 * Nacieron en el escritorio (bloque 6, F0 y F-B del 30-11; `CuentasPantalla` en `PantallaCompartida.jvm.kt`, que sigue
 * existiendo y las toma de aquí sin cambiar nada). Están aquí para que los teléfonos, cuando emitan (O333,
 * docs/diseno-compartir-pantalla.md §8), usen **las mismas** y no una copia: lo que se manda por `VIDEO_PANTALLA` sale
 * igual de un PC que de un teléfono.
 */
object CuentasPantallaComun {
    const val ANCHO_MAX = 1280
    const val ALTO_MAX = 720

    /** Como mucho dos fotogramas por segundo; menos si el cable no ha terminado con el anterior. */
    const val FPS_MAX = 2
    const val FPS_DECLARADOS = 15

    /** De más a menos: con 450 kbit/s declarados, el clave de una ventana de 720p sale nítido y por debajo del tope (F0, V22). */
    val TASAS = intArrayOf(450_000, 280_000, 140_000)

    /**
     * Un peldaño de la escalera de calidad: la tasa declarada y el QP entre [qpMin] y [qpMax]. El QP mínimo frena el
     * clave (sin él, Media Foundation lo sacaba de 147 KB en una hoja de cálculo, a cualquier tasa); el máximo, los
     * bloques. Donde el codificador no acota el QP (Linux, macOS; Android 11), cuenta solo la tasa.
     */
    class Peldano(val tasa: Int, val qpMin: Int, val qpMax: Int)

    /**
     * La escalera (medida de legibilidad del 30-11, docs/mediciones/vista-llamada-2026-11-30/legibilidad/): a 720p y
     * 1,1 Mbit/s, QP 32–38 deja el código al 94,9 % (lo mismo que sin códec) con claves de 58–71 KB; una hoja de cálculo
     * densa (136 KB) sube a 34–40 (116 KB, 100 %). Los tres últimos, para lo que ni así cabe (y para los codificadores sin QP).
     */
    val PELDANOS = listOf(
        Peldano(1_100_000, 32, 38), Peldano(1_100_000, 34, 40), Peldano(1_100_000, 36, 42), Peldano(1_100_000, 38, 44),
        Peldano(450_000, 40, 48), Peldano(280_000, 42, 51), Peldano(140_000, 44, 51),
    )

    /** Por encima, se vuelve a codificar en el peldaño siguiente: deja margen bajo `EncuadreVideo.MAX_FOTOGRAMA` (120 000). */
    const val LIMITE_FOTOGRAMA = 118_000

    /** Tras un cambio grande (desplazarse, cambiar de ventana), se espera a que se quede quieta, como mucho esto. */
    const val ESPERA_QUIETA_MAX_MS = 3_000L

    /** Tanto sin pasarse del tope, y en el siguiente clave se prueba el peldaño de arriba (más nítido). */
    const val VOLVER_A_SUBIR_MS = 15_000L

    /** Cuánta pantalla tiene que cambiar para mandar un clave: el 10 % de los puntos muestreados. */
    const val CAMBIO_POR_MIL = 100

    /**
     * Desde cuánto cambio (por mil) entre dos capturas seguidas se considera que la pantalla **se está moviendo**
     * (desplazarse, arrastrar una ventana) y se espera a que se quede quieta (F-B, medido el 30-11: bajar una fila de
     * una hoja de cálculo cambia un 3–6 % y da P de 45–88 KB, casi un clave). El ratón o teclear quedan muy por debajo.
     */
    const val CAMBIO_MOVIMIENTO_POR_MIL = 20

    /**
     * El tamaño codificado: el de [w]×[h] dentro de 1280×720, sin agrandar y en números pares. Con [vertical] (la
     * pantalla de un teléfono de pie, más alta que ancha), dentro de 720×1280: el mismo número de puntos, girado.
     */
    fun tamano(w: Int, h: Int, vertical: Boolean = false): Pair<Int, Int> {
        if (w <= 0 || h <= 0) return 2 to 2
        val anchoMax = if (vertical && h > w) ALTO_MAX else ANCHO_MAX
        val altoMax = if (vertical && h > w) ANCHO_MAX else ALTO_MAX
        val f = minOf(1.0, anchoMax.toDouble() / w, altoMax.toDouble() / h)
        val tw = maxOf(2, (floor(w * f).toInt()) and 1.inv())
        val th = maxOf(2, (floor(h * f).toInt()) and 1.inv())
        return tw to th
    }

    /** [argb] (de [w]×[h]) reducida a [tw]×[th] promediando: las letras pequeñas aguantan mejor que tomando un punto. */
    fun reducir(argb: IntArray, w: Int, h: Int, tw: Int, th: Int): IntArray {
        if (tw == w && th == h) return argb
        val out = IntArray(tw * th)
        for (y in 0 until th) {
            val y0 = y * h / th
            val y1 = maxOf(y0 + 1, (y + 1) * h / th)
            for (x in 0 until tw) {
                val x0 = x * w / tw
                val x1 = maxOf(x0 + 1, (x + 1) * w / tw)
                var r = 0; var gg = 0; var b = 0; var n = 0
                for (yy in y0 until y1) {
                    var o = yy * w + x0
                    for (xx in x0 until x1) {
                        val c = argb[o++]
                        r += c shr 16 and 0xff; gg += c shr 8 and 0xff; b += c and 0xff; n++
                    }
                }
                out[y * tw + x] = ((r / n) shl 16) or ((gg / n) shl 8) or (b / n)
            }
        }
        return out
    }

    /** [rgb] (de [w]×[h], pares) a NV12 en [nv12] (w·h·3/2 bytes), con los pesos de Rec. 601. */
    fun nv12(rgb: IntArray, w: Int, h: Int, nv12: ByteArray) {
        val uv0 = w * h
        for (y in 0 until h) {
            for (x in 0 until w) {
                val c = rgb[y * w + x]
                val r = c shr 16 and 0xff
                val g = c shr 8 and 0xff
                val b = c and 0xff
                nv12[y * w + x] = (((66 * r + 129 * g + 25 * b + 128) shr 8) + 16).coerceIn(0, 255).toByte()
                if (y % 2 == 0 && x % 2 == 0) {
                    val o = uv0 + (y / 2) * w + x
                    nv12[o] = (((-38 * r - 74 * g + 112 * b + 128) shr 8) + 128).coerceIn(0, 255).toByte()
                    nv12[o + 1] = (((112 * r - 94 * g - 18 * b + 128) shr 8) + 128).coerceIn(0, 255).toByte()
                }
            }
        }
    }

    /** Si de [antes] a [ahora] (luminancias de un punto de cada 4×4) ha cambiado más de [CAMBIO_POR_MIL] por mil. */
    fun cambioGrande(antes: ByteArray?, ahora: ByteArray): Boolean = cambioPorMil(antes, ahora) > CAMBIO_POR_MIL

    /** Cuánto ha cambiado de [antes] a [ahora], por mil de los puntos muestreados (1000 si no hay antes). */
    fun cambioPorMil(antes: ByteArray?, ahora: ByteArray): Int {
        if (antes == null || antes.size != ahora.size || ahora.isEmpty()) return 1000
        var distintos = 0
        for (i in ahora.indices) if (abs((antes[i].toInt() and 0xff) - (ahora[i].toInt() and 0xff)) > 24) distintos++
        return (distintos * 1000L / ahora.size).toInt()
    }

    /** La luminancia de un punto de cada 4×4 del NV12 (para [cambioGrande]). */
    fun muestra(nv12: ByteArray, w: Int, h: Int): ByteArray {
        val out = ByteArray(((w + 3) / 4) * ((h + 3) / 4))
        var i = 0
        for (y in 0 until h step 4) for (x in 0 until w step 4) out[i++] = nv12[y * w + x]
        return out
    }
}
