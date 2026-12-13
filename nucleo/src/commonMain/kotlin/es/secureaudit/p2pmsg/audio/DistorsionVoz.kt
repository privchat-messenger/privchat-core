package es.secureaudit.p2pmsg.audio

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.floor
import kotlin.math.ln
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Voz distorsionada por contacto (docs/diseno-panico-y-voz.md §4): cambia el
 * tono y el timbre de una nota de voz **antes del códec**, en flujo, en memoria
 * y sin dependencias. Entra PCM de 16 kHz mono de 16 bits little-endian —lo
 * que ya producen las grabadoras de las tres plataformas— y sale PCM igual,
 * con la **misma duración** (±0 muestras al terminar) y la misma energía.
 *
 * ## Qué hace, en orden (§4.2)
 *
 * 1. **STFT** con ventana Hann de 1 024 muestras (64 ms) y salto de análisis
 *    de 256 (75 % de solape).
 * 2. **Envolvente espectral por cepstro**: `log|X|` → IFFT → liftro
 *    (quefrencias ≤ 30, por debajo de cualquier periodo de f0 ≥ 533 Hz, así
 *    que la envolvente no «ve» los armónicos) → FFT → `exp`. El módulo se
 *    divide por la envolvente (blanqueo), la envolvente se **deforma en
 *    frecuencia** por el factor de formantes y se vuelve a multiplicar. La
 *    ganancia por bin va acotada a ±18 dB: sin eso, en bins casi vacíos el
 *    cociente se disparaba y metía picos aislados (cazado midiendo).
 * 3. **Vocoder de fase**: la fase de cada bin avanza con su frecuencia
 *    instantánea y el salto de síntesis `256 × p`, que estira la señal por `p`.
 * 4. **ISTFT** por solape-suma, normalizada por la suma de ventanas al
 *    cuadrado y acotada por abajo en los bordes (otro pico cazado midiendo).
 * 5. **Remuestreo** cúbico (Hermite) a la duración original: es lo que aplica
 *    el tono, y mueve también los formantes por `p`; por eso el paso 2
 *    deforma por `F / p`, para que el factor **total** de formantes sea `F`.
 * 6. Energía de cada trama igualada a la de su trama de entrada (Parseval) y
 *    recorte a ±1 al convertir a 16 bits.
 *
 * ## Los factores (§4.3, §4.4)
 *
 * Son **de la nota**, no del contacto: con un factor fijo dos notas seguidas
 * tendrían la misma «voz falsa», que es una huella tan buena como la real
 * para quien compare notas. [alAzar] los saca del CSPRNG en cada nota: tres
 * de cada cuatro hacia abajo (−5 a −8 semitonos, formantes ×0,82–0,92) y una
 * hacia arriba (+5 a +7, formantes ×1,08–1,18). El salto de síntesis es
 * entero, así que el factor de tono efectivo ([factorTono]) queda cuantizado
 * a 1/256 (menos de una centésima de semitono).
 *
 * ## En flujo
 *
 * Un objeto por nota. [empujar] acepta los bytes que dé el micro, los que sean,
 * y devuelve lo que ya está listo (puede ser vacío al principio: el filtro
 * lleva un retardo fijo de 768 muestras, 48 ms, la ventana menos el salto).
 * [terminar] vacía la cola y devuelve exactamente lo que falta para que la
 * salida mida lo mismo que la entrada. Así se mete entre `micro.read` y el
 * codificador sin retener PCM ni añadir espera al soltar; una trama de 20 ms
 * cuesta ~1 ms de filtro en un móvil de gama baja (§4.5).
 *
 * Lo que **no** hace a propósito: ni efecto robot, ni ruido, ni tocar la
 * duración o el ritmo (delatan el filtro o destrozan la inteligibilidad). Y
 * no es anonimato de voz contra un laboratorio: protege de que un oyente
 * reconozca la voz (§4.8).
 */
class DistorsionVoz private constructor(
    /** Semitonos pedidos (negativo = más grave). */
    val semitonos: Double,
    /** Factor total de formantes pedido (1 = sin cambiar). */
    val factorFormantes: Double,
) {

    /** Salto de síntesis, entero: lo que estira cada trama. */
    private val saltoSintesis: Int = (SALTO * 2.0.pow(semitonos / 12.0)).roundToInt().coerceIn(SALTO / 2, SALTO * 2)

    /** El factor de tono que de verdad se aplica (cuantizado por el salto entero). */
    val factorTono: Double = saltoSintesis.toDouble() / SALTO

    /** Cuánto se deforma la envolvente en frecuencia antes del remuestreo (§4.2, paso 5). */
    private val deformacionEnvolvente: Double = factorFormantes / factorTono

    // ---- entrada: muestras pendientes de analizar ----
    private var entrada = DoubleArray(N * 8)
    private var entradaInicio = 0        // primera muestra sin consumir
    private var entradaFin = 0           // una más allá de la última recibida
    private var muestrasEntradaTotal = 0L // cuántas muestras reales han entrado (sin el relleno inicial)
    private var terminado = false

    // ---- salida estirada: solape-suma y su normalización ----
    private var estirada = DoubleArray(N * 16)
    private var pesos = DoubleArray(N * 16)
    private var estiradaBase = 0L        // índice absoluto del elemento 0 de los arrays
    private var tramasEscritas = 0L      // tramas ya sumadas
    private var completoHasta = 0L       // índice absoluto exclusivo de lo ya definitivo

    // ---- remuestreo ----
    private var siguienteSalida = 0L     // índice de la próxima muestra de salida a producir
    private var emitidas = 0L            // muestras de salida ya devueltas (sin contar las 768 descartadas)

    // ---- estado del vocoder ----
    private val faseAnterior = DoubleArray(N / 2 + 1)
    private val faseSintesis = DoubleArray(N / 2 + 1)
    private var primeraTrama = true

    // ---- búferes de trabajo, reutilizados en cada trama ----
    private val re = DoubleArray(N)
    private val im = DoubleArray(N)
    private val cepRe = DoubleArray(N)
    private val cepIm = DoubleArray(N)
    private val modulo = DoubleArray(N / 2 + 1)
    private val envolvente = DoubleArray(N / 2 + 1)
    private val logEnvolvente = DoubleArray(N / 2 + 1)
    private val resto = ByteArray(1)
    private var restoLleno = false

    init {
        // El retardo fijo del filtro: 768 ceros por delante, que se descartan
        // a la salida. Sin ellos, las primeras muestras no tendrían ventanas
        // completas encima y la normalización las inflaría.
        entradaFin = N - SALTO
    }

    /**
     * Empuja PCM (16 bits LE, mono, 16 kHz) y devuelve lo filtrado que ya está
     * listo, en el mismo formato. Puede devolver menos bytes que entraron, o
     * ninguno al principio; [terminar] remata la cuenta.
     */
    fun empujar(pcm: ByteArray): ByteArray = empujar(pcm, 0, pcm.size)

    fun empujar(pcm: ByteArray, desde: Int, cuantos: Int): ByteArray {
        check(!terminado) { "la nota ya terminó" }
        var i = desde
        val fin = desde + cuantos
        // Un byte suelto de la lectura anterior (las grabadoras leen múltiplos
        // de 2, pero no se da por hecho).
        if (restoLleno && i < fin) {
            anadirMuestra(((resto[0].toInt() and 0xFF) or (pcm[i].toInt() shl 8)).toShort().toDouble() / 32768.0)
            i++
            restoLleno = false
        }
        while (i + 1 < fin) {
            anadirMuestra(((pcm[i].toInt() and 0xFF) or (pcm[i + 1].toInt() shl 8)).toShort().toDouble() / 32768.0)
            i += 2
        }
        if (i < fin) {
            resto[0] = pcm[i]
            restoLleno = true
        }
        procesarTramasDisponibles()
        return producirSalida(hasta = Long.MAX_VALUE)
    }

    /**
     * Vacía la cola: lo que falte para que la salida tenga exactamente tantas
     * muestras como entraron. Después el objeto no sirve para más.
     */
    fun terminar(): ByteArray {
        check(!terminado) { "la nota ya terminó" }
        terminado = true
        val objetivo = muestrasEntradaTotal
        // Ceros suficientes para que la última muestra real reciba todas sus
        // ventanas, y un poco más para los 4 puntos de la interpolación.
        repeat(N + SALTO) { anadirMuestra(0.0) }
        procesarTramasDisponibles()
        completoHasta = tramasEscritas * saltoSintesis + N // todo lo escrito es ya definitivo
        return producirSalida(hasta = objetivo)
    }

    /** La pasada entera de una vez: lo mismo que [empujar] por trozos + [terminar]. */
    fun procesar(pcm: ByteArray): ByteArray {
        val a = empujar(pcm)
        val b = terminar()
        return a + b
    }

    // ------------------------------------------------------------------ entrada

    private fun anadirMuestra(v: Double) {
        if (entradaFin == entrada.size) {
            if (entradaInicio > 0) {
                entrada.copyInto(entrada, 0, entradaInicio, entradaFin)
                entradaFin -= entradaInicio
                entradaInicio = 0
            }
            if (entradaFin == entrada.size) entrada = entrada.copyOf(entrada.size * 2)
        }
        entrada[entradaFin++] = v
        if (!terminado) muestrasEntradaTotal++
    }

    private fun procesarTramasDisponibles() {
        while (entradaFin - entradaInicio >= N) {
            procesarTrama(entradaInicio)
            entradaInicio += SALTO
        }
    }

    // ------------------------------------------------------------------ una trama

    private fun procesarTrama(desde: Int) {
        // 1. STFT.
        var energiaEntrada = 0.0
        for (n in 0 until N) {
            val v = entrada[desde + n] * VENTANA[n]
            re[n] = v
            im[n] = 0.0
            energiaEntrada += v * v
        }
        fft(re, im, inversa = false)

        // Módulo y energía espectral de partida.
        for (k in 0..N / 2) {
            modulo[k] = sqrt(re[k] * re[k] + im[k] * im[k])
        }

        // 2. Envolvente por cepstro, deformada, y ganancia acotada por bin.
        if (deformacionEnvolvente != 1.0) {
            envolventeCepstral()
            for (k in 0..N / 2) {
                // E'(k) = E(k / w): la envolvente se lee en la frecuencia de origen.
                val origen = k / deformacionEnvolvente
                val eDeformada = interpolarLineal(logEnvolvente, origen)
                var ganancia = exp(eDeformada - logEnvolvente[k])
                if (ganancia > GANANCIA_MAX) ganancia = GANANCIA_MAX
                if (ganancia < GANANCIA_MIN) ganancia = GANANCIA_MIN
                modulo[k] *= ganancia
            }
        }

        // 3. Vocoder de fase: fase instantánea y avance con el salto de síntesis.
        for (k in 0..N / 2) {
            val fase = atan2(im[k], re[k])
            if (primeraTrama) {
                faseSintesis[k] = fase
            } else {
                val esperado = OMEGA[k] * SALTO
                var delta = fase - faseAnterior[k] - esperado
                delta -= TAU * floor(delta / TAU + 0.5)
                val frecuencia = OMEGA[k] + delta / SALTO
                faseSintesis[k] += frecuencia * saltoSintesis
            }
            faseAnterior[k] = fase
        }
        primeraTrama = false

        // Energía igualada a la de la trama de entrada (Parseval), antes de volver al tiempo.
        var energiaSalida = 0.0
        for (k in 0..N / 2) {
            val peso = if (k == 0 || k == N / 2) 1.0 else 2.0
            energiaSalida += peso * modulo[k] * modulo[k]
        }
        energiaSalida /= N
        val escala = if (energiaSalida > 1e-12) sqrt(energiaEntrada / energiaSalida) else 1.0

        for (k in 0..N / 2) {
            val m = modulo[k] * escala
            re[k] = m * cos(faseSintesis[k])
            im[k] = m * sin(faseSintesis[k])
        }
        for (k in 1 until N / 2) {
            re[N - k] = re[k]
            im[N - k] = -im[k]
        }
        fft(re, im, inversa = true)

        // 4. Solape-suma en el eje estirado.
        val posicion = tramasEscritas * saltoSintesis
        asegurarEstirada(posicion + N)
        val base = (posicion - estiradaBase).toInt()
        for (n in 0 until N) {
            val w = VENTANA[n]
            estirada[base + n] += re[n] * w
            pesos[base + n] += w * w
        }
        tramasEscritas++
        completoHasta = tramasEscritas * saltoSintesis
    }

    /** `logEnvolvente` ← liftro cepstral de `log(modulo)`. */
    private fun envolventeCepstral() {
        for (k in 0..N / 2) {
            val v = ln(modulo[k] + 1e-9)
            cepRe[k] = v
            cepIm[k] = 0.0
            if (k in 1 until N / 2) {
                cepRe[N - k] = v
                cepIm[N - k] = 0.0
            }
        }
        fft(cepRe, cepIm, inversa = true)
        // Liftro: solo las quefrencias bajas, que describen la envolvente y no
        // los armónicos.
        for (n in LIFTRO + 1 until N - LIFTRO) {
            cepRe[n] = 0.0
            cepIm[n] = 0.0
        }
        fft(cepRe, cepIm, inversa = false)
        for (k in 0..N / 2) logEnvolvente[k] = cepRe[k]
    }

    private fun interpolarLineal(datos: DoubleArray, x: Double): Double {
        if (x <= 0.0) return datos[0]
        val ultimo = datos.size - 1
        if (x >= ultimo) return datos[ultimo]
        val i = x.toInt()
        val f = x - i
        return datos[i] * (1 - f) + datos[i + 1] * f
    }

    private fun asegurarEstirada(hastaAbsoluto: Long) {
        val necesarioRelativo = (hastaAbsoluto - estiradaBase).toInt()
        if (necesarioRelativo <= estirada.size) return
        // Lo ya consumido por el remuestreo (menos los 2 puntos de cola que
        // Hermite necesita hacia atrás) se puede tirar.
        val consumidoAbsoluto = minOf(completoHasta, floor(siguienteSalida * factorTono).toLong() - 2)
        val tirar = (consumidoAbsoluto - estiradaBase).toInt().coerceAtLeast(0)
        if (tirar > 0) {
            estirada.copyInto(estirada, 0, tirar, estirada.size)
            pesos.copyInto(pesos, 0, tirar, pesos.size)
            estirada.fill(0.0, estirada.size - tirar, estirada.size)
            pesos.fill(0.0, pesos.size - tirar, pesos.size)
            estiradaBase += tirar
        }
        val nuevoNecesario = (hastaAbsoluto - estiradaBase).toInt()
        if (nuevoNecesario > estirada.size) {
            var tam = estirada.size
            while (tam < nuevoNecesario) tam *= 2
            estirada = estirada.copyOf(tam)
            pesos = pesos.copyOf(tam)
        }
    }

    // ------------------------------------------------------------------ salida

    /** Muestra definitiva del eje estirado, ya normalizada por la suma de ventanas. */
    private fun estiradaNormalizada(indiceAbsoluto: Long): Double {
        if (indiceAbsoluto < estiradaBase) return 0.0
        val i = (indiceAbsoluto - estiradaBase).toInt()
        if (i >= estirada.size) return 0.0
        val p = pesos[i]
        // Acotada por abajo: en los bordes la suma de ventanas tiende a cero y
        // dividir por ella inflaría el ruido residual.
        return estirada[i] / (if (p < PESO_MINIMO) PESO_MINIMO else p)
    }

    /**
     * Remuestrea lo definitivo del eje estirado al eje original y lo devuelve
     * como PCM de 16 bits. Las primeras [RETARDO] muestras (el relleno inicial)
     * no se devuelven. Con [hasta] se limita cuántas muestras reales salen en
     * total (al terminar: exactamente las que entraron).
     */
    private fun producirSalida(hasta: Long): ByteArray {
        val salida = ArrayList<Short>(0)
        var buffer = ByteArray(4096)
        var n = 0
        while (true) {
            if (emitidas >= hasta) break
            val t = siguienteSalida * factorTono
            val i0 = floor(t).toLong()
            // Hermite necesita i0-1 .. i0+2 definitivos.
            if (i0 + 2 >= completoHasta && !terminado) break
            if (terminado && i0 + 2 >= completoHasta && emitidas >= hasta) break
            val f = t - i0
            val y0 = estiradaNormalizada(i0 - 1)
            val y1 = estiradaNormalizada(i0)
            val y2 = estiradaNormalizada(i0 + 1)
            val y3 = estiradaNormalizada(i0 + 2)
            val v = hermite(y0, y1, y2, y3, f)
            siguienteSalida++
            if (siguienteSalida <= RETARDO) continue // el relleno inicial no sale
            var s = (v * 32767.0).roundToInt()
            if (s > 32767) s = 32767
            if (s < -32768) s = -32768
            if (n + 2 > buffer.size) buffer = buffer.copyOf(buffer.size * 2)
            buffer[n++] = (s and 0xFF).toByte()
            buffer[n++] = ((s shr 8) and 0xFF).toByte()
            emitidas++
        }
        return buffer.copyOf(n)
    }

    private fun hermite(y0: Double, y1: Double, y2: Double, y3: Double, f: Double): Double {
        val c0 = y1
        val c1 = 0.5 * (y2 - y0)
        val c2 = y0 - 2.5 * y1 + 2.0 * y2 - 0.5 * y3
        val c3 = 0.5 * (y3 - y0) + 1.5 * (y1 - y2)
        return ((c3 * f + c2) * f + c1) * f + c0
    }

    companion object {
        /** Ventana de análisis: 1 024 muestras = 64 ms a 16 kHz. */
        const val N = 1024

        /** Salto de análisis: 256 = 75 % de solape. */
        const val SALTO = 256

        /** Retardo fijo del filtro en muestras (48 ms): la ventana menos el salto. */
        const val RETARDO = N - SALTO

        const val TASA = 16_000

        /** Quefrencia máxima del liftro: por debajo del periodo de cualquier f0 ≥ 533 Hz. */
        private const val LIFTRO = 30

        /** ±18 dB de ganancia por bin, como mucho. */
        private val GANANCIA_MAX = 10.0.pow(18.0 / 20.0)
        private val GANANCIA_MIN = 1.0 / GANANCIA_MAX

        /** Suelo de la suma de ventanas al cuadrado en la normalización. */
        private const val PESO_MINIMO = 0.1

        private const val TAU = 2.0 * PI

        private val VENTANA = DoubleArray(N) { n -> 0.5 - 0.5 * cos(TAU * n / N) }
        private val OMEGA = DoubleArray(N / 2 + 1) { k -> TAU * k / N }

        /** Rangos de §4.3 (B4): hacia abajo 3 de cada 4 notas. */
        const val ABAJO_SEMITONOS_MIN = -8.0
        const val ABAJO_SEMITONOS_MAX = -5.0
        const val ABAJO_FORMANTES_MIN = 0.82
        const val ABAJO_FORMANTES_MAX = 0.92
        const val ARRIBA_SEMITONOS_MIN = 5.0
        const val ARRIBA_SEMITONOS_MAX = 7.0
        const val ARRIBA_FORMANTES_MIN = 1.08
        const val ARRIBA_FORMANTES_MAX = 1.18

        /** Con factores dados (pruebas y mediciones). */
        fun con(semitonos: Double, factorFormantes: Double): DistorsionVoz = DistorsionVoz(semitonos, factorFormantes)

        /**
         * Los factores de una nota nueva, del CSPRNG (nunca `Random` con
         * semilla): a quien compare dos notas no le sirve la «voz falsa» de la
         * primera para reconocer la segunda.
         */
        fun alAzar(): DistorsionVoz {
            val arriba = CryptoPrimitives.randomInt(4) == 0
            val u1 = CryptoPrimitives.randomInt(10_000) / 10_000.0
            val u2 = CryptoPrimitives.randomInt(10_000) / 10_000.0
            return if (arriba) {
                DistorsionVoz(
                    ARRIBA_SEMITONOS_MIN + (ARRIBA_SEMITONOS_MAX - ARRIBA_SEMITONOS_MIN) * u1,
                    ARRIBA_FORMANTES_MIN + (ARRIBA_FORMANTES_MAX - ARRIBA_FORMANTES_MIN) * u2,
                )
            } else {
                DistorsionVoz(
                    ABAJO_SEMITONOS_MIN + (ABAJO_SEMITONOS_MAX - ABAJO_SEMITONOS_MIN) * u1,
                    ABAJO_FORMANTES_MIN + (ABAJO_FORMANTES_MAX - ABAJO_FORMANTES_MIN) * u2,
                )
            }
        }

        /**
         * FFT radix-2 iterativa en el sitio (N potencia de dos). La inversa
         * divide por N. Unas 60 líneas, sin dependencias: lo que cuesta la
         * trama son cuatro de estas.
         */
        internal fun fft(re: DoubleArray, im: DoubleArray, inversa: Boolean) {
            val n = re.size
            // Reordenación por bits invertidos.
            var j = 0
            for (i in 1 until n) {
                var bit = n shr 1
                while (j and bit != 0) {
                    j = j xor bit
                    bit = bit shr 1
                }
                j = j xor bit
                if (i < j) {
                    val tr = re[i]; re[i] = re[j]; re[j] = tr
                    val ti = im[i]; im[i] = im[j]; im[j] = ti
                }
            }
            var longitud = 2
            while (longitud <= n) {
                val angulo = (if (inversa) TAU else -TAU) / longitud
                val wRe = cos(angulo)
                val wIm = sin(angulo)
                var i = 0
                while (i < n) {
                    var cr = 1.0
                    var ci = 0.0
                    val mitad = longitud / 2
                    for (k in 0 until mitad) {
                        val a = i + k
                        val b = a + mitad
                        val xr = re[b] * cr - im[b] * ci
                        val xi = re[b] * ci + im[b] * cr
                        re[b] = re[a] - xr
                        im[b] = im[a] - xi
                        re[a] += xr
                        im[a] += xi
                        val ncr = cr * wRe - ci * wIm
                        ci = cr * wIm + ci * wRe
                        cr = ncr
                    }
                    i += longitud
                }
                longitud = longitud shl 1
            }
            if (inversa) {
                for (i in 0 until n) {
                    re[i] /= n
                    im[i] /= n
                }
            }
        }
    }
}
