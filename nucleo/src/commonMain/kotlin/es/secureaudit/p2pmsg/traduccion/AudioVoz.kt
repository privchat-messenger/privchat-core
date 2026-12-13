package es.secureaudit.p2pmsg.traduccion

/**
 * Lo común de llevar una nota de voz a lo que pide Whisper: PCM mono a
 * 16 kHz en coma flotante (docs/diseno-traduccion-chats.md §9.1). El
 * descodificador de Opus es el de cada plataforma (Concentus, AudioConverter);
 * aquí solo va lo que no depende de ella.
 */
object AudioVoz {

    const val FRECUENCIA = 16_000

    /**
     * Los paquetes de un Ogg (RFC 3533), en orden: en un Ogg Opus, el primero
     * es `OpusHead`, el segundo `OpusTags` y los demás, audio. Null si los
     * bytes no son un Ogg bien formado. No comprueba el CRC: lo que llega aquí
     * ya salió descifrado y autenticado del ContentVault.
     */
    fun paquetesOgg(b: ByteArray): List<ByteArray>? {
        val sal = ArrayList<ByteArray>()
        var p = 0
        var pendiente = ByteArray(0)
        while (p + 27 <= b.size) {
            if (b[p] != 'O'.code.toByte() || b[p + 1] != 'g'.code.toByte() || b[p + 2] != 'g'.code.toByte() || b[p + 3] != 'S'.code.toByte()) return null
            val segmentos = b[p + 26].toInt() and 0xff
            val tabla = p + 27
            var datos = tabla + segmentos
            if (datos > b.size) return null
            for (i in 0 until segmentos) {
                val largo = b[tabla + i].toInt() and 0xff
                if (datos + largo > b.size) return null
                pendiente += b.copyOfRange(datos, datos + largo)
                datos += largo
                if (largo < 255) {
                    sal.add(pendiente)
                    pendiente = ByteArray(0)
                    if (sal.size > MAX_PAQUETES) return null
                }
            }
            p = datos
        }
        return sal.takeIf { it.size >= 2 }
    }

    /** (canales, pre-skip en muestras de 48 kHz) de un `OpusHead`, o null si no lo es. */
    fun cabeceraOpus(opusHead: ByteArray): Pair<Int, Int>? {
        if (opusHead.size < 19 || opusHead.decodeToString(0, 8) != "OpusHead") return null
        val canales = opusHead[9].toInt() and 0xff
        if (canales !in 1..2) return null
        val preSkip = (opusHead[10].toInt() and 0xff) or ((opusHead[11].toInt() and 0xff) shl 8)
        return canales to preSkip
    }

    /** PCM de 16 bits mono a 16 kHz → [-1, 1]. */
    fun deCortos(pcm: ShortArray, desde: Int = 0, hasta: Int = pcm.size): FloatArray {
        val d = desde.coerceIn(0, pcm.size)
        val h = hasta.coerceIn(d, pcm.size)
        return FloatArray(h - d) { pcm[d + it] / 32768f }
    }

    /** PCM de 16 bits little-endian, mono, 16 kHz (lo que da Codec2) → [-1, 1]. */
    fun dePcm16Le(b: ByteArray): FloatArray =
        FloatArray(b.size / 2) { i -> ((b[2 * i].toInt() and 0xff) or (b[2 * i + 1].toInt() shl 8)).toShort() / 32768f }

    /**
     * PCM de 16 bits little-endian a 48 kHz, con [canales] entrelazados, → mono
     * a 16 kHz en [-1, 1]. Mezcla los canales, pasa un filtro paso bajo (seno
     * cardinal con ventana de Hamming, corte a 7 kHz) y se queda con una
     * muestra de cada tres.
     */
    fun de48kLe(b: ByteArray, canales: Int): FloatArray {
        val c = canales.coerceAtLeast(1)
        val n = b.size / (2 * c)
        val mono = FloatArray(n)
        for (i in 0 until n) {
            var suma = 0
            for (k in 0 until c) {
                val q = 2 * (i * c + k)
                suma += ((b[q].toInt() and 0xff) or (b[q + 1].toInt() shl 8)).toShort()
            }
            mono[i] = suma / (32768f * c)
        }
        val sal = FloatArray(n / 3)
        val medio = FILTRO.size / 2
        for (j in sal.indices) {
            val centro = j * 3
            var v = 0f
            for (t in FILTRO.indices) {
                val q = centro + t - medio
                if (q in 0 until n) v += mono[q] * FILTRO[t]
            }
            sal[j] = v
        }
        return sal
    }

    /** 63 coeficientes: corte a 7 kHz sobre 48 kHz, ganancia 1 en continua. */
    private val FILTRO: FloatArray = run {
        val n = 63
        val fc = 7000.0 / 48000.0
        val h = DoubleArray(n) { i ->
            val x = i - (n - 1) / 2.0
            val seno = if (x == 0.0) 2 * fc else kotlin.math.sin(2 * kotlin.math.PI * fc * x) / (kotlin.math.PI * x)
            seno * (0.54 - 0.46 * kotlin.math.cos(2 * kotlin.math.PI * i / (n - 1)))
        }
        val suma = h.sum()
        FloatArray(n) { (h[it] / suma).toFloat() }
    }

    /** Una nota de 15 min a 20 ms por paquete son 45 000; más no es una nota. */
    private const val MAX_PAQUETES = 100_000
}
