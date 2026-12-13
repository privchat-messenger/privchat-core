package es.secureaudit.privchat.malla

/**
 * Cuánto ocupa la radio cada paquete, para que PrivChat no pase del límite
 * de emisión de la región **ni del 10 % de la hora en ninguna parte**
 * (docs/diseno-meshtastic.md §10, decisión 10). La fórmula es la de LoRa
 * (tiempo de símbolo, preámbulo y símbolos de carga); los preajustes son
 * los de Meshtastic. Un preajuste que no conozcamos se trata como
 * `LongFast`, el más lento de los habituales, para no quedarse corto.
 */
object TiempoDeAire {
    class Modem(val sf: Int, val anchoKhz: Double, val cr: Int)

    /** Preajuste de Meshtastic → (SF, ancho de banda, tasa 4/(4+cr)). */
    fun modemDePreajuste(preajuste: Int): Modem = when (preajuste) {
        0 -> Modem(11, 250.0, 1)   // LONG_FAST
        1 -> Modem(12, 125.0, 4)   // LONG_SLOW
        2 -> Modem(12, 62.5, 4)    // VERY_LONG_SLOW
        3 -> Modem(10, 250.0, 1)   // MEDIUM_SLOW
        4 -> Modem(9, 250.0, 1)    // MEDIUM_FAST
        5 -> Modem(8, 250.0, 1)    // SHORT_SLOW
        6 -> Modem(7, 250.0, 1)    // SHORT_FAST
        7 -> Modem(11, 125.0, 4)   // LONG_MODERATE
        8 -> Modem(7, 500.0, 1)    // SHORT_TURBO
        9 -> Modem(11, 500.0, 1)   // LONG_TURBO
        else -> Modem(11, 250.0, 1)
    }

    fun modem(config: Meshtastic.ConfigLora): Modem =
        if (config.usaPreajuste || config.factorDispersion == 0L) modemDePreajuste(config.preajuste)
        else Modem(config.factorDispersion.toInt(), config.anchoKhz.toDouble(), maxOf(1, config.tasaCodificacion.toInt() - 4))

    /**
     * Milisegundos en el aire de un paquete LoRa de [bytes] (lo que va por
     * la radio: la cabecera de 16 B de Meshtastic más el `Data` cifrado).
     * Preámbulo de 16 símbolos, cabecera explícita y CRC, como Meshtastic.
     */
    fun ms(bytes: Int, m: Modem): Double {
        val tSym = (1 shl m.sf).toDouble() / m.anchoKhz   // ms
        val de = if (tSym > 16.0) 1 else 0                 // optimización de tasa baja
        val numerador = 8 * bytes - 4 * m.sf + 28 + 16
        val simbolosCarga = 8 + maxOf(0, ceil(numerador.toDouble() / (4 * (m.sf - 2 * de))) * (m.cr + 4))
        val preambulo = (16 + 4.25) * tSym
        return preambulo + simbolosCarga * tSym
    }

    /** Lo que ocupa una trama nuestra de [carga] bytes: cabecera de la malla (16) + `Data` (~4 + carga). */
    fun msDeTrama(carga: Int, m: Modem): Double = ms(16 + 4 + carga, m)

    private fun ceil(x: Double): Int {
        val i = x.toInt()
        return if (x > i) i + 1 else i
    }
}
