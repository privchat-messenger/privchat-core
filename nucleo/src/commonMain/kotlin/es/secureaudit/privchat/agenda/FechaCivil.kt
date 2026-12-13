package es.secureaudit.privchat.agenda

/**
 * Fechas civiles para la agenda de «Mis notas»
 * (docs/diseno-calendario-notas.md §5 y §12).
 *
 * Aqui no hay reloj ni zona horaria: una [Fecha] es un dia del calendario
 * gregoriano y nada mas. Toda la aritmetica es de enteros y se hace por
 * **dias desde 1970-01-01**, con el algoritmo de fechas civiles de Howard
 * Hinnant (dominio publico), que no tiene bucles. Es a proposito: el fallo 74
 * (un bucle que avanzaba por tiempo y no terminaba en Windows) dejo la regla
 * de que en este modulo no se avanza por tiempo, se salta por fechas.
 */
data class Fecha(val anio: Int, val mes: Int, val dia: Int) : Comparable<Fecha> {

    /** Dias desde 1970-01-01; negativo antes. */
    fun aDias(): Long {
        val a = (if (mes <= 2) anio - 1 else anio).toLong()
        val era = floorDiv(a, 400)
        val anioDeEra = a - era * 400
        val diaDelAnio = (153 * (mes + (if (mes > 2) -3 else 9)) + 2) / 5 + dia - 1
        val diaDeEra = anioDeEra * 365 + anioDeEra / 4 - anioDeEra / 100 + diaDelAnio
        return era * 146097 + diaDeEra - 719468
    }

    /** 1 = lunes … 7 = domingo. El 1970-01-01 fue jueves. */
    fun diaDeLaSemana(): Int = (floorMod(aDias() + 3, 7) + 1).toInt()

    fun masDias(n: Long): Fecha = deDias(aDias() + n)

    /**
     * [n] meses despues, **con el dia pedido** y no el de esta fecha: el 31
     * de enero mas un mes es el 28 (o 29) de febrero, y mas dos, el 31 de
     * marzo, no el 28. Por eso quien repite guarda el dia original y lo pasa
     * en [diaPedido] (docs/diseno-calendario-notas.md §6.2).
     */
    fun masMeses(n: Long, diaPedido: Int = dia): Fecha {
        val total = anio.toLong() * 12 + (mes - 1) + n
        val a = floorDiv(total, 12).toInt()
        val m = floorMod(total, 12).toInt() + 1
        return Fecha(a, m, minOf(diaPedido, diasDelMes(a, m)))
    }

    /** El lunes de la semana de esta fecha. */
    fun lunes(): Fecha = masDias(-(diaDeLaSemana() - 1).toLong())

    override fun compareTo(other: Fecha): Int = aDias().compareTo(other.aDias())

    /** `AAAA-MM-DD`. */
    fun aTexto(): String = "${cifras(anio, 4)}-${cifras(mes, 2)}-${cifras(dia, 2)}"

    companion object {
        fun deDias(dias: Long): Fecha {
            val z = dias + 719468
            val era = floorDiv(z, 146097)
            val diaDeEra = z - era * 146097
            val anioDeEra = (diaDeEra - diaDeEra / 1460 + diaDeEra / 36524 - diaDeEra / 146096) / 365
            val diaDelAnio = diaDeEra - (365 * anioDeEra + anioDeEra / 4 - anioDeEra / 100)
            val mp = (5 * diaDelAnio + 2) / 153
            val d = (diaDelAnio - (153 * mp + 2) / 5 + 1).toInt()
            val m = (if (mp < 10) mp + 3 else mp - 9).toInt()
            val a = (anioDeEra + era * 400 + (if (m <= 2) 1 else 0)).toInt()
            return Fecha(a, m, d)
        }

        fun esBisiesto(anio: Int): Boolean = (anio % 4 == 0 && anio % 100 != 0) || anio % 400 == 0

        fun diasDelMes(anio: Int, mes: Int): Int = when (mes) {
            2 -> if (esBisiesto(anio)) 29 else 28
            4, 6, 9, 11 -> 30
            else -> 31
        }

        /** Una fecha que existe, o null. Acepta solo `AAAA-MM-DD`, años 1970..9999. */
        fun deTexto(texto: String): Fecha? {
            if (texto.length != 10 || texto[4] != '-' || texto[7] != '-') return null
            val a = numero(texto, 0, 4) ?: return null
            val m = numero(texto, 5, 7) ?: return null
            val d = numero(texto, 8, 10) ?: return null
            if (a !in 1970..9999 || m !in 1..12 || d !in 1..diasDelMes(a, m)) return null
            return Fecha(a, m, d)
        }
    }
}

/**
 * Un dia y una hora de pared, sin zona: «el 14 de octubre a las 10:30» de
 * donde sea. [minutos] son los del dia, 0..1439.
 */
data class Momento(val fecha: Fecha, val minutos: Int) : Comparable<Momento> {

    val hora: Int get() = minutos / 60
    val minuto: Int get() = minutos % 60

    /** Segundos desde 1970 **si esta hora de pared fuera UTC**. No es un instante. */
    fun comoSiFueraUtc(): Long = fecha.aDias() * 86_400 + minutos * 60L

    override fun compareTo(other: Momento): Int = comoSiFueraUtc().compareTo(other.comoSiFueraUtc())

    /** `AAAA-MM-DDTHH:MM`. */
    fun aTexto(): String = "${fecha.aTexto()}T${cifras(hora, 2)}:${cifras(minuto, 2)}"

    companion object {
        /** Lo contrario de [comoSiFueraUtc]; los segundos sueltos se tiran. */
        fun deSegundosUtc(segundos: Long): Momento {
            val dias = floorDiv(segundos, 86_400)
            val resto = floorMod(segundos, 86_400)
            return Momento(Fecha.deDias(dias), (resto / 60).toInt())
        }

        /** Acepta solo `AAAA-MM-DDTHH:MM`. */
        fun deTexto(texto: String): Momento? {
            if (texto.length != 16 || texto[10] != 'T' || texto[13] != ':') return null
            val fecha = Fecha.deTexto(texto.substring(0, 10)) ?: return null
            val h = numero(texto, 11, 13) ?: return null
            val m = numero(texto, 14, 16) ?: return null
            if (h !in 0..23 || m !in 0..59) return null
            return Momento(fecha, h * 60 + m)
        }
    }
}

internal fun floorDiv(a: Long, b: Long): Long {
    val c = a / b
    return if ((a % b != 0L) && ((a < 0) != (b < 0))) c - 1 else c
}

internal fun floorMod(a: Long, b: Long): Long = a - floorDiv(a, b) * b

private fun cifras(n: Int, ancho: Int): String = n.toString().padStart(ancho, '0')

/** Solo digitos ASCII: `toIntOrNull` aceptaria un signo y digitos de otros alfabetos. */
private fun numero(texto: String, desde: Int, hasta: Int): Int? {
    var n = 0
    for (i in desde until hasta) {
        val c = texto[i]
        if (c !in '0'..'9') return null
        n = n * 10 + (c - '0')
    }
    return n
}
