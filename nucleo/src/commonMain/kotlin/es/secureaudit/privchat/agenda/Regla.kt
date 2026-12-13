package es.secureaudit.privchat.agenda

/**
 * La repeticion de una entrada (docs/diseno-calendario-notas.md §6).
 *
 * Se guarda **la regla** y se calcula; no se materializa una fila por
 * ocurrencia. El texto es corto y propio —`S;2;LJ;H=2026-12-31`— con una
 * correspondencia uno a uno con el subconjunto de RRULE de iCalendar (FREQ,
 * INTERVAL, BYDAY, UNTIL, COUNT), para que exportar sea traducir.
 *
 * Todo lo de aqui es puro: no mira el reloj ni la base. Y no avanza paso a
 * paso desde el principio: salta por aritmetica al periodo que toca, asi que
 * una pastilla diaria de hace diez años cuesta lo mismo que una de ayer.
 */
data class Regla(
    val cada: Frecuencia,
    /** Cada cuantos dias, semanas, meses o años. 1..[INTERVALO_MAX]. */
    val intervalo: Int = 1,
    /** Solo en la semanal: 1 = lunes … 7 = domingo. Vacio = el dia de la semana del inicio. */
    val dias: Set<Int> = emptySet(),
    /** Ultimo dia en que puede caer una ocurrencia, incluido. */
    val hasta: Fecha? = null,
    /** Numero total de ocurrencias, contando la primera. */
    val veces: Int? = null,
) {
    enum class Frecuencia(val letra: Char) { DIARIA('D'), SEMANAL('S'), MENSUAL('M'), ANUAL('A') }

    fun aTexto(): String = buildString {
        append(cada.letra).append(';').append(intervalo)
        if (cada == Frecuencia.SEMANAL && dias.isNotEmpty()) {
            append(';')
            for (d in dias.sorted()) append(LETRAS_DIA[d - 1])
        }
        hasta?.let { append(";H=").append(it.aTexto()) }
        veces?.let { append(";N=").append(it) }
    }

    /**
     * Las ocurrencias de una entrada que empieza el [inicio], de [desde] en
     * adelante (incluido), en orden, como mucho [tope].
     *
     * En los meses que no tienen el dia del inicio cae en el ultimo dia del
     * mes, y el 29 de febrero, en el 28 los años que no lo tienen (§6.2).
     */
    fun ocurrencias(inicio: Fecha, desde: Fecha, tope: Int, hastaFecha: Fecha? = null): List<Fecha> {
        val salida = ArrayList<Fecha>(minOf(tope, 64))
        if (tope <= 0) return salida
        val fin = listOfNotNull(hasta, hastaFecha).minOrNull()
        val diasSemana = if (cada == Frecuencia.SEMANAL) {
            dias.ifEmpty { setOf(inicio.diaDeLaSemana()) }.sorted()
        } else {
            emptyList()
        }
        var k = periodoDe(inicio, desde)
        var saltos = 0
        while (saltos < SALTOS_MAX && salida.size < tope) {
            saltos++
            val delPeriodo = when (cada) {
                Frecuencia.DIARIA -> listOf(inicio.masDias(k * intervalo))
                Frecuencia.SEMANAL -> {
                    val lunes = inicio.lunes().masDias(k * intervalo * 7)
                    diasSemana.map { lunes.masDias((it - 1).toLong()) }
                }
                Frecuencia.MENSUAL -> listOf(inicio.masMeses(k * intervalo, inicio.dia))
                Frecuencia.ANUAL -> listOf(inicio.masMeses(k * intervalo * 12, inicio.dia))
            }
            for ((j, f) in delPeriodo.withIndex()) {
                if (f < inicio) continue
                if (fin != null && f > fin) return salida
                if (veces != null && indice(inicio, diasSemana, k, j) >= veces) return salida
                if (f >= desde && salida.size < tope) salida.add(f)
            }
            if (delPeriodo.last().anio > ANIO_MAX) return salida
            k++
        }
        return salida
    }

    /** El periodo (0 = el del inicio) en el que cae [desde], o el anterior: nunca uno posterior. */
    private fun periodoDe(inicio: Fecha, desde: Fecha): Long {
        if (desde <= inicio) return 0
        val k = when (cada) {
            Frecuencia.DIARIA -> (desde.aDias() - inicio.aDias()) / intervalo
            Frecuencia.SEMANAL -> (desde.lunes().aDias() - inicio.lunes().aDias()) / 7 / intervalo
            Frecuencia.MENSUAL -> mesesEntre(inicio, desde) / intervalo
            Frecuencia.ANUAL -> mesesEntre(inicio, desde) / 12 / intervalo
        }
        return maxOf(0, k - 1)
    }

    /** Que numero de ocurrencia (0 = la primera) es la [j]-esima del periodo [k]. */
    private fun indice(inicio: Fecha, diasSemana: List<Int>, k: Long, j: Int): Long {
        if (cada != Frecuencia.SEMANAL) return k
        val primera = diasSemana.count { it >= inicio.diaDeLaSemana() }
        if (k == 0L) return (j - (diasSemana.size - primera)).toLong()
        return primera + (k - 1) * diasSemana.size + j
    }

    companion object {
        const val INTERVALO_MAX = 999
        const val VECES_MAX = 9999

        /** Tope de periodos recorridos en una llamada (§6.3). */
        const val SALTOS_MAX = 1000
        private const val ANIO_MAX = 9998
        private const val LETRAS_DIA = "LMXJVSD"
        private const val LARGO_MAX = 64

        /** La regla de [texto], o null si no es una regla bien formada. Nunca lanza. */
        fun deTexto(texto: String?): Regla? {
            if (texto == null || texto.isEmpty() || texto.length > LARGO_MAX) return null
            val partes = texto.split(';')
            if (partes.size < 2 || partes[0].length != 1) return null
            val cada = Frecuencia.entries.firstOrNull { it.letra == partes[0][0] } ?: return null
            val intervalo = entero(partes[1]) ?: return null
            if (intervalo !in 1..INTERVALO_MAX) return null
            var dias = emptySet<Int>()
            var hasta: Fecha? = null
            var veces: Int? = null
            for ((i, parte) in partes.withIndex()) {
                if (i < 2) continue
                when {
                    parte.startsWith("H=") -> {
                        if (hasta != null) return null
                        hasta = Fecha.deTexto(parte.substring(2)) ?: return null
                    }
                    parte.startsWith("N=") -> {
                        if (veces != null) return null
                        veces = entero(parte.substring(2))?.takeIf { it in 1..VECES_MAX } ?: return null
                    }
                    i == 2 && cada == Frecuencia.SEMANAL -> {
                        if (parte.isEmpty() || parte.length > 7) return null
                        val leidos = parte.map { LETRAS_DIA.indexOf(it) + 1 }
                        if (leidos.any { it == 0 } || leidos.toSet().size != leidos.size) return null
                        dias = leidos.toSet()
                    }
                    else -> return null
                }
            }
            return Regla(cada, intervalo, dias, hasta, veces)
        }

        private fun mesesEntre(a: Fecha, b: Fecha): Long =
            (b.anio.toLong() * 12 + b.mes) - (a.anio.toLong() * 12 + a.mes)

        private fun entero(texto: String): Int? {
            if (texto.isEmpty() || texto.length > 4) return null
            var n = 0
            for (c in texto) {
                if (c !in '0'..'9') return null
                n = n * 10 + (c - '0')
            }
            return n
        }
    }
}
