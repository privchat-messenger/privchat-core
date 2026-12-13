package es.secureaudit.privchat.agenda

/**
 * Una entrada de la agenda de «Mis notas»: lo que es de calendario de un
 * mensaje con fecha (docs/diseno-calendario-notas.md §4). El texto y los
 * adjuntos son los del mensaje; aqui solo vive el cuando.
 *
 * Nada de esto viaja. Y nada de esto mira el reloj: quien pregunta trae el
 * «ahora» y las [Zonas].
 */
data class Entrada(
    val msgId: String,
    val tipo: Tipo = Tipo.CITA,
    /** Dia entero: avisa a las [HORA_DIA_ENTERO] y no tiene hora que pintar. */
    val diaEntero: Boolean = false,
    /** La primera ocurrencia, en hora de pared. Null = tarea sin fecha. */
    val cuando: Momento? = null,
    /** Null = viaja con el usuario (la zona del aparato en cada calculo); si no, anclada a esa zona IANA. */
    val zona: String? = null,
    val duracionMin: Int? = null,
    val regla: Regla? = null,
    /** Ocurrencias saltadas a mano. */
    val excepciones: Set<Fecha> = emptySet(),
    /** Minutos antes de la hora en que avisar. 0 = a la hora. Hasta [AVISOS_MAX]. */
    val avisos: List<Int> = listOf(0),
    /** Cache: el instante (epoch s) del proximo aviso, o null si no queda ninguno. */
    val proximo: Double? = null,
    /** El instante planificado del ultimo aviso ya dado. Nada anterior vuelve a avisar. */
    val avisado: Double? = null,
    /** Pospuesto a este instante: manda sobre [proximo]. */
    val pospuesto: Double? = null,
    /** Una entrada sin repeticion: cuando se marco hecha. */
    val hecha: Double? = null,
    /** Una repeticion: la ultima ocurrencia hecha; las de antes tambien lo estan. */
    val hechaHasta: Fecha? = null,
    /** 0 = ninguna; 1..[ETIQUETAS]. */
    val etiqueta: Int = 0,
) {
    enum class Tipo { CITA, TAREA }

    /** Un aviso concreto: de que ocurrencia es y en que instante toca. */
    data class Aviso(val ocurrencia: Fecha, val instante: Long, val minutosAntes: Int)

    /** El instante en que toca avisar ahora mismo, pospuesto incluido. */
    val tocaEn: Double? get() = pospuesto ?: proximo

    /** La hora de pared de una ocurrencia: la de la entrada, o las nueve si es de dia entero. */
    fun horaDe(ocurrencia: Fecha): Momento =
        Momento(ocurrencia, if (diaEntero) HORA_DIA_ENTERO else (cuando?.minutos ?: HORA_DIA_ENTERO))

    fun instanteDe(ocurrencia: Fecha, zonas: Zonas): Long = zonas.aInstante(horaDe(ocurrencia), zona)

    fun estaHecha(ocurrencia: Fecha): Boolean =
        if (regla == null) hecha != null else hechaHasta != null && ocurrencia <= hechaHasta

    /**
     * Las ocurrencias entre [desde] y [hasta] (incluidos), sin las saltadas.
     * Es lo que pinta la vista de mes; el tope es por entrada (§6.3).
     */
    fun ocurrenciasEntre(desde: Fecha, hasta: Fecha, tope: Int = OCURRENCIAS_POR_VENTANA): List<Fecha> {
        val inicio = cuando?.fecha ?: return emptyList()
        if (hasta < desde) return emptyList()
        val todas = if (regla == null) {
            if (inicio in desde..hasta) listOf(inicio) else emptyList()
        } else {
            regla.ocurrencias(inicio, desde, tope + excepciones.size, hasta)
        }
        return todas.filter { it !in excepciones }.take(tope)
    }

    /** La primera ocurrencia sin hacer ni saltar de [desde] en adelante, o null. */
    fun siguienteOcurrencia(desde: Fecha): Fecha? {
        val inicio = cuando?.fecha ?: return null
        if (regla == null) return inicio.takeIf { it >= desde && hecha == null && it !in excepciones }
        val corte = hechaHasta?.masDias(1)?.let { maxOf(it, desde) } ?: desde
        return regla.ocurrencias(inicio, corte, excepciones.size + 1).firstOrNull { it !in excepciones }
    }

    /**
     * El primer aviso **posterior** a [despuesDe] (epoch s), o null si ya no
     * queda ninguno. Lo hecho y lo saltado no avisan.
     *
     * No basta con mirar la primera ocurrencia que venga: con un aviso «un
     * dia antes», el de la ocurrencia de pasado mañana puede tocar antes que
     * el «a la hora» de la de mañana. Se miran todas las ocurrencias cuyo
     * aviso mas madrugador podria caer en la ventana y se elige el menor.
     */
    fun proximoAviso(despuesDe: Long, zonas: Zonas): Aviso? {
        val inicio = cuando?.fecha ?: return null
        if (avisos.isEmpty()) return null
        if (regla == null && hecha != null) return null
        val margenDias = (avisos.max() / MINUTOS_DIA) + 2L
        // Dos dias de holgura hacia atras: la zona puede ir hasta 14 h por
        // delante de UTC y el aviso «a la hora» de ayer podria seguir pendiente.
        val desde = zonas.aLocal(despuesDe, zona).fecha.masDias(-2)
        val candidatas = if (regla == null) {
            listOf(inicio)
        } else {
            val corte = hechaHasta?.masDias(1)?.let { maxOf(it, desde) } ?: desde
            val primeras = regla.ocurrencias(inicio, corte, OCURRENCIAS_POR_AVISO + excepciones.size)
            val primera = primeras.firstOrNull { it !in excepciones } ?: return null
            // Hasta donde puede haber un aviso que gane al de la primera.
            primeras.filter { it <= primera.masDias(margenDias) || it <= desde.masDias(margenDias + 2) }
        }
        var mejor: Aviso? = null
        for (ocurrencia in candidatas) {
            if (ocurrencia in excepciones || estaHecha(ocurrencia)) continue
            val hora = instanteDe(ocurrencia, zonas)
            for (antes in avisos) {
                val instante = hora - antes * 60L
                if (instante <= despuesDe) continue
                if (mejor == null || instante < mejor.instante) mejor = Aviso(ocurrencia, instante, antes)
            }
        }
        return mejor
    }

    /** Los [cuantos] avisos siguientes a [despuesDe], en orden. Para planificar por adelantado (§3.3, §3.4). */
    fun proximosAvisos(despuesDe: Long, cuantos: Int, zonas: Zonas): List<Aviso> {
        val salida = ArrayList<Aviso>(cuantos)
        var desde = despuesDe
        while (salida.size < cuantos) {
            val aviso = proximoAviso(desde, zonas) ?: break
            salida.add(aviso)
            desde = aviso.instante
        }
        return salida
    }

    companion object {
        /** Las 9:00: la hora a la que avisa una entrada de dia entero (§5.2). */
        const val HORA_DIA_ENTERO = 9 * 60
        const val AVISOS_MAX = 3
        /** Un aviso con mas de cuatro semanas de adelanto no es un aviso. */
        const val AVISO_ANTES_MAX = 28 * 24 * 60
        const val ETIQUETAS = 4
        const val EXCEPCIONES_MAX = 64
        const val OCURRENCIAS_POR_VENTANA = 366
        private const val OCURRENCIAS_POR_AVISO = 64
        private const val MINUTOS_DIA = 24 * 60

        /** `0,60,1440` → [0, 60, 1440]. Lo que no sea un numero valido se tira; nunca lanza. */
        fun avisosDeTexto(texto: String?): List<Int> {
            if (texto.isNullOrEmpty() || texto.length > 32) return emptyList()
            return texto.split(',')
                .mapNotNull { p -> p.takeIf { it.length in 1..6 && it.all { c -> c in '0'..'9' } }?.toInt() }
                .filter { it in 0..AVISO_ANTES_MAX }
                .distinct()
                .sorted()
                .take(AVISOS_MAX)
        }

        fun avisosATexto(avisos: List<Int>): String = avisos.distinct().sorted().take(AVISOS_MAX).joinToString(",")

        fun excepcionesDeTexto(texto: String?): Set<Fecha> {
            if (texto.isNullOrEmpty() || texto.length > EXCEPCIONES_MAX * 11) return emptySet()
            return texto.split(',').mapNotNull { Fecha.deTexto(it) }.take(EXCEPCIONES_MAX).toSet()
        }

        fun excepcionesATexto(excepciones: Set<Fecha>): String? =
            excepciones.sorted().takeLast(EXCEPCIONES_MAX).joinToString(",") { it.aTexto() }.ifEmpty { null }

        /** `cuando_local` de la base: con hora, o solo el dia (que es dia entero). */
        fun cuandoDeTexto(texto: String?): Momento? {
            if (texto == null) return null
            return Momento.deTexto(texto) ?: Fecha.deTexto(texto)?.let { Momento(it, HORA_DIA_ENTERO) }
        }
    }
}
