package es.secureaudit.privchat.agenda

/**
 * Lo que pinta la pestaña Agenda (docs/diseno-calendario-notas.md §8.3): la
 * lista por dias y el dia tocado en la vista de mes. Vive en el nucleo para
 * que Android, el escritorio y el iPhone digan lo mismo con la misma agenda;
 * cada pantalla solo pone los textos y los colores.
 *
 * Puro: el «ahora» y las [Zonas] entran por parametro.
 */
object VistaAgenda {

    enum class Seccion { ATRASADO, HOY, MANANA, SEMANA, DESPUES, SIN_FECHA, HECHAS }

    enum class Clase {
        /** Una nota de Mis notas con fecha, o una tarea sin ella. */
        ENTRADA,

        /** Una nota marcada como pendiente antes de que hubiera agenda: se enseña como tarea sin fecha. */
        PENDIENTE,

        /** Un recordatorio del lote A sobre un mensaje de cualquier chat. */
        RECORDATORIO,

        /** Un envio programado a un contacto. */
        PROGRAMADO,
    }

    /** Una nota de Mis notas, con lo que la agenda necesita de ella. */
    data class Nota(val msgId: String, val texto: String, val entrada: Entrada?, val pendiente: Boolean = false)

    /** Algo con hora que no es una entrada: un recordatorio de otro chat o un envio programado. */
    data class Suelto(val msgId: String, val chatId: String, val texto: String, val instante: Double, val clase: Clase)

    data class Fila(
        val seccion: Seccion,
        val clase: Clase,
        val msgId: String,
        /** El chat del mensaje; null = Mis notas. */
        val chatId: String?,
        val texto: String,
        val entrada: Entrada? = null,
        val ocurrencia: Fecha? = null,
        /** La hora de pared **del aparato** a la que cae, para pintarla. Null en lo que no tiene fecha. */
        val momento: Momento? = null,
        val instante: Long? = null,
        val hecha: Boolean = false,
        /** Ya paso su hora (una cita de hoy que ya fue): se pinta apagada. */
        val pasada: Boolean = false,
    )

    /** Siete dias: lo que dura en la lista una entrada hecha antes de irse al filtro (§10.1). */
    const val HECHAS_VISIBLES_S = 7 * 24 * 3600L
    private const val DIA_S = 24 * 3600L
    private const val VENTANA_DIAS = 7L

    /**
     * La lista por dias, ya ordenada por seccion y, dentro, por hora.
     *
     * De una repeticion sale como mucho una fila por seccion: la pastilla de
     * cada dia es una linea en «Hoy», otra en «Mañana» y otra en «Esta
     * semana», no siete.
     */
    fun lista(
        notas: List<Nota>,
        sueltos: List<Suelto>,
        ahora: Long,
        zonas: Zonas,
        todasLasHechas: Boolean = false,
    ): List<Fila> {
        val hoy = zonas.aLocal(ahora).fecha
        val filas = ArrayList<Fila>()
        for (n in notas) {
            val e = n.entrada
            when {
                e == null -> if (n.pendiente) filas.add(Fila(Seccion.SIN_FECHA, Clase.PENDIENTE, n.msgId, null, n.texto))
                e.cuando == null -> filas.addAll(sinFecha(n, e, ahora, todasLasHechas))
                e.regla == null -> suelta(n, e, hoy, ahora, zonas, todasLasHechas)?.let { filas.add(it) }
                else -> filas.addAll(repetida(n, e, hoy, ahora, zonas, todasLasHechas))
            }
        }
        for (s in sueltos) {
            val instante = s.instante.toLong()
            val momento = zonas.aLocal(instante)
            val seccion = if (instante < ahora) Seccion.ATRASADO else seccionDe(momento.fecha, hoy)
            filas.add(Fila(seccion, s.clase, s.msgId, s.chatId, s.texto, momento = momento, instante = instante))
        }
        return filas.sortedWith(
            compareBy<Fila>({ it.seccion.ordinal }, { it.instante ?: Long.MAX_VALUE }, { it.texto }, { it.msgId }),
        )
    }

    /** Lo que cae en [dia]: todas las ocurrencias, hechas y pasadas incluidas. Es la lista bajo la vista de mes. */
    fun delDia(notas: List<Nota>, sueltos: List<Suelto>, dia: Fecha, ahora: Long, zonas: Zonas): List<Fila> {
        val hoy = zonas.aLocal(ahora).fecha
        val filas = ArrayList<Fila>()
        for (n in notas) {
            val e = n.entrada ?: continue
            if (e.cuando == null) continue
            // Una entrada anclada a otra zona puede caer, aqui, en el dia de al lado.
            for (o in e.ocurrenciasEntre(dia.masDias(-1), dia.masDias(1), tope = 3)) {
                val fila = filaDe(n, e, o, seccionDe(dia, hoy), ahora, zonas)
                if (fila.momento?.fecha == dia) filas.add(fila)
            }
        }
        for (s in sueltos) {
            val momento = zonas.aLocal(s.instante.toLong())
            if (momento.fecha != dia) continue
            filas.add(
                Fila(
                    seccionDe(dia, hoy), s.clase, s.msgId, s.chatId, s.texto,
                    momento = momento, instante = s.instante.toLong(), pasada = s.instante < ahora,
                ),
            )
        }
        return filas.sortedWith(compareBy({ it.instante ?: Long.MAX_VALUE }, { it.texto }, { it.msgId }))
    }

    /**
     * Las marcas de la vista de mes: por cada dia entre [desde] y [hasta] que
     * tiene algo, las etiquetas de lo que tiene (0 = sin etiqueta), hasta tres.
     */
    fun marcas(notas: List<Nota>, sueltos: List<Suelto>, desde: Fecha, hasta: Fecha, zonas: Zonas): Map<Fecha, List<Int>> {
        val porDia = HashMap<Fecha, MutableList<Int>>()
        fun marcar(dia: Fecha, etiqueta: Int) {
            if (dia < desde || dia > hasta) return
            val lista = porDia.getOrPut(dia) { ArrayList(3) }
            if (lista.size < 3) lista.add(etiqueta)
        }
        for (n in notas) {
            val e = n.entrada ?: continue
            if (e.cuando == null) continue
            for (o in e.ocurrenciasEntre(desde.masDias(-1), hasta.masDias(1))) {
                marcar(zonas.aLocal(e.instanteDe(o, zonas)).fecha, e.etiqueta)
            }
        }
        for (s in sueltos) marcar(zonas.aLocal(s.instante.toLong()).fecha, 0)
        return porDia
    }

    /**
     * Lo proximo de hoy o de mañana, para el subtitulo de la fila de Mis
     * notas en la lista de chats (§8.2). Null si no hay nada tan cerca.
     */
    fun proximo(notas: List<Nota>, ahora: Long, zonas: Zonas): Fila? =
        lista(notas, emptyList(), ahora, zonas)
            .filter { (it.seccion == Seccion.HOY || it.seccion == Seccion.MANANA) && !it.pasada && !it.hecha }
            .minByOrNull { it.instante ?: Long.MAX_VALUE }

    private fun sinFecha(n: Nota, e: Entrada, ahora: Long, todas: Boolean): List<Fila> {
        val hecha = e.hecha
        return when {
            hecha == null -> listOf(Fila(Seccion.SIN_FECHA, Clase.ENTRADA, n.msgId, null, n.texto, e))
            todas || ahora - hecha <= HECHAS_VISIBLES_S ->
                listOf(Fila(Seccion.HECHAS, Clase.ENTRADA, n.msgId, null, n.texto, e, hecha = true))
            else -> emptyList()
        }
    }

    private fun suelta(n: Nota, e: Entrada, hoy: Fecha, ahora: Long, zonas: Zonas, todas: Boolean): Fila? {
        val ocurrencia = e.cuando!!.fecha
        val fila = filaDe(n, e, ocurrencia, Seccion.HOY, ahora, zonas)
        val hecha = e.hecha
        if (hecha != null) {
            return fila.copy(seccion = Seccion.HECHAS).takeIf { todas || ahora - hecha <= HECHAS_VISIBLES_S }
        }
        val dia = fila.momento!!.fecha
        val seccion = when {
            // Una tarea vencida sigue ahi hasta que se haga o se borre.
            e.tipo == Entrada.Tipo.TAREA && fila.pasada -> Seccion.ATRASADO
            dia >= hoy -> seccionDe(dia, hoy)
            // Una cita de un dia anterior: un dia en «Atrasado» y despues, pasado (§4.2).
            ahora - fila.instante!! <= DIA_S -> Seccion.ATRASADO
            else -> return null
        }
        return fila.copy(seccion = seccion)
    }

    private fun repetida(n: Nota, e: Entrada, hoy: Fecha, ahora: Long, zonas: Zonas, todas: Boolean): List<Fila> {
        val filas = ArrayList<Fila>()
        val vistas = HashSet<Seccion>()
        fun poner(fila: Fila) {
            if (vistas.add(fila.seccion)) filas.add(fila)
        }
        // La ultima hecha, para poder deshacerla.
        e.hechaHasta?.let { ultima ->
            val fila = filaDe(n, e, ultima, Seccion.HECHAS, ahora, zonas)
            if (todas || ahora - fila.instante!! <= HECHAS_VISIBLES_S) poner(fila)
        }
        if (e.tipo == Entrada.Tipo.TAREA) {
            // La primera sin hacer de la ultima semana, si ya se paso.
            e.siguienteOcurrencia(hoy.masDias(-VENTANA_DIAS))?.let { o ->
                val fila = filaDe(n, e, o, Seccion.ATRASADO, ahora, zonas)
                if (fila.pasada) poner(fila)
            }
        }
        val ventana = e.ocurrenciasEntre(hoy.masDias(-1), hoy.masDias(VENTANA_DIAS + 1), tope = 32)
        for (o in ventana) {
            if (e.estaHecha(o)) continue
            val fila = filaDe(n, e, o, Seccion.HOY, ahora, zonas)
            val dia = fila.momento!!.fecha
            if (dia < hoy || dia > hoy.masDias(VENTANA_DIAS)) continue
            if (e.tipo == Entrada.Tipo.TAREA && fila.pasada) continue
            poner(fila.copy(seccion = seccionDe(dia, hoy)))
        }
        if (filas.none { it.seccion in setOf(Seccion.HOY, Seccion.MANANA, Seccion.SEMANA) }) {
            e.siguienteOcurrencia(hoy.masDias(VENTANA_DIAS + 1))?.let { poner(filaDe(n, e, it, Seccion.DESPUES, ahora, zonas)) }
        }
        return filas
    }

    private fun filaDe(n: Nota, e: Entrada, ocurrencia: Fecha, seccion: Seccion, ahora: Long, zonas: Zonas): Fila {
        val instante = e.instanteDe(ocurrencia, zonas)
        return Fila(
            seccion = seccion,
            clase = Clase.ENTRADA,
            msgId = n.msgId,
            chatId = null,
            texto = n.texto,
            entrada = e,
            ocurrencia = ocurrencia,
            momento = zonas.aLocal(instante),
            instante = instante,
            hecha = e.estaHecha(ocurrencia),
            // Un dia entero no «pasa» hasta que acaba el dia.
            pasada = if (e.diaEntero) zonas.aLocal(ahora).fecha > ocurrencia else instante < ahora,
        )
    }

    private fun seccionDe(dia: Fecha, hoy: Fecha): Seccion = when {
        dia < hoy -> Seccion.ATRASADO
        dia == hoy -> Seccion.HOY
        dia == hoy.masDias(1) -> Seccion.MANANA
        dia <= hoy.masDias(VENTANA_DIAS) -> Seccion.SEMANA
        else -> Seccion.DESPUES
    }
}

/**
 * Las listas con casillas de una nota (§4.4): las lineas que empiezan por
 * `[ ]` o `[x]`. Es texto plano a proposito: una version anterior lo enseña
 * con sus corchetes y se reenvia a un contacto tal cual.
 */
object Casillas {
    private const val VACIA = "[ ] "
    private const val HECHA = "[x] "

    data class Linea(val texto: String, val casilla: Boolean, val hecha: Boolean)

    fun tiene(texto: String): Boolean = texto.lineSequence().any { esCasilla(it) }

    fun lineas(texto: String): List<Linea> = texto.lines().map { l ->
        when {
            l.startsWith(VACIA) -> Linea(l.substring(VACIA.length), casilla = true, hecha = false)
            l.startsWith(HECHA, ignoreCase = true) -> Linea(l.substring(HECHA.length), casilla = true, hecha = true)
            else -> Linea(l, casilla = false, hecha = false)
        }
    }

    /** El texto con la casilla de la linea [indice] cambiada. Si esa linea no es una casilla, el mismo texto. */
    fun alternar(texto: String, indice: Int): String {
        val lineas = texto.lines().toMutableList()
        val l = lineas.getOrNull(indice) ?: return texto
        lineas[indice] = when {
            l.startsWith(VACIA) -> HECHA + l.substring(VACIA.length)
            l.startsWith(HECHA, ignoreCase = true) -> VACIA + l.substring(HECHA.length)
            else -> return texto
        }
        return lineas.joinToString("\n")
    }

    /** Lo que el boton «lista» del compositor hace con el borrador: empieza una casilla en una linea nueva. */
    fun empezar(borrador: String): String = when {
        borrador.isEmpty() -> VACIA
        borrador.endsWith("\n") -> borrador + VACIA
        else -> borrador + "\n" + VACIA
    }

    private fun esCasilla(linea: String) = linea.startsWith(VACIA) || linea.startsWith(HECHA, ignoreCase = true)
}
