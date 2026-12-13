package es.secureaudit.privchat.agenda

import es.secureaudit.p2pmsg.storage.SecureStorage

/** Un aviso que ha vencido y hay que enseñar: de la agenda o un recordatorio del lote A. */
data class AvisoVencido(
    val msgId: String,
    /** El chat del mensaje: mi propio id si es de Mis notas. */
    val chatId: String,
    val texto: String,
    val deAgenda: Boolean,
    /** Cuando tocaba (epoch s). */
    val tocaba: Double,
    /** De que ocurrencia es el aviso, para poder darla por hecha desde el. Null en un recordatorio. */
    val ocurrencia: Fecha? = null,
)

/** Lo que el usuario elige al poner fecha a una nota. */
data class DatosEntrada(
    val tipo: Entrada.Tipo = Entrada.Tipo.CITA,
    val diaEntero: Boolean = false,
    val cuando: Momento? = null,
    val zona: String? = null,
    val duracionMin: Int? = null,
    val regla: Regla? = null,
    val avisos: List<Int> = listOf(0),
    val etiqueta: Int = 0,
)

/**
 * La agenda de «Mis notas» (docs/diseno-calendario-notas.md): poner fecha a
 * una nota, marcarla hecha, saltar una ocurrencia, posponer, y decir que
 * avisos han vencido.
 *
 * Todo es local: aqui no hay transporte ni sesion, solo el almacen. El
 * «ahora» lo trae siempre quien llama, en epoch segundos, y por eso las
 * pruebas recorren un año entero sin esperar a que pase.
 */
class AgendaMotor(
    private val storage: SecureStorage,
    private val miPeerId: String,
    private val zonas: Zonas = ZonasDelSistema,
) {
    /** La zona del aparato la ultima vez que se calculo. Si cambia, hay que recalcular (§5.2). */
    private var zonaVista: String? = null

    fun entradas(): List<Entrada> = storage.agendaDe(miPeerId).map { it.aEntrada() }

    fun entrada(msgId: String): Entrada? = storage.agenda(msgId)?.aEntrada()

    /**
     * Pone (o cambia) la fecha de una nota. Solo sobre mensajes de Mis notas:
     * texto o adjunto bajo mi propio id. Lo que ya paso no avisa: el primer
     * aviso es el primero posterior a [ahora].
     */
    fun poner(msgId: String, datos: DatosEntrada, ahora: Double): Entrada {
        val m = storage.storedMessage(msgId) ?: throw IllegalArgumentException("No hay tal nota")
        require(m.peerId == miPeerId && m.msgType in TIPOS_DE_NOTA) { "Solo una nota puede tener fecha" }
        val anterior = entrada(msgId)
        val avisos = if (datos.cuando == null) {
            emptyList()
        } else {
            datos.avisos.filter { it in 0..Entrada.AVISO_ANTES_MAX }.distinct().sorted().take(Entrada.AVISOS_MAX)
        }
        val limpia = Entrada(
            msgId = msgId,
            tipo = datos.tipo,
            diaEntero = datos.diaEntero && datos.cuando != null,
            cuando = datos.cuando,
            zona = datos.zona?.trim()?.takeIf { it.isNotEmpty() && it.length <= ZONA_MAX },
            duracionMin = datos.duracionMin?.takeIf { it in 1..DURACION_MAX },
            regla = datos.regla?.takeIf { datos.cuando != null },
            // Cambiar el cuando o la regla deja sin sentido lo saltado y lo hecho de antes.
            excepciones = anterior?.excepciones?.takeIf { anterior.cuando == datos.cuando && anterior.regla == datos.regla }
                ?: emptySet(),
            avisos = avisos,
            avisado = anterior?.avisado,
            hecha = anterior?.hecha?.takeIf { datos.regla == null },
            hechaHasta = anterior?.hechaHasta?.takeIf { anterior.cuando == datos.cuando && anterior.regla == datos.regla },
            etiqueta = datos.etiqueta.takeIf { it in 0..Entrada.ETIQUETAS } ?: 0,
        )
        return guardar(limpia.conProximo(ahora))
    }

    /** Le quita la fecha a una nota. La nota se queda. */
    fun quitar(msgId: String) = storage.borrarAgenda(msgId)

    /**
     * Marca hecha (o deshace) una entrada. En una repeticion, [ocurrencia] es
     * la que se da por hecha: la pastilla de hoy no quita la de mañana (§6.4).
     */
    fun marcarHecha(msgId: String, hecha: Boolean, ocurrencia: Fecha?, ahora: Double): Entrada? {
        val e = entrada(msgId) ?: return null
        val nueva = if (e.regla == null) {
            e.copy(hecha = if (hecha) ahora else null, pospuesto = null)
        } else {
            val cual = ocurrencia ?: return e
            e.copy(
                hechaHasta = if (hecha) maxOf(cual, e.hechaHasta ?: cual) else cual.masDias(-1).takeIf { it >= e.cuando!!.fecha },
                pospuesto = null,
            )
        }
        return guardar(nueva.conProximo(ahora))
    }

    /** «Saltar esta»: la ocurrencia no avisa ni se pinta. La mas antigua se cae al pasar del tope. */
    fun saltar(msgId: String, ocurrencia: Fecha, ahora: Double): Entrada? {
        val e = entrada(msgId) ?: return null
        if (e.regla == null) return e
        val excepciones = (e.excepciones + ocurrencia).sorted().takeLast(Entrada.EXCEPCIONES_MAX).toSet()
        return guardar(e.copy(excepciones = excepciones, pospuesto = null).conProximo(ahora))
    }

    /** Posponer mueve el aviso, no la cita (§7). */
    fun posponer(msgId: String, hasta: Double, ahora: Double): Entrada? {
        val e = entrada(msgId) ?: return null
        if (hasta <= ahora) return e
        return guardar(e.copy(pospuesto = hasta))
    }

    /**
     * Los avisos de la agenda que han vencido a [ahora], uno por entrada
     * aunque una repeticion haya vencido varias veces (§3.6). Cada entrada
     * queda apuntando a su siguiente aviso. Lo que vencio hace mas de
     * [CADUCA_S] no se devuelve: se queda en «Atrasado» y ya.
     */
    fun vencidos(ahora: Double): List<AvisoVencido> {
        val salida = ArrayList<AvisoVencido>()
        for (fila in storage.agendaVencida(ahora)) {
            val e = fila.aEntrada()
            val tocaba = e.tocaEn ?: continue
            val m = storage.storedMessage(e.msgId)
            if (m == null) {
                storage.borrarAgenda(e.msgId)
                continue
            }
            // De que ocurrencia era: la del aviso planificado si lo hay; si solo
            // quedaba el pospuesto, la primera sin hacer alrededor de su hora.
            val ocurrencia = e.proximo?.let { e.proximoAviso(it.toLong() - 1, zonas)?.ocurrencia }
                ?: e.siguienteOcurrencia(zonas.aLocal(tocaba.toLong(), e.zona).fecha.masDias(-1))
            guardar(e.copy(avisado = maxOf(ahora, e.avisado ?: 0.0), pospuesto = null).conProximo(ahora))
            if (ahora - tocaba > CADUCA_S) continue
            val texto = if (m.msgType == "attachment") m.pie?.takeIf { it.isNotBlank() } ?: m.body else m.body
            salida.add(AvisoVencido(e.msgId, m.peerId, texto, deAgenda = true, tocaba = tocaba, ocurrencia = ocurrencia))
        }
        return salida
    }

    /**
     * Vuelve a calcular el proximo aviso de todas las entradas. Hace falta
     * cuando cambia la zona del aparato o salta el reloj, y tras una mudanza.
     * Devuelve true si algo cambio.
     */
    fun recalcular(ahora: Double): Boolean {
        var cambio = false
        for (e in entradas()) {
            val nueva = e.conProximo(ahora)
            if (nueva.proximo != e.proximo) {
                guardar(nueva)
                cambio = true
            }
        }
        zonaVista = zonas.delAparato()
        return cambio
    }

    /** Recalcula solo si la zona del aparato ya no es la de la ultima vez. Barato: va en cada tick. */
    fun recalcularSiCambioLaZona(ahora: Double): Boolean {
        val zona = zonas.delAparato()
        if (zonaVista == null) {
            zonaVista = zona
            return false
        }
        return if (zona != zonaVista) recalcular(ahora) else false
    }

    /**
     * Los [cuantos] instantes siguientes (epoch s, redondeados al minuto) en
     * que habra que avisar, de la agenda y de los recordatorios de cualquier
     * chat. **Solo horas**: es lo unico que puede salir de la base, para la
     * alarma del sistema y para planificar con el almacen cerrado (§3.2-3.4).
     */
    fun proximosInstantes(cuantos: Int, ahora: Double): List<Long> {
        val instantes = ArrayList<Long>()
        for (e in entradas()) {
            e.pospuesto?.let { instantes.add(it.toLong()) }
            val desde = maxOf(ahora, e.avisado ?: 0.0).toLong()
            // Lo vencido sin avisar todavia tambien cuenta: toca ya.
            e.proximo?.takeIf { it <= ahora && e.pospuesto == null }?.let { instantes.add(it.toLong()) }
            e.proximosAvisos(desde, cuantos, zonas).forEach { instantes.add(it.instante) }
        }
        storage.recordatoriosPuestos().forEach { instantes.add(it.second.toLong()) }
        return instantes.map { it - it % 60 }.distinct().sorted().take(cuantos)
    }

    /** El instante del aviso mas proximo, o null si no hay ninguno. */
    fun proximoInstante(ahora: Double): Long? = proximosInstantes(1, ahora).firstOrNull()

    /** Las filas que dejo una version anterior al borrar una nota con fecha (§13). */
    fun limpiarHuerfanas() = storage.limpiarAgendaHuerfana()

    private fun Entrada.conProximo(ahora: Double): Entrada {
        val desde = maxOf(ahora, avisado ?: 0.0).toLong()
        return copy(proximo = proximoAviso(desde, zonas)?.instante?.toDouble())
    }

    private fun guardar(e: Entrada): Entrada {
        storage.guardarAgenda(e.aFila())
        return e
    }

    companion object {
        /** Siete dias: lo que vencio hace mas ya no avisa (§3.6). */
        const val CADUCA_S = 7 * 24 * 3600.0

        /** Por encima de esto, un solo aviso de resumen en vez de una rafaga (§3.6). */
        const val RAFAGA_MAX = 3
        private const val ZONA_MAX = 64
        private const val DURACION_MAX = 7 * 24 * 60
        private val TIPOS_DE_NOTA = setOf("text", "attachment")
    }
}

fun SecureStorage.AgendaFila.aEntrada(): Entrada {
    val momento = Entrada.cuandoDeTexto(cuandoLocal)
    return Entrada(
        msgId = msgId,
        tipo = if (tipo == 1) Entrada.Tipo.TAREA else Entrada.Tipo.CITA,
        // Un cuando_local sin hora es de dia entero aunque la columna diga otra cosa.
        diaEntero = momento != null && (diaEntero || cuandoLocal?.length == 10),
        cuando = momento,
        zona = zona,
        duracionMin = duracionMin,
        regla = Regla.deTexto(regla).takeIf { momento != null },
        excepciones = Entrada.excepcionesDeTexto(excepciones),
        avisos = if (momento == null) emptyList() else Entrada.avisosDeTexto(avisos),
        proximo = proximo,
        avisado = avisado,
        pospuesto = pospuesto,
        hecha = hecha,
        hechaHasta = hechaHasta?.let { Fecha.deTexto(it) },
        etiqueta = etiqueta.takeIf { it in 0..Entrada.ETIQUETAS } ?: 0,
    )
}

fun Entrada.aFila() = SecureStorage.AgendaFila(
    msgId = msgId,
    tipo = if (tipo == Entrada.Tipo.TAREA) 1 else 0,
    diaEntero = diaEntero,
    cuandoLocal = cuando?.let { if (diaEntero) it.fecha.aTexto() else it.aTexto() },
    zona = zona,
    duracionMin = duracionMin,
    regla = regla?.aTexto(),
    excepciones = Entrada.excepcionesATexto(excepciones),
    avisos = Entrada.avisosATexto(avisos),
    proximo = proximo,
    avisado = avisado,
    pospuesto = pospuesto,
    hecha = hecha,
    hechaHasta = hechaHasta?.aTexto(),
    etiqueta = etiqueta,
)
